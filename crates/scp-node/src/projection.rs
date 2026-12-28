//! Broadcast projection registry and key management.
//!
//! A [`ProjectedContext`] tracks the per-epoch broadcast keys needed to
//! decrypt messages from a broadcast context that this node projects over
//! HTTP. The projection endpoints serve decrypted content at:
//!
//! - `GET /scp/broadcast/<routing_id_hex>/feed`
//! - `GET /scp/broadcast/<routing_id_hex>/messages/<blob_id_hex>`
//!
//! Where `routing_id = SHA-256(context_id)` per spec section 5.14.6.
//!
//! # Activation
//!
//! Projection is opt-in per context via
//! [`ApplicationNode::enable_broadcast_projection`](crate::ApplicationNode::enable_broadcast_projection)
//! and deactivated via
//! [`ApplicationNode::disable_broadcast_projection`](crate::ApplicationNode::disable_broadcast_projection).
//!
//! See spec sections 18.11.2 and 18.11.5.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use scp_core::context::broadcast_content::{
    BroadcastContent, ContentPath, deserialize_broadcast_content,
};

use scp_core::context::broadcast::BroadcastAdmission;
use scp_core::context::params::{ProjectionPolicy, ProjectionRule};
use scp_core::crypto::sender_keys::{BroadcastEnvelope, BroadcastKey, open_broadcast_trusted};
use scp_core::crypto::ucan::CapabilityUri;
use scp_core::crypto::ucan::revoke::ucan_identifier;
use scp_core::crypto::ucan::validate::{DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, parse_ucan};
use scp_transport::native::storage::{BlobStorage, QueryCursor};

use crate::error::ApiError;
use crate::http::NodeState;

// ---------------------------------------------------------------------------
// OuterEnvelope unwrapping
// ---------------------------------------------------------------------------

/// Extracts the inner bytes from a stored blob wrapped in an `OuterEnvelope`.
///
/// Returns `None` if the blob is not a valid `OuterEnvelope` — the caller
/// should skip it with a warning. No fallback to raw bytes.
fn unwrap_outer_envelope(blob: &[u8]) -> Option<Vec<u8>> {
    match scp_core::envelope::OuterEnvelope::from_bytes(blob) {
        Ok(outer) => Some(outer.encrypted_blob),
        Err(e) => {
            tracing::warn!("failed to unwrap OuterEnvelope, skipping blob: {e}");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Routing ID derivation
// ---------------------------------------------------------------------------

/// Computes the 32-byte routing ID for a broadcast context.
///
/// `routing_id = SHA-256(context_id)` where `context_id` is the raw bytes
/// of the **lowercase** hex-encoded context ID string, per spec section 5.14.6.
/// Normalizes to lowercase before hashing so that mixed-case IDs produce
/// the same routing ID.
#[must_use]
pub fn compute_routing_id(context_id: &str) -> [u8; 32] {
    let normalized = context_id.to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Path index and deploy types (§18.11.10, §18.11.11)
// ---------------------------------------------------------------------------

/// A single resolved asset in a deploy's path index: the storage blob id
/// plus the content hash (`compute_etag(body)` = hex SHA-256 of the
/// plaintext body) and the immutability flag.
///
/// The content hash and immutability flag are captured at commit time so the
/// site handler can compute the exact `"<deploy_id>:<content_hash>"` `ETag` and
/// answer a conditional GET (304) WITHOUT decrypting the blob. The
/// immutability flag is needed because the original (post-decrypt) 304 only
/// fired for non-immutable assets; capturing it here keeps the pre-decrypt
/// short-circuit behavior-identical.
#[derive(Debug, Clone)]
pub struct PathEntry {
    /// Storage blob id (SHA-256 of the wrapped ciphertext envelope).
    pub blob_id: [u8; 32],
    /// `compute_etag(body)` — hex SHA-256 of the plaintext body.
    pub content_hash: String,
    /// Whether the asset is immutable (long-lived cache, no revalidation
    /// `ETag`). Immutable assets are excluded from the pre-decrypt 304 path.
    pub immutable: bool,
    /// Declared MIME type captured at commit time (`metadata.content_type`), so
    /// the pre-decrypt 304 can emit the same `Content-Type` as the served
    /// 200/post-decrypt-304 response.
    pub content_type: Option<String>,
}

/// Path index mapping content paths to resolved assets for a single deploy.
///
/// Built immutably at commit time; swapped atomically via [`ArcSwap`].
/// Lock-free reads for concurrent HTTP handlers.
pub type PathIndex = HashMap<ContentPath, PathEntry>;

/// Maximum number of deploys retained per projected context.
const MAX_DEPLOY_RETENTION: usize = 8;

/// Default `Content-Security-Policy` header value for site endpoints.
const DEFAULT_CSP: &str = "default-src 'self'";

/// Deploy manifest stored as a special blob for persistence across restarts.
///
/// Contains the complete path-to-blob mapping for a deploy. Serialized to
/// `MessagePack` and stored in blob storage. Loaded on
/// `enable_broadcast_projection()` to rebuild the path index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployManifest {
    /// The deploy ID.
    pub deploy_id: String,
    /// Path-to-blob-id mapping. Serialized as string keys and hex blob IDs.
    pub entries: Vec<DeployManifestEntry>,
}

/// A single entry in a [`DeployManifest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployManifestEntry {
    /// The content path (validated on construction).
    pub path: String,
    /// The blob ID as hex-encoded string.
    pub blob_id: String,
    /// `compute_etag(body)` — hex SHA-256 of the plaintext body. Persisted so
    /// the path index can answer conditional GETs (304) after a restart
    /// without decrypting the blob.
    pub content_hash: String,
    /// Whether the asset is immutable. Persisted so the rebuilt path index
    /// preserves the pre-decrypt 304 gating across restarts.
    pub immutable: bool,
    /// Declared MIME type (`metadata.content_type`). Persisted so the rebuilt
    /// path index can emit the same `Content-Type` on the pre-decrypt 304 as
    /// the served 200/post-decrypt-304 response across restarts.
    pub content_type: Option<String>,
}

/// Node-local site configuration for broadcast projection (§18.11.12).
///
/// Passed to `ApplicationNode::enable_broadcast_projection` to configure
/// path-based serving. NOT part of governance — deployment concern only.
#[derive(Debug, Clone)]
pub struct SiteConfig {
    /// Virtual host hostname (e.g., `"mysite.example.com"`).
    /// RFC 1123 validated.
    pub hostname: String,
    /// Default path for directory requests (default: `"/index.html"`).
    pub index_path: ContentPath,
    /// Maximum assets per deploy (default: 10,000).
    pub max_assets_per_deploy: usize,
    /// Maximum total deploy size in bytes (default: 512 MiB).
    pub max_deploy_size_bytes: u64,
    /// Number of deploys to retain (default: 2, max 8).
    pub deploy_retention_count: usize,
    /// Optional CSP override. Validated: no `unsafe-eval`, no `*`.
    pub csp_override: Option<String>,
}

impl SiteConfig {
    /// Creates a `SiteConfig` with the given hostname and all other fields
    /// set to defaults.
    ///
    /// # Errors
    ///
    /// Returns an error if the `index_path` default (`/index.html`) fails
    /// validation, which should never happen.
    pub fn with_hostname(hostname: impl Into<String>) -> Result<Self, String> {
        let index_path = ContentPath::new("/index.html")
            .map_err(|e| format!("failed to create default index_path: {e}"))?;
        Ok(Self {
            hostname: hostname.into(),
            index_path,
            max_assets_per_deploy: 10_000,
            max_deploy_size_bytes: 512 * 1024 * 1024,
            deploy_retention_count: 2,
            csp_override: None,
        })
    }
}

/// Creates a default `index_path` of `/index.html`.
///
/// `/index.html` is a statically known valid `ContentPath`. If this ever
/// fails, `ContentPath` validation is fundamentally broken and there is
/// no meaningful recovery.
fn default_index_path() -> ContentPath {
    // SAFETY: "/index.html" passes all ContentPath validation rules:
    // leading /, no traversal, no control chars, ASCII, < 1024 bytes.
    ContentPath::new("/index.html").unwrap_or_else(|_| {
        // Unreachable in practice.
        std::process::abort();
    })
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            index_path: default_index_path(),
            max_assets_per_deploy: 10_000,
            max_deploy_size_bytes: 512 * 1024 * 1024,
            deploy_retention_count: 2,
            csp_override: None,
        }
    }
}

/// Validates a hostname per RFC 1123.
///
/// # Errors
///
/// Returns an error string if the hostname is invalid.
pub fn validate_hostname(hostname: &str) -> Result<(), String> {
    if hostname.is_empty() {
        return Err("hostname must not be empty".into());
    }
    if hostname.len() > 253 {
        return Err("hostname exceeds 253 characters".into());
    }
    for label in hostname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid hostname label: '{label}'"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(format!(
                "hostname label contains invalid characters: '{label}'"
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("hostname label starts or ends with '-': '{label}'"));
        }
    }
    Ok(())
}

/// Validates a CSP override string.
///
/// Rejects `unsafe-eval` and bare `*` (wildcard source).
///
/// # Errors
///
/// Returns an error string if the CSP is invalid.
pub fn validate_csp(csp: &str) -> Result<(), String> {
    const FORBIDDEN_KEYWORDS: &[&str] = &["unsafe-eval", "unsafe-inline", "unsafe-hashes"];
    // Normalize to lowercase to prevent case-variant bypasses (e.g. "Unsafe-Eval").
    let lower = csp.to_ascii_lowercase();
    for keyword in FORBIDDEN_KEYWORDS {
        if lower.contains(keyword) {
            return Err(format!("CSP must not contain '{keyword}'"));
        }
    }
    // Reject bare wildcard `*`, `data:`, and `blob:` as sources.
    // Allow `*.example.com` (subdomain wildcards).
    for token in lower.split_whitespace() {
        if token == "*" {
            return Err("CSP must not contain bare wildcard '*'".into());
        }
        if token == "data:" {
            return Err("CSP must not contain 'data:' source".into());
        }
        if token == "blob:" {
            return Err("CSP must not contain 'blob:' source".into());
        }
    }
    Ok(())
}

/// Validates a [`SiteConfig`].
///
/// # Errors
///
/// Returns an error string if any field is invalid.
pub fn validate_site_config<S: std::hash::BuildHasher>(
    config: &SiteConfig,
    node_domain: Option<&str>,
    existing_hostnames: &HashSet<String, S>,
) -> Result<(), String> {
    validate_hostname(&config.hostname)?;
    let normalized = config.hostname.to_ascii_lowercase();
    if let Some(domain) = node_domain
        && normalized == domain.to_ascii_lowercase()
    {
        return Err("site hostname must not be the node's own hostname".into());
    }
    if existing_hostnames.contains(&normalized) {
        return Err(format!("duplicate site hostname: '{}'", config.hostname));
    }
    if config.deploy_retention_count > MAX_DEPLOY_RETENTION {
        return Err(format!(
            "deploy_retention_count {} exceeds max {}",
            config.deploy_retention_count, MAX_DEPLOY_RETENTION
        ));
    }
    if config.deploy_retention_count == 0 {
        return Err("deploy_retention_count must be at least 1".into());
    }
    if let Some(ref csp) = config.csp_override {
        validate_csp(csp)?;
    }
    Ok(())
}

/// Per-deploy state retained in the double-buffer.
#[derive(Debug, Clone)]
pub struct DeployState {
    /// The deploy ID.
    pub deploy_id: String,
    /// The immutable path index for this deploy.
    pub index: Arc<PathIndex>,
}

// ---------------------------------------------------------------------------
// ProjectedContext
// ---------------------------------------------------------------------------

/// Cache TTL for validated UCAN tokens, in seconds.
///
/// Successfully validated tokens are cached for this duration to amortize
/// the cost of Ed25519 signature verification across repeated requests.
const UCAN_CACHE_TTL_SECS: u64 = 60;

/// A broadcast context whose messages are projected (decrypted and served)
/// by this node's HTTP endpoints.
///
/// Maps epoch numbers to their corresponding [`BroadcastKey`]s so the
/// projection handlers can decrypt messages from any epoch the node has
/// observed. Multiple epochs are retained for the blob TTL window so
/// messages encrypted under previous keys can still be decrypted.
///
/// Stores the context's [`BroadcastAdmission`] mode and optional
/// [`ProjectionPolicy`] so projection handlers can enforce authentication
/// requirements.
///
/// For gated contexts, also stores member public keys, context creator DID,
/// and a revocation set for full UCAN cryptographic verification
/// (spec section 18.11.6).
///
/// See spec section 18.11.5.
#[derive(Debug)]
pub struct ProjectedContext {
    /// The 32-byte routing ID derived as `SHA-256(context_id)`.
    ///
    /// Used to subscribe to this context on the relay and to form the
    /// HTTP endpoint paths.
    pub(crate) routing_id: [u8; 32],
    /// The context ID (hex-encoded) for display and API responses.
    pub(crate) context_id: String,
    /// Broadcast keys indexed by epoch number. Multiple epochs are retained
    /// so messages encrypted under previous keys can still be decrypted
    /// within the blob TTL window.
    pub(crate) keys: HashMap<u64, BroadcastKey>,
    /// Admission mode for the broadcast context (open or gated).
    ///
    /// Determines the floor for projection access control: gated contexts
    /// cannot have public projection (spec section 18.11.2.1).
    pub(crate) admission: BroadcastAdmission,
    /// Optional per-author projection access policy.
    ///
    /// When `Some`, the default rule and per-author overrides control whether
    /// projected content requires authentication. When `None`, the admission
    /// mode alone determines the behavior (open = public, gated = gated).
    pub(crate) projection_policy: Option<ProjectionPolicy>,
    /// Cached Ed25519 public keys for context members, keyed by DID string.
    ///
    /// Used for UCAN signature verification on gated projection endpoints.
    /// Populated at registration time via `enable_broadcast_projection` and
    /// updated via `update_projection_member_keys`. The node resolves DIDs
    /// at registration time rather than per-request.
    ///
    /// See spec section 18.11.6.
    pub(crate) member_keys: HashMap<String, [u8; 32]>,
    /// Revoked tokens' UCAN identifiers (`ucan_identifier`) mapped to their
    /// UCAN `exp` timestamp.
    ///
    /// Tokens whose identifier is in this map are rejected, whatever their
    /// signature. Updated via
    /// `revoke_projection_token`. Entries where `exp + 300 < now` are
    /// pruned when the map exceeds 1000 entries.
    pub(crate) revoked_tokens: HashMap<String, u64>,

    // --- Site projection fields (§18.11.10, §18.11.11) ---
    /// Optional site configuration for path-based projection.
    pub(crate) site_config: Option<SiteConfig>,
    /// Current deploy's path index. Lock-free reads via `ArcSwap::load()`.
    /// `None` when no deploy has been committed.
    pub(crate) path_index: Arc<ArcSwap<Option<DeployState>>>,
    /// Retained previous deploy states for in-flight request draining and rollback.
    /// Most recent first. Configured via `SiteConfig::deploy_retention_count`.
    pub(crate) deploy_history: Vec<DeployState>,
}

/// Maximum number of entries in the UCAN validation cache.
///
/// When this capacity is exceeded on insert, the oldest entries (by expiry
/// time) are evicted to stay within bounds.
const MAX_CACHE_ENTRIES: usize = 10_000;

/// Thread-safe validation cache for recently verified UCAN tokens.
///
/// Keyed by `SHA-256(encoded_jwt)` hex over the whole token, signature
/// included, so a token carrying another signature over the same signing
/// input never reads a cached verification. Each entry holds its expiry and
/// the token's UCAN identifier (`ucan_identifier`, over the JWS signing
/// input), which revocation names. Shared across handlers via `NodeState` to avoid
/// requiring a write lock on the projected context registry for cache
/// updates.
///
/// Maintains a revocation set so that revoked tokens cannot be re-cached
/// after eviction (TOCTOU defense). Tracks a generation counter that is
/// incremented on key rotation; stale validations started before a rotation
/// are refused by `insert_if_current`.
///
/// Entries are evicted lazily: stale entries are ignored on lookup and
/// pruned periodically (every 100 insertions). A hard capacity limit
/// (`MAX_CACHE_ENTRIES`) triggers oldest-expiry eviction on overflow.
#[derive(Debug)]
pub struct ProjectionUcanCache {
    /// Whole-token digest -> the cached verification.
    entries: HashMap<String, CachedValidation>,
    /// UCAN identifier -> token `exp` timestamp. Revoked tokens are never
    /// re-cached.
    /// Entries where `exp + 300 < now` are pruned on `revoke` when the set
    /// exceeds 1000 entries.
    revoked: HashMap<String, u64>,
    insert_count: u64,
    /// Monotonically increasing counter, bumped on key rotation. Callers
    /// capture the generation before validation and pass it to
    /// `insert_if_current`; if the generation changed in the interim the
    /// insert is refused.
    generation: u64,
}

/// One cached verification: when it expires, and the UCAN identifier a
/// revocation of the token names.
#[derive(Debug)]
struct CachedValidation {
    expiry: u64,
    ucan_id: String,
}

impl ProjectionUcanCache {
    /// Creates an empty validation cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            revoked: HashMap::new(),
            insert_count: 0,
            generation: 0,
        }
    }

    /// Returns the current generation counter.
    ///
    /// Callers capture this before starting validation and pass it to
    /// `insert_if_current` so that validations that straddle a key rotation
    /// are discarded.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns `true` if the token whose whole-token digest is
    /// `token_digest` has a valid (non-expired) cache entry.
    ///
    /// Returns `false` for a token whose UCAN identifier is revoked,
    /// regardless of cache state (TOCTOU defense).
    #[must_use]
    pub fn is_valid(&self, token_digest: &str, now: u64) -> bool {
        self.entries
            .get(token_digest)
            .is_some_and(|entry| entry.expiry > now && !self.revoked.contains_key(&entry.ucan_id))
    }

    /// Records a successful validation, subject to generation and revocation
    /// checks. Periodically prunes stale entries and enforces capacity.
    ///
    /// Refuses to cache if:
    /// - `ucan_id` is in the revocation set, or
    /// - `gen` does not match the current generation (key rotation occurred).
    pub fn insert_if_current(
        &mut self,
        token_digest: String,
        ucan_id: String,
        now: u64,
        cache_gen: u64,
    ) {
        if cache_gen != self.generation {
            return;
        }
        self.insert(token_digest, ucan_id, now);
    }

    /// Unconditional insert (used when generation tracking is not
    /// applicable). Refuses to cache a token whose `ucan_id` is revoked.
    pub fn insert(&mut self, token_digest: String, ucan_id: String, now: u64) {
        if self.revoked.contains_key(&ucan_id) {
            return;
        }
        self.entries.insert(
            token_digest,
            CachedValidation {
                expiry: now + UCAN_CACHE_TTL_SECS,
                ucan_id,
            },
        );
        self.insert_count = self.insert_count.wrapping_add(1);
        if self.insert_count.is_multiple_of(100) {
            self.entries.retain(|_, entry| entry.expiry > now);
        }
        self.enforce_capacity();
    }

    /// Removes every cached entry of the token whose UCAN identifier is
    /// `ucan_id`, whatever its signature, and adds `ucan_id` to the
    /// revocation set.
    ///
    /// `token_exp` is the UCAN's `exp` field, used for pruning stale
    /// revocations later.
    pub fn revoke(&mut self, ucan_id: &str, token_exp: u64) {
        self.entries.retain(|_, entry| entry.ucan_id != ucan_id);
        self.revoked.insert(ucan_id.to_owned(), token_exp);
        self.prune_expired_revocations_if_needed();
    }

    /// Clears all cached entries and increments the generation counter.
    ///
    /// Called when member keys change (key rotation). The generation bump
    /// ensures in-flight validations started before the rotation cannot
    /// cache their results afterward.
    pub fn clear_and_bump_generation(&mut self) {
        self.entries.clear();
        self.generation += 1;
    }

    /// Clears all cached entries (e.g., when member keys change).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Evicts the oldest entries (by expiry time) until the cache is within
    /// `MAX_CACHE_ENTRIES`.
    fn enforce_capacity(&mut self) {
        if self.entries.len() <= MAX_CACHE_ENTRIES {
            return;
        }
        // Collect (cid, expiry) pairs, sort by expiry ascending, and remove
        // the oldest until we are at capacity.
        let overshoot = self.entries.len() - MAX_CACHE_ENTRIES;
        let mut by_expiry: Vec<(String, u64)> = self
            .entries
            .iter()
            .map(|(k, entry)| (k.clone(), entry.expiry))
            .collect();
        by_expiry.sort_unstable_by_key(|&(_, exp)| exp);
        for (cid, _) in by_expiry.into_iter().take(overshoot) {
            self.entries.remove(&cid);
        }
    }

    /// Prunes revocation entries whose token has been expired for >300
    /// seconds, but only when the revocation set exceeds 1000 entries.
    fn prune_expired_revocations_if_needed(&mut self) {
        if self.revoked.len() <= 1000 {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.revoked.retain(|_, &mut exp| exp + 300 >= now);
    }
}

impl Default for ProjectionUcanCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ProjectedContext {
    /// Creates a new [`ProjectedContext`] from a context ID, initial broadcast key,
    /// admission mode, optional projection policy, member public keys, and
    /// context creator DID.
    ///
    /// The routing ID is computed as `SHA-256(context_id)` per spec section 5.14.6.
    /// The key is inserted at its own epoch number. The admission mode and
    /// projection policy are stored for use by projection handlers when deciding
    /// whether to require authentication (spec section 18.11.2.1).
    ///
    /// `member_keys` maps subscriber DIDs to their Ed25519 public keys for
    /// UCAN signature verification on gated endpoints (spec section 18.11.6).
    /// `context_creator_did` is used for root issuer verification (UCAN step 4).
    #[must_use]
    pub fn new(
        context_id: &str,
        broadcast_key: BroadcastKey,
        admission: BroadcastAdmission,
        projection_policy: Option<ProjectionPolicy>,
    ) -> Self {
        Self::with_member_keys(
            context_id,
            broadcast_key,
            admission,
            projection_policy,
            HashMap::new(),
        )
    }

    /// Creates a new [`ProjectedContext`] with full UCAN validation state.
    ///
    /// Like [`new`](Self::new) but also accepts member public keys for
    /// cryptographic UCAN verification on gated projection endpoints.
    #[must_use]
    pub fn with_member_keys(
        context_id: &str,
        broadcast_key: BroadcastKey,
        admission: BroadcastAdmission,
        projection_policy: Option<ProjectionPolicy>,
        member_keys: HashMap<String, [u8; 32]>,
    ) -> Self {
        let routing_id = compute_routing_id(context_id);
        let epoch = broadcast_key.epoch();
        let mut keys = HashMap::new();
        keys.insert(epoch, broadcast_key);
        Self {
            routing_id,
            context_id: context_id.to_owned(),
            keys,
            admission,
            projection_policy,
            member_keys,
            revoked_tokens: HashMap::new(),
            site_config: None,
            path_index: Arc::new(ArcSwap::from_pointee(None)),
            deploy_history: Vec::new(),
        }
    }

    /// Returns the routing ID for this projected context.
    #[must_use]
    pub const fn routing_id(&self) -> &[u8; 32] {
        &self.routing_id
    }

    /// Returns the context ID (hex-encoded string).
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns a reference to the keys map (epoch -> broadcast key).
    #[must_use]
    pub const fn keys(&self) -> &HashMap<u64, BroadcastKey> {
        &self.keys
    }

    /// Returns the admission mode for this broadcast context.
    #[must_use]
    pub const fn admission(&self) -> BroadcastAdmission {
        self.admission
    }

    /// Returns the projection policy, if any.
    #[must_use]
    pub const fn projection_policy(&self) -> Option<&ProjectionPolicy> {
        self.projection_policy.as_ref()
    }

    /// Inserts a broadcast key for the given epoch.
    ///
    /// Keys are retained indefinitely rather than pruned after the blob TTL
    /// window (spec §18.11.5). This is acceptable because:
    /// - Key rotations only occur on subscriber blocks (uncommon)
    /// - Each key is ~40 bytes (32-byte secret + epoch + author DID ref)
    /// - Even hundreds of epochs per context is negligible memory
    ///
    /// If pruning becomes necessary, add a `prune_before(epoch)` method
    /// keyed to `MAX_BLOB_TTL`, the relay ceiling.
    ///
    /// **Important:** After a governance ban (`Revoke` /
    /// `governance_ban_subscriber`), all author keys are rotated in the
    /// `ContextManager`. The caller MUST propagate the new-epoch keys to
    /// the projection registry via this method; otherwise the projection
    /// endpoint cannot decrypt content encrypted under the new keys.
    pub fn insert_key(&mut self, broadcast_key: BroadcastKey) {
        let epoch = broadcast_key.epoch();
        self.keys.insert(epoch, broadcast_key);
    }

    /// Removes all keys whose epoch is NOT in the given set.
    ///
    /// Used after a `Full`-scope governance ban to ensure historical content
    /// encrypted under pre-ban keys is no longer decryptable by the
    /// projection endpoint. Messages referencing purged epochs will return
    /// 410 Gone rather than serving content that a banned subscriber may
    /// have previously accessed.
    ///
    /// Takes a set of epochs to retain (typically the new post-rotation
    /// epochs). This correctly handles epoch-divergent multi-author contexts
    /// where authors may be at different epochs.
    pub fn retain_only_epochs(&mut self, epochs: &std::collections::HashSet<u64>) {
        self.keys.retain(|e, _| epochs.contains(e));
    }

    /// Returns the broadcast key for the given epoch, if present.
    #[must_use]
    pub fn key_for_epoch(&self, epoch: u64) -> Option<&BroadcastKey> {
        self.keys.get(&epoch)
    }

    /// Replaces the cached member public keys with a new set.
    ///
    /// Called when context membership changes (new subscribers, removals,
    /// key rotations).
    pub fn update_member_keys(&mut self, member_keys: HashMap<String, [u8; 32]>) {
        self.member_keys = member_keys;
    }

    /// Adds a token's UCAN identifier to the revocation set with its expiry
    /// timestamp.
    ///
    /// The identifier is `scp_core::crypto::ucan::revoke::ucan_identifier`,
    /// `SHA-256` over the token's JWS signing input.
    /// `token_exp` is the UCAN's `exp` field, used for pruning stale
    /// revocations.
    pub fn revoke_token(&mut self, token_cid: &str, token_exp: u64) {
        self.revoked_tokens.insert(token_cid.to_owned(), token_exp);
        self.prune_expired_revocations_if_needed();
    }

    /// Prunes revocation entries whose token has been expired for >300
    /// seconds, but only when the set exceeds 1000 entries.
    fn prune_expired_revocations_if_needed(&mut self) {
        if self.revoked_tokens.len() <= 1000 {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.revoked_tokens.retain(|_, &mut exp| exp + 300 >= now);
    }

    /// Sets the site configuration for this projected context.
    pub fn set_site_config(&mut self, config: SiteConfig) {
        self.site_config = Some(config);
    }

    /// Returns the site configuration, if any.
    #[must_use]
    pub const fn site_config(&self) -> Option<&SiteConfig> {
        self.site_config.as_ref()
    }

    /// Returns the hostname from the site config, if set.
    #[must_use]
    pub fn hostname(&self) -> Option<&str> {
        self.site_config.as_ref().map(|c| c.hostname.as_str())
    }

    /// Returns a clone of the current deploy state (lock-free read).
    #[must_use]
    pub fn current_deploy(&self) -> arc_swap::Guard<Arc<Option<DeployState>>> {
        self.path_index.load()
    }

    /// Commits a deploy: builds an immutable `PathIndex` from the given entries,
    /// atomically swaps the current pointer, and pushes the old deploy to history.
    ///
    /// Returns the number of paths in the new index.
    pub fn commit_deploy(&mut self, deploy_id: String, entries: PathIndex) -> usize {
        let count = entries.len();
        let new_state = DeployState {
            deploy_id,
            index: Arc::new(entries),
        };

        // Capture current deploy before swap for history retention.
        let old = (**self.path_index.load()).clone();

        // Atomic swap — concurrent readers see the new deploy immediately.
        self.path_index.store(Arc::new(Some(new_state)));

        // Push old deploy to history (if it existed).
        if let Some(old_state) = old {
            self.deploy_history.insert(0, old_state);
        }

        // Evict old deploys beyond retention count.
        let retention = self
            .site_config
            .as_ref()
            .map_or(2, |c| c.deploy_retention_count);
        // retention includes current; history holds previous deploys.
        let max_history = retention.saturating_sub(1);
        self.deploy_history.truncate(max_history);

        count
    }

    /// Rolls back to a previous deploy by deploy ID.
    ///
    /// Returns `true` if the rollback succeeded (deploy found in history).
    pub fn rollback_deploy(&mut self, deploy_id: &str) -> bool {
        let pos = self
            .deploy_history
            .iter()
            .position(|d| d.deploy_id == deploy_id);
        let Some(idx) = pos else {
            return false;
        };

        let target = self.deploy_history.remove(idx);

        // Push current to history before swapping.
        let old = (**self.path_index.load()).clone();
        if let Some(old_state) = old {
            self.deploy_history.insert(0, old_state);
        }

        self.path_index.store(Arc::new(Some(target)));

        // Evict beyond retention.
        let retention = self
            .site_config
            .as_ref()
            .map_or(2, |c| c.deploy_retention_count);
        let max_history = retention.saturating_sub(1);
        self.deploy_history.truncate(max_history);

        true
    }

    /// Loads a deploy manifest to rebuild the path index on restart.
    ///
    /// # Errors
    ///
    /// Returns an error string if any path in the manifest is invalid.
    pub fn load_manifest(&mut self, manifest: &DeployManifest) -> Result<(), String> {
        let mut entries: PathIndex = HashMap::new();
        for entry in &manifest.entries {
            let path = ContentPath::new(&entry.path)
                .map_err(|e| format!("invalid path in manifest: {e}"))?;
            let blob_id = hex_decode(&entry.blob_id)
                .ok_or_else(|| format!("invalid blob_id hex in manifest: {}", entry.blob_id))?;
            entries.insert(
                path,
                PathEntry {
                    blob_id,
                    content_hash: entry.content_hash.clone(),
                    immutable: entry.immutable,
                    content_type: entry.content_type.clone(),
                },
            );
        }
        self.commit_deploy(manifest.deploy_id.clone(), entries);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

/// Encodes a 32-byte array as a lowercase hex string (64 characters).
///
/// Used for formatting routing IDs and blob IDs in API responses.
#[must_use]
pub fn hex_encode(bytes: &[u8; 32]) -> String {
    hex::encode(bytes)
}

/// Decodes a hex string into a 32-byte array.
///
/// Returns `None` if the input is not exactly 64 hex characters or contains
/// invalid hex digits.
#[must_use]
pub fn hex_decode(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

// ---------------------------------------------------------------------------
// Projection policy validation
// ---------------------------------------------------------------------------

/// Validates that a projection policy is consistent with the context's
/// admission mode.
///
/// Gated contexts cannot have `ProjectionRule::Public` as the default rule
/// or in any per-author override, because that would allow unauthenticated
/// access to content that the context's admission mode requires
/// authentication for (spec section 18.11.2.1).
///
/// # Errors
///
/// Returns an error message if a gated context has a `Public` default
/// projection rule or a `Public` per-author override.
pub fn validate_projection_policy(
    admission: BroadcastAdmission,
    policy: Option<&ProjectionPolicy>,
) -> Result<(), String> {
    if let (BroadcastAdmission::Gated, Some(p)) = (admission, policy) {
        if p.default_rule == ProjectionRule::Public {
            return Err("gated context cannot have public projection rule".into());
        }
        for override_entry in &p.overrides {
            if override_entry.rule == ProjectionRule::Public {
                return Err(
                    "gated context cannot have public per-author projection override".into(),
                );
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Bearer token extraction and UCAN validation
// ---------------------------------------------------------------------------

/// Extracts a bearer token from the `Authorization` header.
///
/// Expects the format `Bearer <token>` (case-insensitive scheme per RFC 7235
/// section 2.1). Returns the raw token string if present and correctly
/// formatted, or `None` if the header is missing or malformed.
fn extract_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if value.len() > 7 && value[..7].eq_ignore_ascii_case("bearer ") {
        Some(&value[7..])
    } else {
        None
    }
}

/// The validation cache's key for a UCAN token: `SHA-256(encoded_jwt)` hex
/// over the whole token, signature included. Revocation names the token by
/// its `ucan_identifier` instead, which leaves the signature out; a cache
/// keyed that way would serve a verification to a forged signature.
fn token_cache_key(encoded: &str) -> String {
    let hash = Sha256::digest(encoded.as_bytes());
    hash.iter().fold(String::with_capacity(64), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

/// Snapshot of UCAN validation state extracted from a [`ProjectedContext`]
/// under a read lock, so validation can proceed without holding the lock.
struct UcanValidationState {
    member_keys: HashMap<String, [u8; 32]>,
    revoked_tokens: HashSet<String>,
    /// Hex-encoded routing ID for audience validation.
    ///
    /// The expected audience is `"scp:projection:<routing_id_hex>"`.
    routing_id_hex: String,
}

/// Validates a bearer token as a UCAN with full cryptographic verification
/// for the given context.
///
/// Performs the following validation steps:
/// 1. **Parse**: Decode JWT-format UCAN token and validate header fields
///    (algorithm, version).
/// 2. **Temporal**: Check `exp`/`nbf` bounds with clock skew tolerance.
/// 3. **Capability**: Confirm `messages:read` for the specified context.
///    3b. **Audience**: Verify `aud` matches `scp:projection:<routing_id_hex>`.
/// 4. **Cache check**: Return early if the token was recently validated.
/// 5. **Signature**: Verify Ed25519 signature against issuer's public key
///    (resolved from the projected context's member key cache).
/// 6. **Revocation**: Verify the token CID is not in the revocation set.
/// 7. **Cache result**: Store successful validation for TTL reuse (with
///    generation guard to prevent stale caching across key rotations).
///
/// Structural and temporal checks (steps 1-3) are performed first as fast
/// pre-checks before the more expensive Ed25519 signature verification.
///
/// `validation_state` contains member keys, revoked tokens, and routing ID
/// extracted from the projected context under a read lock. `cache` is the
/// shared validation cache (written to on success).
///
/// Returns `Ok(())` on success, or an error response on failure.
#[allow(clippy::too_many_lines)]
fn validate_projection_ucan(
    token: &str,
    context_id: &str,
    validation_state: &UcanValidationState,
    cache: &std::sync::RwLock<ProjectionUcanCache>,
) -> Result<(), Box<axum::response::Response>> {
    let ucan = parse_ucan(token).map_err(|e| {
        tracing::debug!(error = %e, "UCAN parse failed for projection auth");
        Box::new(ApiError::unauthorized_with("invalid UCAN token").into_response())
    })?;

    // Step 2: Temporal checks with clock skew tolerance.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| {
            Box::new(
                ApiError::unauthorized_with("system clock error during UCAN validation")
                    .into_response(),
            )
        })?;

    // Check exp with clock skew tolerance: reject if exp + tolerance <= now.
    if ucan
        .payload
        .exp
        .saturating_add(DEFAULT_CLOCK_SKEW_TOLERANCE_SECS)
        <= now
    {
        tracing::debug!(
            exp = ucan.payload.exp,
            now = now,
            "UCAN expired for projection auth"
        );
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN token expired").into_response(),
        ));
    }

    // Check nbf with clock skew tolerance: reject if nbf - tolerance > now.
    if let Some(nbf) = ucan.payload.nbf
        && nbf.saturating_sub(DEFAULT_CLOCK_SKEW_TOLERANCE_SECS) > now
    {
        tracing::debug!(
            nbf = nbf,
            now = now,
            "UCAN not yet valid for projection auth"
        );
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN token not yet valid").into_response(),
        ));
    }

    // Step 3: Capability match.
    let required = CapabilityUri::new(context_id, "messages", "read");

    let has_capability = ucan.payload.att.iter().any(|att| {
        att.with
            .parse::<CapabilityUri>()
            .is_ok_and(|cap| cap.matches(&required) && cap.context_id().is_some())
    });

    if !has_capability {
        tracing::debug!(
            context_id = context_id,
            "UCAN missing messages:read capability for context"
        );
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN missing messages:read capability").into_response(),
        ));
    }

    // Step 3b: Audience validation — the UCAN must be addressed to this
    // projection endpoint.
    let expected_aud = format!("scp:projection:{}", validation_state.routing_id_hex);
    if ucan.payload.aud != expected_aud {
        tracing::debug!(
            expected = %expected_aud,
            actual = %ucan.payload.aud,
            "UCAN audience mismatch for projection auth"
        );
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN audience does not match projection endpoint")
                .into_response(),
        ));
    }

    // Step 4: Revocation check, by the token's UCAN identifier (over its
    // JWS signing input), before any cached verification is read.
    let ucan_id = ucan_identifier(&ucan.encoded);
    if validation_state.revoked_tokens.contains(&ucan_id) {
        tracing::debug!(
            ucan_id = %ucan_id,
            "UCAN token revoked for projection auth"
        );
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN token has been revoked").into_response(),
        ));
    }

    // Step 5: Cache check — skip expensive crypto if this exact token,
    // signature included, was recently verified.
    let token_cid = token_cache_key(&ucan.encoded);

    // Capture the cache generation BEFORE reading so we can detect key
    // rotations that occur during validation.
    let cache_guard = cache
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache_gen = cache_guard.generation();
    if cache_guard.is_valid(&token_cid, now) {
        return Ok(());
    }
    drop(cache_guard);

    // Step 6: Ed25519 signature verification.
    // Resolve the issuer's public key from the member key cache.
    let pk_bytes = validation_state
        .member_keys
        .get(&ucan.payload.iss)
        .copied()
        .ok_or_else(|| {
            tracing::debug!(
                issuer = %ucan.payload.iss,
                "UCAN issuer not found in projection member keys"
            );
            Box::new(
                ApiError::unauthorized_with("UCAN issuer not a known context member")
                    .into_response(),
            )
        })?;

    // Extract signing input: everything before the last '.' in the encoded JWT.
    let signing_input = ucan
        .encoded
        .rfind('.')
        .map(|pos| &ucan.encoded[..pos])
        .ok_or_else(|| {
            Box::new(ApiError::unauthorized_with("malformed UCAN token").into_response())
        })?;

    scp_crypto::verify_ed25519_signature(&pk_bytes, signing_input.as_bytes(), &ucan.signature)
        .map_err(|_| {
            tracing::debug!(
                issuer = %ucan.payload.iss,
                "UCAN signature verification failed for projection auth"
            );
            Box::new(
                ApiError::unauthorized_with("UCAN signature verification failed").into_response(),
            )
        })?;

    // Step 7: Cache successful validation (generation-guarded).
    cache
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert_if_current(token_cid, ucan_id, now, cache_gen);

    Ok(())
}

/// Validates a bearer token using structural-only checks (no signature
/// verification).
///
/// This is a lightweight validation path used when the projected context
/// has no member keys configured (backward compatibility, or when
/// the caller only needs structural validation for per-author override
/// decisions in mixed-auth feeds).
///
/// Performs: parse, temporal checks, and capability matching.
#[cfg(test)]
fn validate_projection_ucan_structural(
    token: &str,
    context_id: &str,
) -> Result<(), Box<axum::response::Response>> {
    let ucan = parse_ucan(token).map_err(|e| {
        tracing::debug!(error = %e, "UCAN parse failed for projection auth");
        Box::new(ApiError::unauthorized_with("invalid UCAN token").into_response())
    })?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| {
            Box::new(
                ApiError::unauthorized_with("system clock error during UCAN validation")
                    .into_response(),
            )
        })?;

    if ucan
        .payload
        .exp
        .saturating_add(DEFAULT_CLOCK_SKEW_TOLERANCE_SECS)
        <= now
    {
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN token expired").into_response(),
        ));
    }

    if let Some(nbf) = ucan.payload.nbf
        && nbf.saturating_sub(DEFAULT_CLOCK_SKEW_TOLERANCE_SECS) > now
    {
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN token not yet valid").into_response(),
        ));
    }

    let required = CapabilityUri::new(context_id, "messages", "read");
    let has_capability = ucan.payload.att.iter().any(|att| {
        att.with
            .parse::<CapabilityUri>()
            .is_ok_and(|cap| cap.matches(&required) && cap.context_id().is_some())
    });

    if !has_capability {
        return Err(Box::new(
            ApiError::unauthorized_with("UCAN missing messages:read capability").into_response(),
        ));
    }

    Ok(())
}

/// Determines the effective projection rule for a request, considering the
/// context's admission mode, default projection policy, and optional
/// per-author overrides.
///
/// For gated contexts without an explicit projection policy, returns
/// `ProjectionRule::Gated`. For open contexts without a policy, returns
/// `ProjectionRule::Public`.
///
/// When `author_did` is `Some`, checks for a per-author override before
/// falling back to the default rule.
fn effective_projection_rule(
    admission: BroadcastAdmission,
    policy: Option<&ProjectionPolicy>,
    author_did: Option<&str>,
) -> ProjectionRule {
    match policy {
        Some(p) => {
            // Check per-author override first, if an author DID is available.
            if let Some(author) = author_did
                && let Some(ov) = p.overrides.iter().find(|o| o.did.as_ref() == author)
            {
                return ov.rule;
            }
            p.default_rule
        }
        None => match admission {
            BroadcastAdmission::Gated => ProjectionRule::Gated,
            BroadcastAdmission::Open => ProjectionRule::Public,
        },
    }
}

/// Checks authorization for a projection endpoint request.
///
/// Returns `Ok(())` if the request is authorized, or an error response if not.
/// For `ProjectionRule::Public`, no authorization is required. For
/// `ProjectionRule::Gated`, a valid UCAN with `messages:read` capability must
/// be present in the `Authorization: Bearer <token>` header.
///
/// When `validation_state` is `Some` and contains member keys, performs full
/// cryptographic UCAN validation including Ed25519 signature verification and
/// revocation checks. Otherwise falls back to structural-only validation.
///
/// `ProjectionRule::AuthorChoice` is treated as `Gated` at the projection
/// layer — the author's own choice is enforced at the context level, not
/// at HTTP projection.
fn check_projection_auth(
    headers: &axum::http::HeaderMap,
    context_id: &str,
    rule: ProjectionRule,
    validation_state: Option<&UcanValidationState>,
    cache: &std::sync::RwLock<ProjectionUcanCache>,
) -> Result<(), Box<axum::response::Response>> {
    match rule {
        ProjectionRule::Public => Ok(()),
        ProjectionRule::Gated | ProjectionRule::AuthorChoice => {
            let token = extract_bearer_token(headers).ok_or_else(|| {
                Box::new(
                    ApiError::unauthorized_with("Authorization required for gated broadcast")
                        .into_response(),
                )
            })?;
            match validation_state {
                Some(vs) if !vs.member_keys.is_empty() => {
                    validate_projection_ucan(token, context_id, vs, cache)
                }
                Some(_) => {
                    // Empty member keys — reject for any gated rule,
                    // regardless of admission mode. The catch-all for
                    // structural fallback is reserved for None (no
                    // validation state at all).
                    Err(Box::new(
                        ApiError::unauthorized_with(
                            "no member keys configured for UCAN verification",
                        )
                        .into_response(),
                    ))
                }
                None => {
                    // Unreachable: all callers pass Some(validation_state).
                    // Hard reject as defense-in-depth — never fall to structural-only.
                    Err(Box::new(
                        ApiError::unauthorized_with(
                            "missing validation state for UCAN verification",
                        )
                        .into_response(),
                    ))
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Timestamp formatting
// ---------------------------------------------------------------------------

/// Formats a Unix timestamp (seconds since epoch) as an ISO 8601 UTC string.
///
/// Produces the `YYYY-MM-DDThh:mm:ssZ` format used by the feed endpoint's
/// `published_at` field. Returns `"1970-01-01T00:00:00Z"` for timestamp 0.
#[must_use]
pub fn unix_to_iso8601(ts: u64) -> String {
    // Days in each month for non-leap and leap years.
    const DAYS_IN_MONTH: [[u64; 12]; 2] = [
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31],
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31],
    ];

    const fn is_leap(y: u64) -> bool {
        (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
    }

    const fn days_in_year(y: u64) -> u64 {
        if is_leap(y) { 366 } else { 365 }
    }

    let mut remaining = ts;
    let seconds = remaining % 60;
    remaining /= 60;
    let minutes = remaining % 60;
    remaining /= 60;
    let hours = remaining % 24;
    let mut days = remaining / 24;

    let mut year = 1970u64;
    loop {
        let dy = days_in_year(year);
        if days < dy {
            break;
        }
        days -= dy;
        year += 1;
    }

    let leap = usize::from(is_leap(year));
    let mut month = 0usize;
    while month < 11 && days >= DAYS_IN_MONTH[leap][month] {
        days -= DAYS_IN_MONTH[leap][month];
        month += 1;
    }

    format!(
        "{year:04}-{:02}-{:02}T{hours:02}:{minutes:02}:{seconds:02}Z",
        month + 1,
        days + 1
    )
}

// ---------------------------------------------------------------------------
// Feed response types
// ---------------------------------------------------------------------------

/// JSON response body for `GET /scp/broadcast/<routing_id>/feed`.
///
/// Contains the context ID, the primary author DID (from the first message
/// in the response, or the projected context's author), and an array of
/// decrypted broadcast messages.
///
/// See spec section 18.11.3.
#[derive(Debug, Clone, Serialize)]
pub struct FeedResponse {
    /// The hex-encoded context ID that this feed belongs to.
    pub context_id: String,
    /// The DID of the broadcast context's primary author.
    ///
    /// Derived from the first message in the response. If no messages are
    /// present, this is an empty string.
    pub author_did: String,
    /// Array of decrypted broadcast messages, ordered oldest-first.
    pub messages: Vec<FeedMessage>,
}

/// A single decrypted broadcast message in a [`FeedResponse`].
///
/// Each message has been deserialized from `MessagePack` ([`BroadcastEnvelope`])
/// and decrypted with the epoch-matched broadcast key. The content is
/// base64-encoded for JSON transport.
///
/// Includes all envelope metadata fields per §5.14.5 (issue #352).
///
/// See spec section 18.11.3.
#[derive(Debug, Clone, Serialize)]
pub struct FeedMessage {
    /// The hex-encoded blob ID (SHA-256 hash) identifying this message.
    pub id: String,
    /// The context ID this message belongs to.
    pub context_id: String,
    /// The DID of the author who sealed this broadcast envelope.
    pub author_did: String,
    /// The per-author monotonic sequence number (§5.14.5).
    pub sequence: u64,
    /// Unix timestamp in milliseconds when the message was sealed.
    pub timestamp: u64,
    /// The broadcast key epoch used to encrypt this message.
    pub key_epoch: u64,
    /// ISO 8601 UTC timestamp when the relay stored this blob.
    pub published_at: String,
    /// Base64-encoded decrypted content.
    pub content: String,
}

/// Query parameters for `GET /scp/broadcast/<routing_id>/feed`.
///
/// - `since` — Optional hex-encoded blob ID. When present, only messages
///   stored after that blob are returned (exclusive).
/// - `limit` — Maximum number of messages to return (default 20, max 100).
///
/// See spec section 18.11.3.
#[derive(Debug, Clone, Deserialize)]
pub struct FeedQuery {
    /// Hex-encoded blob ID. Only messages stored after this blob are returned.
    pub since: Option<String>,
    /// Maximum number of messages (default 20, max 100).
    pub limit: Option<u32>,
}

// ---------------------------------------------------------------------------
// Feed handler
// ---------------------------------------------------------------------------

/// Default number of messages returned when `limit` is not specified.
const DEFAULT_FEED_LIMIT: u32 = 20;

/// Maximum allowed value for the `limit` query parameter.
const MAX_FEED_LIMIT: u32 = 100;

/// Decrypts stored blobs into [`FeedMessage`] values.
///
/// For each blob, deserializes the `MessagePack`-encoded [`BroadcastEnvelope`],
/// looks up the epoch-matched broadcast key, and decrypts the content.
/// Blobs that fail deserialization or decryption are logged at `warn` level
/// and skipped. Returns the messages and the blob ID of the last successfully
/// decrypted message (for the `ETag` header).
fn decrypt_blobs(
    blobs: &[scp_transport::native::storage::StoredBlob],
    keys: &HashMap<u64, BroadcastKey>,
) -> (Vec<FeedMessage>, Option<[u8; 32]>) {
    let mut messages = Vec::with_capacity(blobs.len());
    let mut latest_blob_id: Option<[u8; 32]> = None;

    for stored in blobs {
        // Unwrap OuterEnvelope (transport layer), then deserialize BroadcastEnvelope.
        let Some(inner_bytes) = unwrap_outer_envelope(&stored.blob) else {
            continue;
        };
        let envelope: BroadcastEnvelope = match rmp_serde::from_slice(&inner_bytes) {
            Ok(env) => env,
            Err(e) => {
                tracing::warn!(
                    blob_id = hex_encode(&stored.blob_id),
                    error = %e,
                    "failed to deserialize BroadcastEnvelope, skipping"
                );
                continue;
            }
        };

        // Find the matching broadcast key for this epoch.
        let Some(key) = keys.get(&envelope.key_epoch) else {
            tracing::warn!(
                blob_id = hex_encode(&stored.blob_id),
                epoch = envelope.key_epoch,
                "no broadcast key for epoch, skipping"
            );
            continue;
        };

        // Decrypt.
        let plaintext = match open_broadcast_trusted(key, &envelope) {
            Ok(pt) => pt,
            Err(e) => {
                tracing::warn!(
                    blob_id = hex_encode(&stored.blob_id),
                    epoch = envelope.key_epoch,
                    error = %e,
                    "decryption failed, skipping"
                );
                continue;
            }
        };

        latest_blob_id = Some(stored.blob_id);

        messages.push(FeedMessage {
            id: hex_encode(&stored.blob_id),
            context_id: envelope.context_id,
            author_did: envelope.author_did,
            sequence: envelope.sequence,
            timestamp: envelope.timestamp,
            key_epoch: envelope.key_epoch,
            published_at: unix_to_iso8601(stored.stored_at),
            content: BASE64.encode(&plaintext),
        });
    }

    (messages, latest_blob_id)
}

/// Axum handler for `GET /scp/broadcast/<routing_id>/feed`.
///
/// Looks up the projected context by routing ID, queries stored blobs,
/// deserializes each blob as a [`BroadcastEnvelope`], decrypts it with the
/// epoch-matched broadcast key, and returns the result as a JSON
/// [`FeedResponse`]. Blobs that fail deserialization or decryption are
/// logged and skipped (not a 500).
///
/// # Headers
///
/// - `Cache-Control: public, max-age=30, stale-while-revalidate=300`
/// - `ETag: "<latest_blob_id_hex>"` (the blob ID of the last message)
///
/// # Cursor expiry
///
/// When a `since` blob ID refers to a blob that has expired or been purged,
/// the feed returns **empty** (no messages) rather than the full feed. Clients
/// should treat an empty response to a previously-valid cursor as a signal to
/// reset their cursor (omit `since`) and re-fetch from the beginning.
///
/// A `since` blob ID that belongs to a different context returns **400**.
///
/// # Errors
///
/// - **404** — Unknown routing ID (no projected context registered).
/// - **400** — Invalid routing ID hex, invalid `since` blob ID hex, or
///   `since` blob belongs to a different context.
///
/// See spec section 18.11.3.
#[allow(clippy::too_many_lines)]
pub async fn feed_handler(
    State(state): State<Arc<NodeState>>,
    Path(routing_id_hex): Path<String>,
    Query(params): Query<FeedQuery>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    // Parse routing_id from hex.
    let Some(routing_id) = hex_decode(&routing_id_hex) else {
        return ApiError::bad_request("invalid routing_id hex").into_response();
    };

    // Look up projected context.
    let projected_contexts = state.projected_contexts.read().await;
    let Some(projected) = projected_contexts.get(&routing_id) else {
        return ApiError::not_found("unknown routing_id").into_response();
    };

    // Extract context_id, keys, and auth-related fields before dropping the read lock.
    let context_id = projected.context_id.clone();
    let admission = projected.admission;
    let projection_policy = projected.projection_policy.clone();
    // We need a snapshot of the keys to avoid holding the lock during async I/O.
    let keys: HashMap<u64, BroadcastKey> = projected.keys.clone();
    // Extract UCAN validation state for full crypto verification.
    let validation_state = UcanValidationState {
        member_keys: projected.member_keys.clone(),
        revoked_tokens: projected.revoked_tokens.keys().cloned().collect(),
        routing_id_hex: routing_id_hex.clone(),
    };
    drop(projected_contexts);

    // Enforce projection auth. Feed endpoint uses the default rule (no
    // per-author override) since the feed may contain messages from
    // multiple authors.
    let rule = effective_projection_rule(admission, projection_policy.as_ref(), None);
    if let Err(resp) = check_projection_auth(
        &headers,
        &context_id,
        rule,
        Some(&validation_state),
        &state.projection_ucan_cache,
    ) {
        return *resp;
    }

    // Resolve `since` parameter: if a blob_id hex is provided, look it up
    // to get its stored_at timestamp for the query filter.
    let since_ts: Option<u64> = if let Some(ref since_hex) = params.since {
        let Some(since_blob_id) = hex_decode(since_hex) else {
            return ApiError::bad_request("invalid since blob_id hex").into_response();
        };
        // Look up the blob to get its stored_at timestamp.
        match state.blob_storage.get(&since_blob_id).await {
            Ok(Some(blob)) => {
                // Verify the blob belongs to this routing_id to prevent
                // cross-context timestamp oracle (BLACK-HTTP-005).
                if blob.routing_id != routing_id {
                    return ApiError::bad_request("since blob_id does not belong to this context")
                        .into_response();
                }
                Some(blob.stored_at)
            }
            Ok(None) => {
                // Blob expired or purged — return empty feed rather than all
                // messages. Returning all would be a surprising behavior change
                // when a previously-valid cursor expires.
                Some(u64::MAX)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    since_blob_id = since_hex,
                    "failed to look up since blob"
                );
                // Storage error — conservative: return empty feed.
                Some(u64::MAX)
            }
        }
    } else {
        None
    };

    // Clamp limit.
    let limit = params
        .limit
        .unwrap_or(DEFAULT_FEED_LIMIT)
        .min(MAX_FEED_LIMIT);

    // Query blobs.
    let cursor = since_ts.map_or(QueryCursor::All, QueryCursor::Since);
    let blobs = match state
        .blob_storage
        .query(
            &routing_id,
            cursor,
            scp_transport::native::storage::LifetimeFilter::Any,
            limit,
        )
        .await
    {
        Ok(blobs) => blobs,
        Err(e) => {
            tracing::error!(
                error = %e,
                routing_id = routing_id_hex,
                "blob storage query failed"
            );
            return ApiError::internal_error("storage error").into_response();
        }
    };

    // Decrypt each blob into a FeedMessage.
    let (mut messages, latest_blob_id) = decrypt_blobs(&blobs, &keys);

    // Per-author override filtering: if any per-author override makes an
    // author's content Gated (or stricter than the default rule), filter
    // out their messages when the request lacks valid auth. This prevents
    // the feed from leaking per-author-gated content to unauthenticated
    // clients.
    //
    // Pre-compute auth decisions for each distinct ProjectionRule found
    // in the overrides. This parses the UCAN at most once per distinct
    // rule instead of re-parsing per message in the retain loop.
    // ProjectionRule has only 3 variants, so we check each at most once.
    if let Some(ref policy) = projection_policy
        && !policy.overrides.is_empty()
    {
        // Pre-compute auth result for each ProjectionRule variant that
        // appears in the overrides. The default rule already passed auth
        // above, so we mark it as authorized. For other rules, we call
        // check_projection_auth once per distinct variant.
        let auth_public = true; // Public never requires auth
        let mut auth_gated: Option<bool> = None;
        let mut auth_author_choice: Option<bool> = None;

        // Mark the default rule as already authorized.
        match rule {
            ProjectionRule::Public => {} // auth_public is already true
            ProjectionRule::Gated => {
                auth_gated = Some(true);
            }
            ProjectionRule::AuthorChoice => {
                auth_author_choice = Some(true);
            }
        }

        // Pre-compute only the rules that actually appear in overrides
        // and haven't been computed yet.
        for ov in &policy.overrides {
            if ov.rule == ProjectionRule::Gated && auth_gated.is_none() {
                auth_gated = Some(
                    check_projection_auth(
                        &headers,
                        &context_id,
                        ProjectionRule::Gated,
                        Some(&validation_state),
                        &state.projection_ucan_cache,
                    )
                    .is_ok(),
                );
            } else if ov.rule == ProjectionRule::AuthorChoice && auth_author_choice.is_none() {
                auth_author_choice = Some(
                    check_projection_auth(
                        &headers,
                        &context_id,
                        ProjectionRule::AuthorChoice,
                        Some(&validation_state),
                        &state.projection_ucan_cache,
                    )
                    .is_ok(),
                );
            }
            // ProjectionRule::Public is always authorized; already-computed
            // rules are skipped by the is_none() guards above.
        }

        messages.retain(|msg| {
            let author_rule =
                effective_projection_rule(admission, Some(policy), Some(&msg.author_did));
            match author_rule {
                ProjectionRule::Public => auth_public,
                ProjectionRule::Gated => auth_gated.unwrap_or(false),
                ProjectionRule::AuthorChoice => auth_author_choice.unwrap_or(false),
            }
        });
    }

    // Determine author_did for the top-level response.
    let author_did = messages.first().map_or_default(|m| m.author_did.clone());

    let response = FeedResponse {
        context_id,
        author_did,
        messages,
    };

    // Build response with caching headers. Gated contexts use `private`
    // to prevent shared caches from serving authenticated content to
    // unauthorized clients.
    let etag = latest_blob_id.map_or_default(|id| format!("\"{}\"", hex_encode(&id)));

    // If any per-author override exists, the response content varies based on
    // auth state — use `private` even if the default rule is Public.
    let has_per_author_overrides = projection_policy
        .as_ref()
        .is_some_and(|p| !p.overrides.is_empty());

    let cache_control = match rule {
        ProjectionRule::Public if !has_per_author_overrides => {
            "public, max-age=30, stale-while-revalidate=300"
        }
        _ => "private, max-age=30",
    };

    let mut resp_headers = axum::http::HeaderMap::new();
    resp_headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static(cache_control),
    );
    if let (false, Ok(val)) = (etag.is_empty(), axum::http::HeaderValue::from_str(&etag)) {
        resp_headers.insert(header::ETAG, val);
    }

    (StatusCode::OK, resp_headers, Json(response)).into_response()
}

// ---------------------------------------------------------------------------
// Per-message handler
// ---------------------------------------------------------------------------

/// Axum handler for `GET /scp/broadcast/<routing_id>/messages/<blob_id>`.
///
/// Retrieves a single stored blob, deserializes it as a [`BroadcastEnvelope`],
/// decrypts it with the epoch-matched broadcast key, and returns the result
/// as a JSON [`FeedMessage`].
///
/// # Headers
///
/// - `Cache-Control: public, immutable, max-age=31536000` — broadcast
///   messages are content-addressed and never change.
/// - `ETag: "<blob_id_hex>"` — enables conditional GET.
///
/// # Conditional GET
///
/// If the client sends `If-None-Match: "<blob_id_hex>"`, the server returns
/// **304 Not Modified** with no body, saving bandwidth for repeated fetches
/// of the same message.
///
/// # Errors
///
/// - **400** — Invalid hex in `routing_id` or `blob_id` path segment.
/// - **404** — Unknown routing ID (no projected context registered) or
///   unknown blob ID (not in storage or routing ID mismatch).
/// - **410** — Content revoked (epoch key purged after a `Full`-scope
///   governance ban).
/// - **404** — Decryption failure (corrupt envelope or AEAD open failure).
///   Returns the same `NOT_FOUND` response as an unknown blob to prevent
///   a decryption oracle (attacker cannot distinguish "exists but corrupt"
///   from "does not exist").
///
/// See spec section 18.11.4.
#[allow(clippy::too_many_lines)]
pub async fn message_handler(
    State(state): State<Arc<NodeState>>,
    Path((routing_id_hex, blob_id_hex_raw)): Path<(String, String)>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    // Normalize blob_id_hex to lowercase for consistent ETag generation.
    let blob_id_hex = blob_id_hex_raw.to_ascii_lowercase();

    // Parse routing_id from hex.
    let Some(routing_id) = hex_decode(&routing_id_hex) else {
        return ApiError::bad_request("invalid routing_id hex").into_response();
    };

    // Parse blob_id from hex.
    let Some(blob_id) = hex_decode(&blob_id_hex) else {
        return ApiError::bad_request("invalid blob_id hex").into_response();
    };

    // Look up projected context (before conditional GET to avoid
    // cross-context blob existence oracle — BLACK-HTTP-005).
    let projected_contexts = state.projected_contexts.read().await;
    let Some(projected) = projected_contexts.get(&routing_id) else {
        return ApiError::not_found("unknown routing_id").into_response();
    };

    // Snapshot keys and auth-related fields before dropping the read lock.
    let context_id = projected.context_id.clone();
    let admission = projected.admission;
    let projection_policy = projected.projection_policy.clone();
    let keys: HashMap<u64, BroadcastKey> = projected.keys.clone();
    let validation_state = UcanValidationState {
        member_keys: projected.member_keys.clone(),
        revoked_tokens: projected.revoked_tokens.keys().cloned().collect(),
        routing_id_hex: routing_id_hex.clone(),
    };
    drop(projected_contexts);

    // Pre-auth check with default rule (before we know the author). For
    // gated contexts this rejects unauthenticated requests early. The
    // per-author override is checked after decryption reveals the author DID.
    let default_rule = effective_projection_rule(admission, projection_policy.as_ref(), None);
    if matches!(
        default_rule,
        ProjectionRule::Gated | ProjectionRule::AuthorChoice
    ) && let Err(resp) = check_projection_auth(
        &headers,
        &context_id,
        default_rule,
        Some(&validation_state),
        &state.projection_ucan_cache,
    ) {
        return *resp;
    }

    // Fetch the blob from storage.
    let stored = match state.blob_storage.get(&blob_id).await {
        Ok(Some(blob)) => blob,
        Ok(None) => {
            return ApiError::not_found("unknown blob_id").into_response();
        }
        Err(e) => {
            tracing::error!(
                error = %e,
                blob_id = blob_id_hex,
                "blob storage get failed"
            );
            return ApiError::internal_error("storage error").into_response();
        }
    };

    // Verify the blob belongs to this routing_id. This MUST happen before
    // the conditional GET check to prevent a cross-context blob existence
    // oracle (BLACK-HTTP-005): without this ordering, an attacker could
    // send If-None-Match with a blob_id from routing_A to routing_B and
    // receive 304 (confirming blob existence) instead of 404.
    if stored.routing_id != routing_id {
        return ApiError::not_found("unknown blob_id").into_response();
    }

    // Conditional GET: check If-None-Match header. Placed after both
    // routing_id validation and blob ownership verification so that
    // unknown routing IDs and cross-context probes always get 404.
    if let Some(inm) = headers.get(header::IF_NONE_MATCH)
        && let Ok(inm_str) = inm.to_str()
    {
        let expected_etag = format!("\"{blob_id_hex}\"");
        if inm_str == expected_etag {
            return StatusCode::NOT_MODIFIED.into_response();
        }
    }

    // Unwrap OuterEnvelope, then deserialize BroadcastEnvelope from MessagePack.
    let Some(inner_bytes) = unwrap_outer_envelope(&stored.blob) else {
        return ApiError::not_found("unknown blob_id").into_response();
    };
    let envelope: BroadcastEnvelope = match rmp_serde::from_slice(&inner_bytes) {
        Ok(env) => env,
        Err(e) => {
            tracing::warn!(
                error = %e,
                blob_id = blob_id_hex,
                "failed to deserialize BroadcastEnvelope"
            );
            // Return 404 (not 500) to prevent a decryption oracle — the
            // response must be indistinguishable from "blob not found".
            return ApiError::not_found("unknown blob_id").into_response();
        }
    };

    // Per-author override: the envelope exposes `author_did` without
    // requiring decryption (it's in the MessagePack header, not the
    // ciphertext). Check per-author auth BEFORE decrypting — authenticate
    // before processing is a fundamental security principle.
    let effective_rule = effective_projection_rule(
        admission,
        projection_policy.as_ref(),
        Some(&envelope.author_did),
    );
    if effective_rule != default_rule
        && let Err(resp) = check_projection_auth(
            &headers,
            &context_id,
            effective_rule,
            Some(&validation_state),
            &state.projection_ucan_cache,
        )
    {
        return *resp;
    }

    // Find the matching broadcast key for this epoch. A missing key
    // indicates the epoch was purged after a Full-scope governance ban
    // (intentional revocation) — return 410 Gone rather than 500.
    let Some(key) = keys.get(&envelope.key_epoch) else {
        tracing::warn!(
            blob_id = blob_id_hex,
            epoch = envelope.key_epoch,
            "no broadcast key for epoch (likely purged after governance ban)"
        );
        return ApiError::gone("content revoked").into_response();
    };

    // Decrypt.
    let plaintext = match open_broadcast_trusted(key, &envelope) {
        Ok(pt) => pt,
        Err(e) => {
            tracing::warn!(
                error = %e,
                blob_id = blob_id_hex,
                epoch = envelope.key_epoch,
                "decryption failed"
            );
            // Return 404 (not 500) to prevent a decryption oracle — the
            // response must be indistinguishable from "blob not found".
            return ApiError::not_found("unknown blob_id").into_response();
        }
    };

    let message = FeedMessage {
        id: hex_encode(&stored.blob_id),
        context_id: envelope.context_id,
        author_did: envelope.author_did,
        sequence: envelope.sequence,
        timestamp: envelope.timestamp,
        key_epoch: envelope.key_epoch,
        published_at: unix_to_iso8601(stored.stored_at),
        content: BASE64.encode(&plaintext),
    };

    // Build response with immutable caching headers. Gated contexts use
    // `private` to prevent shared caches from serving authenticated
    // content to unauthorized clients.
    let cache_control = match effective_rule {
        ProjectionRule::Public => "public, immutable, max-age=31536000",
        ProjectionRule::Gated | ProjectionRule::AuthorChoice => {
            "private, immutable, max-age=31536000"
        }
    };

    let mut resp_headers = axum::http::HeaderMap::new();
    resp_headers.insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static(cache_control),
    );
    let etag = format!("\"{blob_id_hex}\"");
    if let Ok(val) = axum::http::HeaderValue::from_str(&etag) {
        resp_headers.insert(header::ETAG, val);
    }

    (StatusCode::OK, resp_headers, Json(message)).into_response()
}

// ---------------------------------------------------------------------------
// Site endpoint handler (§18.11.10)
// ---------------------------------------------------------------------------

/// Security headers applied to all site responses.
///
/// See spec §18.11.10 for the full required set.
fn site_security_headers(csp: &str) -> axum::http::HeaderMap {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(
        axum::http::header::HeaderName::from_static("x-content-type-options"),
        axum::http::HeaderValue::from_static("nosniff"),
    );
    // CSP may be dynamic, so we handle the fallible conversion.
    // On encoding failure, fall back to the restrictive default CSP rather
    // than silently omitting the header (which would leave the page unprotected).
    let csp_val = axum::http::HeaderValue::from_str(csp).unwrap_or_else(|_| {
        tracing::warn!("CSP override failed encoding, using default");
        axum::http::HeaderValue::from_static("default-src 'self'")
    });
    headers.insert(
        axum::http::header::HeaderName::from_static("content-security-policy"),
        csp_val,
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-frame-options"),
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        axum::http::header::STRICT_TRANSPORT_SECURITY,
        axum::http::HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("cross-origin-opener-policy"),
        axum::http::HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("cross-origin-embedder-policy"),
        axum::http::HeaderValue::from_static("require-corp"),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("permissions-policy"),
        axum::http::HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=()",
        ),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("referrer-policy"),
        axum::http::HeaderValue::from_static("same-origin"),
    );
    headers
}

/// Resolves a requested site path to a [`PathEntry`] in the deploy's
/// [`PathIndex`], applying standard static-host clean-URL fallbacks.
///
/// Resolution depends on whether the request carried a trailing slash. A
/// trailing slash is an explicit directory request (as on nginx/Apache), so the
/// extensionless `.html` candidate is skipped for it — the directory index
/// wins. Resolution order (first hit wins):
///
/// **Non-trailing-slash request** (e.g. `/white-paper`, `/docs`):
/// 1. **Exact** — the requested path as-is (the only behavior prior to the
///    clean-URL fallback).
/// 2. **Extensionless `.html`** — `<path>.html` (e.g. `/white-paper` →
///    `/white-paper.html`).
/// 3. **Directory index** — `<path>/index.html` (e.g. `/docs` →
///    `/docs/index.html`).
///
/// **Trailing-slash request** (e.g. `/docs/`):
/// 1. **Exact** — the requested path as-is (rejected by `ContentPath::new`,
///    which disallows a trailing slash, so this is effectively skipped).
/// 2. **Directory index** — `<dir>/index.html`, where `<dir>` is the request
///    with its single trailing slash removed (e.g. `/docs/` →
///    `/docs/index.html`). The `<dir>.html` candidate is NOT tried, matching
///    conventional static hosts: a trailing slash names the directory, so its
///    index is served even when a sibling `<dir>.html` also exists.
///
/// Every candidate — including the exact match — is constructed through
/// [`ContentPath::new`], so traversal (`..`), control characters, trailing
/// slashes, and every other invalid form are rejected by the same validation
/// the rest of the path index relies on. An invalid candidate is skipped (not
/// an error); the next candidate is tried. The lookup is purely in-memory
/// against the supplied [`PathIndex`] — no filesystem access.
///
/// Returns the resolved [`PathEntry`] borrowed from `index`, or `None` if no
/// candidate is both a valid [`ContentPath`] and present in the index.
///
/// `with_slash` is the requested path with a leading `/` already prepended. It
/// is NOT pre-validated: directory-style requests carry a trailing slash
/// (e.g. `/docs/`), which is not a valid [`ContentPath`] but is a legitimate
/// directory-index request. Each candidate is validated independently via
/// [`ContentPath::new`].
///
/// The root request (empty path or `/`) is resolved by the caller to
/// `index_path` before reaching this function, so it is never double-resolved
/// here.
///
/// See spec §10.12.11.
fn resolve_site_entry<'a>(index: &'a PathIndex, with_slash: &str) -> Option<&'a PathEntry> {
    // 1. Exact match. `with_slash` may itself be invalid (e.g. a trailing-slash
    //    directory request); `ContentPath::new` rejects those, and the lookup
    //    is simply skipped in favor of the fallback candidates below.
    if let Ok(exact) = ContentPath::new(with_slash)
        && let Some(entry) = index.get(&exact)
    {
        return Some(entry);
    }

    // Whether the request explicitly names a directory (trailing slash). The
    // root `/` is never reached here — the caller maps it to `index_path` — so
    // a trailing slash here always denotes a non-root directory request.
    let is_directory_request = with_slash.ends_with('/');

    // The directory base: the requested path with a single trailing slash
    // removed. For a non-slash path this is the path itself.
    let dir_base = with_slash.strip_suffix('/').unwrap_or(with_slash);

    // 2. Extensionless `<path>.html`. Skipped for an explicit directory request
    //    (trailing slash): a trailing slash names the directory, so the index
    //    must win over a sibling `<dir>.html` — matching nginx/Apache. For a
    //    non-slash request, `dir_base` is the path itself.
    if !is_directory_request
        && let Ok(html_candidate) = ContentPath::new(format!("{dir_base}.html"))
        && let Some(entry) = index.get(&html_candidate)
    {
        return Some(entry);
    }

    // 3. Directory index `<dir>/index.html`.
    if let Ok(index_candidate) = ContentPath::new(format!("{dir_base}/index.html"))
        && let Some(entry) = index.get(&index_candidate)
    {
        return Some(entry);
    }

    None
}

/// Axum handler for `GET /scp/broadcast/<routing_id>/site/*path`.
///
/// Resolves the path in the current deploy's `PathIndex`, fetches the blob,
/// decrypts it, deserializes as [`BroadcastContent`], and returns the raw
/// body with the declared `Content-Type` and security headers.
///
/// # Cache Behavior
///
/// For public contexts:
/// - `immutable=true`: `Cache-Control: public, immutable, max-age=31536000`
/// - `immutable=false`: `Cache-Control: public, max-age=0, must-revalidate`
///   with `ETag: "<deploy_id>:<content_hash>"`
///
/// For gated/author-choice contexts:
/// - `immutable=true`: `Cache-Control: private, immutable, max-age=31536000`
/// - `immutable=false`: `Cache-Control: private, max-age=0, must-revalidate`
///   with `ETag: "<deploy_id>:<content_hash>"`
///
/// - 404: `Cache-Control: no-store`
///
/// See spec §18.11.10.
#[allow(clippy::too_many_lines)]
pub async fn site_handler(
    State(state): State<Arc<NodeState>>,
    Path((routing_id_hex, site_path)): Path<(String, String)>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    // Parse routing_id from hex.
    let Some(routing_id) = hex_decode(&routing_id_hex) else {
        return ApiError::bad_request("invalid routing_id hex").into_response();
    };

    // Look up projected context.
    let projected_contexts = state.projected_contexts.read().await;
    let Some(projected) = projected_contexts.get(&routing_id) else {
        return not_found_no_store();
    };

    // Check site config exists.
    let Some(ref site_config) = projected.site_config else {
        return not_found_no_store();
    };

    let csp = site_config.csp_override.as_deref().unwrap_or(DEFAULT_CSP);

    // Snapshot auth state.
    let context_id = projected.context_id.clone();
    let admission = projected.admission;
    let projection_policy = projected.projection_policy.clone();
    let keys: HashMap<u64, BroadcastKey> = projected.keys.clone();
    let validation_state = UcanValidationState {
        member_keys: projected.member_keys.clone(),
        revoked_tokens: projected.revoked_tokens.keys().cloned().collect(),
        routing_id_hex: routing_id_hex.clone(),
    };
    let index_path = site_config.index_path.clone();
    let csp_owned = csp.to_owned();

    // Load current deploy (lock-free).
    let deploy_guard = projected.path_index.load();
    let deploy_snapshot = (**deploy_guard).clone();
    drop(deploy_guard);
    drop(projected_contexts);

    // Auth check (default rule, no per-author override for site endpoints).
    let rule = effective_projection_rule(admission, projection_policy.as_ref(), None);
    if let Err(resp) = check_projection_auth(
        &headers,
        &context_id,
        rule,
        Some(&validation_state),
        &state.projection_ucan_cache,
    ) {
        return *resp;
    }

    let Some(deploy_state) = deploy_snapshot else {
        return not_found_no_store();
    };

    // Resolve the requested path to a path-index entry.
    //
    // The root request (empty path or `/`) maps directly to the configured
    // `index_path` (no clean-URL fallback — it is already the directory index).
    // Every other request goes through `resolve_site_entry`, which tries the
    // exact path, then the extensionless `<path>.html`, then the directory
    // index `<dir>/index.html`. Every candidate is validated via
    // `ContentPath::new`, so traversal and other invalid forms never resolve.
    let entry = if site_path.is_empty() || site_path == "/" {
        let Some(entry) = deploy_state.index.get(&index_path) else {
            return not_found_no_store();
        };
        entry
    } else {
        let with_slash = if site_path.starts_with('/') {
            site_path.clone()
        } else {
            format!("/{site_path}")
        };
        let Some(entry) = resolve_site_entry(&deploy_state.index, &with_slash) else {
            return not_found_no_store();
        };
        entry
    };
    let blob_id = &entry.blob_id;

    // Conditional GET (pre-decrypt). Mutable assets carry an
    // `"<deploy_id>:<content_hash>"` ETag; if the client revalidates with a
    // matching `If-None-Match`, answer 304 BEFORE fetching and decrypting the
    // blob (avoids a decryption-amplification vector). The content hash is
    // captured in the path index at commit time, so this never decrypts.
    //
    // Gated on `!entry.immutable` to exactly reproduce the original
    // post-decrypt behavior: immutable assets emit no revalidation ETag and
    // were never 304'd here.
    if !entry.immutable
        && let Some(inm) = headers.get(axum::http::header::IF_NONE_MATCH)
        && let Ok(inm_str) = inm.to_str()
    {
        let candidate_etag = format!("\"{}:{}\"", deploy_state.deploy_id, entry.content_hash);
        if inm_str == candidate_etag {
            // Reproduce the exact headers the 200/post-decrypt 304 path
            // emits for a mutable asset: security headers + Content-Type +
            // revalidate Cache-Control + ETag. Content-Type is captured in the
            // path index at commit time so this never decrypts.
            let mut resp_headers = site_security_headers(&csp_owned);
            let content_type = entry
                .content_type
                .as_deref()
                .unwrap_or("application/octet-stream");
            if let Ok(val) = axum::http::HeaderValue::from_str(content_type) {
                resp_headers.insert(axum::http::header::CONTENT_TYPE, val);
            }
            let revalidate_cache = match rule {
                ProjectionRule::Public => "public, max-age=0, must-revalidate",
                _ => "private, max-age=0, must-revalidate",
            };
            resp_headers.insert(
                axum::http::header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static(revalidate_cache),
            );
            if let Ok(val) = axum::http::HeaderValue::from_str(&candidate_etag) {
                resp_headers.insert(axum::http::header::ETAG, val);
            }
            return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
        }
    }

    // Fetch blob from storage.
    let stored = match state.blob_storage.get(blob_id).await {
        Ok(Some(blob)) => blob,
        Ok(None) => return not_found_no_store(),
        Err(e) => {
            tracing::warn!(
                error = %e,
                blob_id = hex_encode(blob_id),
                "blob storage get failed for site path"
            );
            return not_found_no_store();
        }
    };

    // Unwrap OuterEnvelope, then deserialize BroadcastEnvelope.
    let Some(inner_bytes) = unwrap_outer_envelope(&stored.blob) else {
        return not_found_no_store();
    };
    let envelope: BroadcastEnvelope = match rmp_serde::from_slice(&inner_bytes) {
        Ok(env) => env,
        Err(e) => {
            tracing::warn!(
                error = %e,
                blob_id = hex_encode(blob_id),
                "failed to deserialize BroadcastEnvelope for site path"
            );
            return not_found_no_store();
        }
    };

    // Find epoch key and decrypt.
    let Some(key) = keys.get(&envelope.key_epoch) else {
        tracing::warn!(
            blob_id = hex_encode(blob_id),
            epoch = envelope.key_epoch,
            "no broadcast key for epoch in site handler"
        );
        return ApiError::gone("content revoked").into_response();
    };

    let plaintext = match open_broadcast_trusted(key, &envelope) {
        Ok(pt) => pt,
        Err(e) => {
            tracing::warn!(
                error = %e,
                blob_id = hex_encode(blob_id),
                "decryption failed for site path"
            );
            return not_found_no_store();
        }
    };

    // Try to deserialize as BroadcastContent. Legacy messages (no magic)
    // are not served via site endpoints.
    let content: BroadcastContent = match deserialize_broadcast_content(&plaintext) {
        Ok(c) => c,
        Err(_) => return not_found_no_store(),
    };

    // Build response with security headers.
    let mut resp_headers = site_security_headers(&csp_owned);

    // Content-Type from metadata, defaulting to application/octet-stream.
    let content_type = content
        .metadata
        .content_type
        .as_ref()
        .map_or("application/octet-stream", |m| m.as_str());
    if let Ok(val) = axum::http::HeaderValue::from_str(content_type) {
        resp_headers.insert(axum::http::header::CONTENT_TYPE, val);
    }

    // Cache behavior based on immutability flag. Non-public rules use
    // `private` to prevent shared caches from serving authenticated content.
    if content.metadata.immutable {
        let immutable_cache = match rule {
            ProjectionRule::Public => "public, immutable, max-age=31536000",
            ProjectionRule::Gated | ProjectionRule::AuthorChoice => {
                "private, immutable, max-age=31536000"
            }
        };
        resp_headers.insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static(immutable_cache),
        );
    } else {
        let revalidate_cache = match rule {
            ProjectionRule::Public => "public, max-age=0, must-revalidate",
            _ => "private, max-age=0, must-revalidate",
        };
        resp_headers.insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static(revalidate_cache),
        );
        // ETag: "<deploy_id>:<content_hash>"
        let etag_value = if let Some(ref etag) = content.metadata.etag {
            format!("\"{}:{}\"", deploy_state.deploy_id, etag)
        } else {
            let computed = scp_core::context::broadcast_content::compute_etag(&content.body);
            format!("\"{}:{}\"", deploy_state.deploy_id, computed)
        };
        if let Ok(val) = axum::http::HeaderValue::from_str(&etag_value) {
            resp_headers.insert(axum::http::header::ETAG, val);
        }

        // Conditional GET: If-None-Match.
        if let Some(inm) = headers.get(axum::http::header::IF_NONE_MATCH)
            && let Ok(inm_str) = inm.to_str()
            && inm_str == etag_value
        {
            return (StatusCode::NOT_MODIFIED, resp_headers).into_response();
        }
    }

    (StatusCode::OK, resp_headers, content.body).into_response()
}

/// Returns a 404 response with `Cache-Control: no-store` and security headers.
fn not_found_no_store() -> axum::response::Response {
    let mut headers = site_security_headers(DEFAULT_CSP);
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    (StatusCode::NOT_FOUND, headers, "not found").into_response()
}

// ---------------------------------------------------------------------------
// Virtual host routing
// ---------------------------------------------------------------------------

/// Hostname-to-routing-id mapping for virtual host routing.
pub type HostnameMap = HashMap<String, [u8; 32]>;

// ---------------------------------------------------------------------------
// Router constructors
// ---------------------------------------------------------------------------

/// Returns an axum [`Router`] serving both broadcast projection endpoints.
///
/// Mounts:
/// - `GET /scp/broadcast/{routing_id}/feed` — paginated feed of decrypted
///   messages ([`feed_handler`], spec section 18.11.3).
/// - `GET /scp/broadcast/{routing_id}/messages/{blob_id}` — single decrypted
///   message with conditional GET ([`message_handler`], spec section 18.11.4).
///
/// The router shares the node's [`NodeState`] for access to projected
/// contexts and blob storage.
///
/// See spec sections 18.11.3 and 18.11.4.
pub fn broadcast_projection_router(state: Arc<NodeState>) -> Router {
    let limiter = state.projection_rate_limiter.clone();
    Router::new()
        .route("/scp/broadcast/{routing_id}/feed", get(feed_handler))
        .route(
            "/scp/broadcast/{routing_id}/messages/{blob_id}",
            get(message_handler),
        )
        .route(
            "/scp/broadcast/{routing_id}/site/{*path}",
            get(site_handler),
        )
        .layer(axum::middleware::from_fn(move |req, next| {
            projection_rate_limit_middleware(req, next, limiter.clone())
        }))
        .with_state(state)
}

/// Middleware that enforces per-IP rate limiting on projection endpoints.
///
/// Extracts the client IP from [`axum::extract::ConnectInfo<SocketAddr>`]
/// (injected by `axum::serve` for plain HTTP, or manually for TLS connections
/// in [`crate::tls::serve_tls`]). Falls back to `0.0.0.0` if unavailable.
///
/// **Note:** This middleware currently uses the connection source IP only.
/// Per spec §18.11.6, `X-Forwarded-For` extraction MUST only be enabled when the
/// connecting IP is in a trusted-proxy allowlist. Without trusted-proxy
/// configuration, rate limiting by connection source IP is the correct
/// behavior. See <https://github.com/limn-works/scp/issues/1292>.
///
/// Returns HTTP 429 Too Many Requests when the per-IP token bucket is exhausted.
/// See spec section 18.11.6.
async fn projection_rate_limit_middleware(
    request: axum::extract::Request,
    next: axum::middleware::Next,
    limiter: scp_transport::relay::rate_limit::PublishRateLimiter,
) -> axum::response::Response {
    let ip = request
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map_or_else(
            || {
                tracing::warn!(
                    "ConnectInfo missing from request extensions; \
                     projection rate limiting falls back to shared 0.0.0.0 bucket \
                     (per-IP isolation lost)"
                );
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            },
            |ci| ci.0.ip(),
        );
    if !limiter.check(ip).await {
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded",
        )
            .into_response();
    }
    next.run(request).await
}

// ---------------------------------------------------------------------------
// Shared test helpers (pub(crate) for cross-module test reuse)
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod test_helpers {
    use super::*;

    /// The TTL every test blob is stored under.
    pub const HOUR: scp_transport::native::storage::StoredLifetime =
        scp_transport::native::storage::StoredLifetime::Ttl(3600);
    use ed25519_dalek::Signer;
    use scp_core::context::broadcast_content::{BroadcastContent, serialize_broadcast_content};
    use scp_core::crypto::sender_keys::{
        SealBroadcastParams, SigningPayloadFields, build_broadcast_signing_payload,
        encrypt_broadcast, generate_broadcast_nonce, seal_broadcast,
    };
    use scp_transport::native::storage::{BlobStorage, InMemoryBlobStorage};
    use sha2::{Digest, Sha256};

    /// Seals a broadcast envelope with test defaults for projection tests.
    pub fn test_seal(key: &BroadcastKey, payload: &[u8]) -> BroadcastEnvelope {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0xAA; 32]);
        let nonce = generate_broadcast_nonce();
        let encrypted_content = encrypt_broadcast(key, payload, &nonce, "test-ctx", 1).unwrap();
        let signature = sk.sign(
            &build_broadcast_signing_payload(&SigningPayloadFields {
                version: scp_core::envelope::SCP_PROTOCOL_VERSION,
                context_id: "test-ctx",
                author_did: key.author_did(),
                sequence: 1,
                key_epoch: key.epoch(),
                timestamp: 1_700_000_000_000,
                nonce: &nonce,
                encrypted_content: &encrypted_content,
                provenance: None,
            })
            .unwrap(),
        );
        let params = SealBroadcastParams {
            context_id: "test-ctx",
            sequence: 1,
            timestamp: 1_700_000_000_000,
            provenance: None,
            signature: signature.to_bytes(),
        };
        seal_broadcast(key, encrypted_content, &nonce, &params).unwrap()
    }

    /// Wraps raw `BroadcastEnvelope` bytes in an `OuterEnvelope` for storage,
    /// matching the format that transport produces.
    pub fn wrap_in_outer_envelope(routing_id: [u8; 32], envelope_bytes: Vec<u8>) -> Vec<u8> {
        let outer =
            scp_core::envelope::create_outer_envelope(&routing_id, None, 3600, envelope_bytes)
                .expect("test routing_id is 32 bytes");
        outer.to_bytes().expect("OuterEnvelope serialization")
    }

    /// Stores a `BroadcastContent` blob and returns its `blob_id`.
    pub async fn store_content_blob(
        storage: &InMemoryBlobStorage,
        routing_id: [u8; 32],
        key: &BroadcastKey,
        content: &BroadcastContent,
    ) -> [u8; 32] {
        let serialized = serialize_broadcast_content(content).unwrap();
        let envelope = test_seal(key, &serialized);
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();
        blob_id
    }

    /// Builds a [`PathEntry`] for a stored `BroadcastContent`, capturing the
    /// same `content_hash` (= `compute_etag(body)`) and `immutable` flag the
    /// production commit path records. Use for site/integration tests so the
    /// served `ETag` matches what a real deploy would emit.
    pub fn entry_for(blob_id: [u8; 32], content: &BroadcastContent) -> PathEntry {
        PathEntry {
            blob_id,
            content_hash: scp_core::context::broadcast_content::compute_etag(&content.body),
            immutable: content.metadata.immutable,
            content_type: content
                .metadata
                .content_type
                .as_ref()
                .map(|m| m.as_str().to_owned()),
        }
    }

    /// Builds a [`PathEntry`] from a raw blob id for path-index plumbing tests
    /// that do not exercise the HTTP serve path (no real content body).
    pub fn entry_raw(blob_id: [u8; 32]) -> PathEntry {
        PathEntry {
            blob_id,
            content_hash: String::new(),
            immutable: false,
            content_type: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::test_helpers::HOUR;
    use super::*;
    use scp_core::crypto::sender_keys::{generate_broadcast_key, rotate_broadcast_key};

    use super::test_helpers::{entry_raw, test_seal};

    // -----------------------------------------------------------------------
    // Hex helpers
    // -----------------------------------------------------------------------

    #[test]
    fn hex_encode_produces_64_char_lowercase() {
        let bytes = [0xab; 32];
        let encoded = hex_encode(&bytes);
        assert_eq!(encoded.len(), 64);
        assert_eq!(encoded, "ab".repeat(32));
    }

    #[test]
    fn hex_encode_all_zeros() {
        let bytes = [0u8; 32];
        assert_eq!(hex_encode(&bytes), "00".repeat(32));
    }

    #[test]
    fn hex_decode_roundtrip() {
        let bytes = [0xde; 32];
        let encoded = hex_encode(&bytes);
        let decoded = hex_decode(&encoded).unwrap();
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn hex_decode_rejects_wrong_length() {
        assert!(hex_decode("abcd").is_none());
        assert!(hex_decode("").is_none());
        assert!(hex_decode(&"a".repeat(63)).is_none());
        assert!(hex_decode(&"a".repeat(65)).is_none());
    }

    #[test]
    fn hex_decode_rejects_invalid_chars() {
        let mut s = "0".repeat(64);
        s.replace_range(0..1, "g"); // invalid hex char
        assert!(hex_decode(&s).is_none());
    }

    #[test]
    fn hex_decode_accepts_uppercase() {
        let lower = hex_encode(&[0xAB; 32]);
        let upper = lower.to_uppercase();
        let decoded = hex_decode(&upper).unwrap();
        assert_eq!(decoded, [0xAB; 32]);
    }

    // -----------------------------------------------------------------------
    // Timestamp formatting
    // -----------------------------------------------------------------------

    #[test]
    fn unix_to_iso8601_epoch_zero() {
        assert_eq!(unix_to_iso8601(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn unix_to_iso8601_known_timestamp() {
        // 2025-01-15T10:30:00Z = 1736937000
        assert_eq!(unix_to_iso8601(1_736_937_000), "2025-01-15T10:30:00Z");
    }

    #[test]
    fn unix_to_iso8601_y2k() {
        // 2000-01-01T00:00:00Z = 946684800
        assert_eq!(unix_to_iso8601(946_684_800), "2000-01-01T00:00:00Z");
    }

    #[test]
    fn unix_to_iso8601_leap_year_feb_29() {
        // 2024-02-29T12:00:00Z = 1709208000
        assert_eq!(unix_to_iso8601(1_709_208_000), "2024-02-29T12:00:00Z");
    }

    // -----------------------------------------------------------------------
    // decrypt_blobs
    // -----------------------------------------------------------------------

    #[test]
    fn decrypt_blobs_with_valid_envelope() {
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"hello world");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope([0xAA; 32], envelope_bytes);

        let blob_id = {
            let mut hasher = Sha256::new();
            hasher.update(&blob_bytes);
            let h: [u8; 32] = hasher.finalize().into();
            h
        };

        let stored = scp_transport::native::storage::StoredBlob {
            routing_id: [0xAA; 32],
            blob_id,
            recipient_hint: None,
            lifetime: HOUR,
            stored_at: 1_736_937_000,
            blob: blob_bytes,
        };

        let mut keys = HashMap::new();
        keys.insert(0, key);

        let (messages, latest_id) = decrypt_blobs(&[stored], &keys);
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].author_did, "did:dht:alice");
        assert_eq!(messages[0].key_epoch, 0);
        assert_eq!(messages[0].published_at, "2025-01-15T10:30:00Z");
        // Verify content is valid base64 that decodes to "hello world".
        let decoded = BASE64.decode(&messages[0].content).unwrap();
        assert_eq!(decoded, b"hello world");
        assert_eq!(latest_id, Some(blob_id));
    }

    #[test]
    fn decrypt_blobs_skips_invalid_msgpack() {
        let stored = scp_transport::native::storage::StoredBlob {
            routing_id: [0xAA; 32],
            blob_id: [0xBB; 32],
            recipient_hint: None,
            lifetime: HOUR,
            stored_at: 100,
            blob: vec![0xFF, 0xFE], // invalid MessagePack
        };

        let keys = HashMap::new();
        let (messages, latest_id) = decrypt_blobs(&[stored], &keys);
        assert!(messages.is_empty());
        assert!(latest_id.is_none());
    }

    #[test]
    fn decrypt_blobs_skips_missing_epoch_key() {
        let key = generate_broadcast_key("did:dht:alice");
        let envelope = test_seal(&key, b"secret");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope([0xAA; 32], envelope_bytes);

        let stored = scp_transport::native::storage::StoredBlob {
            routing_id: [0xAA; 32],
            blob_id: [0xCC; 32],
            recipient_hint: None,
            lifetime: HOUR,
            stored_at: 100,
            blob: blob_bytes,
        };

        // Provide keys for epoch 1 only, envelope is epoch 0.
        let (rotated_key, _) = rotate_broadcast_key(&key, 1000).unwrap();
        let mut keys = HashMap::new();
        keys.insert(1, rotated_key);

        let (messages, latest_id) = decrypt_blobs(&[stored], &keys);
        assert!(messages.is_empty());
        assert!(latest_id.is_none());
    }

    // -----------------------------------------------------------------------
    // Feed handler integration tests (via axum test harness)
    // -----------------------------------------------------------------------

    use std::net::SocketAddr;
    use std::time::Instant;

    use axum::body::Body;
    use axum::http::{Request, StatusCode as HttpStatus};
    use http_body_util::BodyExt;
    use scp_transport::native::storage::{BlobStorageBackend, InMemoryBlobStorage};
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    use crate::http::NodeState;

    /// Creates a test `NodeState` with the given projected contexts and
    /// blob storage.
    fn test_state_with(
        projected: HashMap<[u8; 32], ProjectedContext>,
        storage: InMemoryBlobStorage,
    ) -> Arc<NodeState> {
        test_state_with_rate(projected, storage, 1000)
    }

    /// Creates a test `NodeState` with the given projected contexts,
    /// blob storage, and projection rate limit.
    fn test_state_with_rate(
        projected: HashMap<[u8; 32], ProjectedContext>,
        storage: InMemoryBlobStorage,
        rate_limit: u32,
    ) -> Arc<NodeState> {
        Arc::new(NodeState {
            did: "did:dht:test".to_owned(),
            live_state: crate::LiveSlot::new(crate::NodePublishedState {
                relay: crate::published_state::test_relay("wss://localhost/scp/v1"),
                record: None,
                document: scp_did::DidDocument {
                    context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
                    id: "did:dht:test".to_owned(),
                    verification_method: vec![],
                    authentication: vec![],
                    assertion_method: vec![],
                    also_known_as: vec![],
                    service: vec![],
                },
            }),
            broadcast_contexts: RwLock::new(HashMap::new()),
            relay_addr: "127.0.0.1:9000".parse::<SocketAddr>().unwrap(),
            bridge_secret: zeroize::Zeroizing::new([0u8; 32]),
            dev_token: None,
            dev_bind_addr: None,
            projected_contexts: RwLock::new(projected),
            blob_storage: Arc::new(BlobStorageBackend::from(storage)),
            relay_config: scp_transport::native::server::RelayConfig::defaults(
                scp_transport::relay::push_gate::LiveRelayUrl::new(
                    scp_transport::relay::push_gate::PushReservation::new(
                        "ws://127.0.0.1:9000/scp/v1",
                    )
                    .unwrap(),
                ),
            ),
            start_time: Instant::now(),
            http_bind_addr: Some(SocketAddr::from(([0, 0, 0, 0], 8443))),
            prebound_public: std::sync::Mutex::new(None),
            own_addresses: None,
            shutdown_token: tokio_util::sync::CancellationToken::new(),
            cors_origins: None,
            projection_rate_limiter: scp_transport::relay::rate_limit::PublishRateLimiter::new(
                rate_limit,
                scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
            projection_ucan_cache: std::sync::RwLock::new(ProjectionUcanCache::new()),
            tls_config: None,
            cert_resolver: None,
            connection_tracker: scp_transport::relay::rate_limit::new_connection_tracker(),
            subscription_registry: scp_transport::relay::subscription::new_registry(),
            acme_challenges: None,
            hostname_index: RwLock::new(HashMap::new()),
            default_site_routing_id: std::sync::RwLock::new(None),
            #[cfg(feature = "quic")]
            publish_rate_limiter: scp_transport::relay::rate_limit::PublishRateLimiter::new(
                100,
                scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
            #[cfg(feature = "quic")]
            quic_server_config: None,
            #[cfg(feature = "quic")]
            quic_listening: std::sync::atomic::AtomicBool::new(false),
        })
    }

    #[tokio::test]
    async fn feed_unknown_routing_id_returns_404() {
        let state = test_state_with(HashMap::new(), InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&[0xAA; 32]);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "NOT_FOUND");
    }

    #[tokio::test]
    async fn feed_invalid_hex_returns_400() {
        let state = test_state_with(HashMap::new(), InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let req = Request::builder()
            .uri("/scp/broadcast/not_hex/feed")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::BAD_REQUEST);
    }

    #[tokio::test]
    async fn feed_returns_decrypted_messages_with_cache_headers() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "test_ctx_001";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Seal and store a broadcast message.
        let envelope = test_seal(&key, b"hello feed");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };

        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        // Check Cache-Control header.
        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(
            cache_control,
            "public, max-age=30, stale-while-revalidate=300"
        );

        // Check ETag header is present and contains the blob_id.
        let etag = resp.headers().get(header::ETAG).unwrap().to_str().unwrap();
        assert!(etag.contains(&hex_encode(&blob_id)));

        // Parse response body.
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["context_id"], "test_ctx_001");
        assert_eq!(json["author_did"], "did:dht:alice");

        let messages = json["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0]["author_did"], "did:dht:alice");
        assert_eq!(messages[0]["key_epoch"], 0);

        // Verify decrypted content.
        let content_b64 = messages[0]["content"].as_str().unwrap();
        let decoded = BASE64.decode(content_b64).unwrap();
        assert_eq!(decoded, b"hello feed");
    }

    #[tokio::test]
    async fn feed_respects_limit_parameter() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "limit_ctx";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store 5 messages.
        for i in 0u8..5 {
            let envelope = test_seal(&key, &[i; 10]);
            let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
            let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
            let blob_id = {
                let mut h = Sha256::new();
                h.update(&blob_bytes);
                let r: [u8; 32] = h.finalize().into();
                r
            };
            storage
                .store(routing_id, blob_id, None, HOUR, blob_bytes)
                .await
                .unwrap();
        }

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed?limit=2"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
    }

    #[tokio::test]
    async fn feed_limit_clamped_to_100() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "clamp_ctx";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();
        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        // Request limit=999 — should not crash, just clamp to 100.
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed?limit=999"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Empty messages is fine; the point is it didn't error.
        assert_eq!(
            json["messages"].as_array().unwrap().as_slice(),
            [] as [serde_json::Value; 0]
        );
    }

    #[tokio::test]
    async fn feed_empty_context_returns_empty_messages() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "empty_ctx";
        let projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["context_id"], "empty_ctx");
        assert_eq!(json["author_did"], "");
        assert_eq!(
            json["messages"].as_array().unwrap().as_slice(),
            [] as [serde_json::Value; 0]
        );

        // No ETag when there are no messages.
        // (The resp was consumed, but we checked status above.)
    }

    // -----------------------------------------------------------------------
    // Per-message handler integration tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn message_unknown_routing_id_returns_404() {
        let state = test_state_with(HashMap::new(), InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&[0xAA; 32]);
        let blob_hex = hex_encode(&[0xBB; 32]);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "NOT_FOUND");
    }

    #[tokio::test]
    async fn message_unknown_blob_id_returns_404() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "msg_ctx_404";
        let projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();
        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&[0xCC; 32]); // not in storage
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "NOT_FOUND");
    }

    #[tokio::test]
    async fn message_returns_decrypted_single_message() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "msg_ctx_ok";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Seal and store a broadcast message.
        let envelope = test_seal(&key, b"single message");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };

        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        // Check Cache-Control header (immutable for per-message).
        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cache_control, "public, immutable, max-age=31536000");

        // Check ETag header contains the blob_id.
        let etag = resp.headers().get(header::ETAG).unwrap().to_str().unwrap();
        assert_eq!(etag, format!("\"{blob_hex}\""));

        // Parse response body.
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        assert_eq!(json["id"], blob_hex);
        assert_eq!(json["author_did"], "did:dht:alice");
        assert_eq!(json["key_epoch"], 0);

        // Verify decrypted content.
        let content_b64 = json["content"].as_str().unwrap();
        let decoded = BASE64.decode(content_b64).unwrap();
        assert_eq!(decoded, b"single message");
    }

    #[tokio::test]
    async fn message_conditional_get_returns_304() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "msg_ctx_304";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        let envelope = test_seal(&key, b"cached msg");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };

        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        let etag_value = format!("\"{blob_hex}\"");
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .header("If-None-Match", &etag_value)
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_MODIFIED);

        // Body should be empty.
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn message_conditional_get_non_matching_returns_200() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "msg_ctx_200";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        let envelope = test_seal(&key, b"fresh msg");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };

        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        // Send a non-matching ETag.
        let wrong_etag = format!("\"{}\"", hex_encode(&[0xFF; 32]));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .header("If-None-Match", &wrong_etag)
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["id"], blob_hex);
    }

    #[tokio::test]
    async fn message_invalid_hex_returns_400() {
        let state = test_state_with(HashMap::new(), InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        // Invalid routing_id hex.
        let req = Request::builder()
            .uri("/scp/broadcast/not_valid_hex/messages/also_not_hex")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::BAD_REQUEST);
    }

    // -----------------------------------------------------------------------
    // Original tests
    // -----------------------------------------------------------------------

    #[test]
    fn compute_routing_id_is_sha256_of_context_id_bytes() {
        let context_id = "abc123deadbeef";
        let routing_id = compute_routing_id(context_id);

        // Manually compute expected SHA-256.
        let mut hasher = Sha256::new();
        hasher.update(context_id.as_bytes());
        let expected: [u8; 32] = hasher.finalize().into();

        assert_eq!(routing_id, expected);
    }

    #[test]
    fn compute_routing_id_deterministic() {
        let id = "deadbeefcafe0123456789abcdef";
        assert_eq!(compute_routing_id(id), compute_routing_id(id));
    }

    #[test]
    fn compute_routing_id_distinct_for_different_inputs() {
        let a = compute_routing_id("context_a");
        let b = compute_routing_id("context_b");
        assert_ne!(a, b);
    }

    #[test]
    fn projected_context_new_sets_routing_id() {
        let key = generate_broadcast_key("did:dht:alice");
        let ctx = ProjectedContext::new("abc123", key, BroadcastAdmission::Open, None);

        let expected_routing_id = compute_routing_id("abc123");
        assert_eq!(ctx.routing_id, expected_routing_id);
        assert_eq!(ctx.context_id(), "abc123");
    }

    #[test]
    fn projected_context_new_inserts_key_at_epoch() {
        let key = generate_broadcast_key("did:dht:alice");
        let ctx = ProjectedContext::new("abc123", key, BroadcastAdmission::Open, None);

        assert!(ctx.key_for_epoch(0).is_some());
        assert_eq!(ctx.keys().len(), 1);
    }

    #[test]
    fn enable_then_disable_roundtrip() {
        // Simulate the registry lifecycle: insert then remove.
        let mut registry: HashMap<[u8; 32], ProjectedContext> = HashMap::new();

        let context_id = "test_context_001";
        let key = generate_broadcast_key("did:dht:alice");
        let routing_id = compute_routing_id(context_id);

        let projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        registry.insert(routing_id, projected);
        assert!(registry.contains_key(&routing_id));

        // Disable: remove from registry.
        registry.remove(&routing_id);
        assert!(!registry.contains_key(&routing_id));
    }

    #[test]
    fn multiple_epochs_stored_and_retrievable() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let mut ctx =
            ProjectedContext::new("multi_epoch_ctx", key0, BroadcastAdmission::Open, None);

        // Rotate to epoch 1.
        let key0_ref = ctx.key_for_epoch(0).expect("epoch 0 should exist");
        let (key1, _advance) = rotate_broadcast_key(key0_ref, 1000).expect("rotate should succeed");
        assert_eq!(key1.epoch(), 1);
        ctx.insert_key(key1);

        // Rotate to epoch 2 from epoch 1.
        let key1_ref = ctx.key_for_epoch(1).expect("epoch 1 should exist");
        let (key2, _advance) = rotate_broadcast_key(key1_ref, 2000).expect("rotate should succeed");
        assert_eq!(key2.epoch(), 2);
        ctx.insert_key(key2);

        // All three epochs are retained (no pruning on advance).
        assert!(ctx.key_for_epoch(0).is_some(), "epoch 0 retained");
        assert!(ctx.key_for_epoch(1).is_some(), "epoch 1 retained");
        assert!(ctx.key_for_epoch(2).is_some(), "epoch 2 retained");
        assert_eq!(ctx.keys().len(), 3);

        // Non-existent epoch returns None.
        assert!(ctx.key_for_epoch(99).is_none());
    }

    #[test]
    fn insert_key_replaces_existing_epoch() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new("replace_test", key0, BroadcastAdmission::Open, None);

        // Insert a different key at epoch 0 (replacement).
        let replacement = generate_broadcast_key("did:dht:alice");
        ctx.insert_key(replacement);

        assert_eq!(ctx.keys().len(), 1);
        assert!(ctx.key_for_epoch(0).is_some());
    }

    #[test]
    fn retain_only_epochs_keeps_specified_purges_rest() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new("purge_test", key0, BroadcastAdmission::Open, None);

        // Build up epochs 0, 1, 2.
        let k0 = ctx.key_for_epoch(0).unwrap().clone();
        let (k1, _) = rotate_broadcast_key(&k0, 1000).unwrap();
        ctx.insert_key(k1.clone());
        let (k2, _) = rotate_broadcast_key(&k1, 2000).unwrap();
        ctx.insert_key(k2);
        assert_eq!(ctx.keys().len(), 3);

        // Retain only epoch 2 (simulates Full-scope ban where author
        // rotated to epoch 2).
        let retain = std::collections::HashSet::from([2]);
        ctx.retain_only_epochs(&retain);

        assert!(ctx.key_for_epoch(0).is_none(), "epoch 0 purged");
        assert!(ctx.key_for_epoch(1).is_none(), "epoch 1 purged");
        assert!(ctx.key_for_epoch(2).is_some(), "epoch 2 retained");
        assert_eq!(ctx.keys().len(), 1);
    }

    #[test]
    fn retain_only_epochs_handles_divergent_authors() {
        // Simulate two authors at different epochs: alice at epoch 3,
        // bob at epoch 1. Full-scope ban should retain only {3, 1}.
        let alice_key = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new(
            "divergent_test",
            alice_key.clone(),
            BroadcastAdmission::Open,
            None,
        );

        // Alice: epochs 0, 1, 2, 3.
        let (a1, _) = rotate_broadcast_key(&alice_key, 1000).unwrap();
        ctx.insert_key(a1.clone());
        let (a2, _) = rotate_broadcast_key(&a1, 2000).unwrap();
        ctx.insert_key(a2.clone());
        let (a3, _) = rotate_broadcast_key(&a2, 3000).unwrap();
        ctx.insert_key(a3);

        // Bob: epochs 4, 5 (start at epoch 4 to avoid collision with
        // alice's epochs in the HashMap).
        let bob_key = generate_broadcast_key("did:dht:bob");
        let (b1, _) = rotate_broadcast_key(&bob_key, 1000).unwrap();
        let (b2, _) = rotate_broadcast_key(&b1, 2000).unwrap();
        let (b3, _) = rotate_broadcast_key(&b2, 3000).unwrap();
        let (b4, _) = rotate_broadcast_key(&b3, 4000).unwrap();
        ctx.insert_key(b4.clone());
        let (b5, _) = rotate_broadcast_key(&b4, 5000).unwrap();
        ctx.insert_key(b5);

        assert_eq!(ctx.keys().len(), 6); // epochs 0,1,2,3 (alice) + 4,5 (bob)

        // Full-scope ban: alice rotated to 3, bob rotated to 5.
        let retain = std::collections::HashSet::from([3, 5]);
        ctx.retain_only_epochs(&retain);

        assert_eq!(ctx.keys().len(), 2);
        assert!(ctx.key_for_epoch(3).is_some(), "alice new epoch retained");
        assert!(ctx.key_for_epoch(5).is_some(), "bob new epoch retained");
        assert!(ctx.key_for_epoch(0).is_none(), "old alice epoch purged");
        assert!(ctx.key_for_epoch(1).is_none(), "old alice epoch purged");
        assert!(ctx.key_for_epoch(2).is_none(), "old alice epoch purged");
        assert!(ctx.key_for_epoch(4).is_none(), "old bob epoch purged");
    }

    // -------------------------------------------------------------------
    // Test A: Cross-context routing_id mismatch (BLACK-HTTP-005 defense)
    // -------------------------------------------------------------------

    #[tokio::test]
    #[allow(clippy::similar_names)]
    async fn message_cross_context_routing_id_mismatch_returns_404() {
        // Create two projected contexts with different routing IDs.
        let key_a = generate_broadcast_key("did:dht:alice");
        let key_b = generate_broadcast_key("did:dht:bob");
        let ctx_a =
            ProjectedContext::new("context_a", key_a.clone(), BroadcastAdmission::Open, None);
        let ctx_b = ProjectedContext::new("context_b", key_b, BroadcastAdmission::Open, None);
        let routing_id_a = ctx_a.routing_id;
        let routing_id_b = ctx_b.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id_a, ctx_a);
        projected_map.insert(routing_id_b, ctx_b);

        let storage = InMemoryBlobStorage::new();

        // Seal and store a blob under routing_A.
        let envelope = test_seal(&key_a, b"belongs to context_a");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id_a, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id_a, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);

        // Request the blob via routing_B (wrong context) → must be 404.
        let router_b = broadcast_projection_router(Arc::clone(&state));
        let routing_b_hex = hex_encode(&routing_id_b);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_b_hex}/messages/{blob_hex}"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router_b.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::NOT_FOUND,
            "cross-context request must return 404, not leak blob existence"
        );

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            json["error"], "unknown blob_id",
            "error message must be indistinguishable from genuinely missing blob"
        );

        // Verify the same blob is accessible via routing_A (correct context) → 200.
        let router_a = broadcast_projection_router(state);
        let routing_a_hex = hex_encode(&routing_id_a);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_a_hex}/messages/{blob_hex}"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router_a.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::OK,
            "correct context should return 200"
        );
    }

    // -------------------------------------------------------------------
    // Test B: Feed with `since` parameter
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn feed_since_parameter_filters_messages() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "since_ctx";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store 3 blobs. Because InMemoryBlobStorage uses real timestamps,
        // all blobs may get the same stored_at. We rely on the since
        // parameter resolving via blob lookup → stored_at filtering.
        let mut blob_ids = Vec::new();
        for i in 0u8..3 {
            let envelope = test_seal(&key, &[i; 16]);
            let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
            let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
            let blob_id = {
                let mut h = Sha256::new();
                h.update(&blob_bytes);
                let r: [u8; 32] = h.finalize().into();
                r
            };
            storage
                .store(routing_id, blob_id, None, HOUR, blob_bytes)
                .await
                .unwrap();
            blob_ids.push(blob_id);
        }

        let state = test_state_with(projected_map, storage);
        let routing_hex = hex_encode(&routing_id);

        // Test 1: since=blob_1 — all blobs have the same stored_at (within
        // the same second), so since filtering returns blobs with
        // stored_at > since_blob.stored_at. Since they're all equal, this
        // returns 0. This validates the since lookup path works without error.
        let router = broadcast_projection_router(Arc::clone(&state));
        let since_hex = hex_encode(&blob_ids[0]);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/feed?since={since_hex}"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        // Test 2: since=nonexistent_id — returns empty feed (not all blobs).
        // A nonexistent blob_id could be a cross-context oracle probe, so we
        // treat it as "nothing new" rather than returning the full feed.
        let router = broadcast_projection_router(Arc::clone(&state));
        let nonexistent = hex_encode(&[0xFF; 32]);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/feed?since={nonexistent}"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();
        assert_eq!(
            messages.len(),
            0,
            "nonexistent since blob_id should return empty feed (cross-context oracle prevention)"
        );

        // Test 3: since=invalid_hex — should return 400.
        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/feed?since=not_valid_hex"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::BAD_REQUEST);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "BAD_REQUEST");
    }

    // -------------------------------------------------------------------
    // Test C: Multi-epoch feed decryption
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn feed_multi_epoch_decryption() {
        let key0 = generate_broadcast_key("did:dht:alice");
        let (key1, _advance) = rotate_broadcast_key(&key0, 1000).unwrap();

        let context_id = "multi_epoch_feed_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key0.clone(), BroadcastAdmission::Open, None);
        projected.insert_key(key1.clone());
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Seal message_1 with epoch 0 key.
        let envelope_0 = test_seal(&key0, b"epoch zero message");
        let envelope_0_bytes = rmp_serde::to_vec(&envelope_0).unwrap();
        let blob_bytes_0 = test_helpers::wrap_in_outer_envelope(routing_id, envelope_0_bytes);
        let blob_id_0 = {
            let mut h = Sha256::new();
            h.update(&blob_bytes_0);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id_0, None, HOUR, blob_bytes_0)
            .await
            .unwrap();

        // Seal message_2 with epoch 1 key.
        let envelope_1 = test_seal(&key1, b"epoch one message");
        let envelope_1_bytes = rmp_serde::to_vec(&envelope_1).unwrap();
        let blob_bytes_1 = test_helpers::wrap_in_outer_envelope(routing_id, envelope_1_bytes);
        let blob_id_1 = {
            let mut h = Sha256::new();
            h.update(&blob_bytes_1);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id_1, None, HOUR, blob_bytes_1)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();
        assert_eq!(
            messages.len(),
            2,
            "both epoch-0 and epoch-1 messages returned"
        );

        // Verify both messages decrypted correctly by checking their content.
        let contents: Vec<String> = messages
            .iter()
            .map(|m| {
                let b64 = m["content"].as_str().unwrap();
                String::from_utf8(BASE64.decode(b64).unwrap()).unwrap()
            })
            .collect();
        assert!(contents.contains(&"epoch zero message".to_owned()));
        assert!(contents.contains(&"epoch one message".to_owned()));

        // Verify epoch values are correct.
        let epochs: Vec<u64> = messages
            .iter()
            .map(|m| m["key_epoch"].as_u64().unwrap())
            .collect();
        assert!(epochs.contains(&0));
        assert!(epochs.contains(&1));
    }

    // -------------------------------------------------------------------
    // Test D: Tampered ciphertext returns 404 (decryption oracle prevention)
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn message_tampered_ciphertext_returns_404() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "tamper_ctx";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Seal a message, then tamper with the ciphertext.
        let mut envelope = test_seal(&key, b"tamper target");
        // Flip a byte in the ciphertext (after the 12-byte nonce).
        if envelope.encrypted_content.len() > 13 {
            envelope.encrypted_content[13] ^= 0xFF;
        }
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        // Also store a valid message.
        let valid_envelope = test_seal(&key, b"valid message");
        let valid_envelope_bytes = rmp_serde::to_vec(&valid_envelope).unwrap();
        let valid_blob_bytes =
            test_helpers::wrap_in_outer_envelope(routing_id, valid_envelope_bytes);
        let valid_blob_id = {
            let mut h = Sha256::new();
            h.update(&valid_blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, valid_blob_id, None, HOUR, valid_blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);

        // Per-message endpoint for tampered blob → 404 to prevent decryption
        // oracle (indistinguishable from "blob not found").
        let router = broadcast_projection_router(Arc::clone(&state));
        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "NOT_FOUND");
        assert_eq!(json["error"], "unknown blob_id");

        // Feed endpoint → tampered message should be silently skipped,
        // valid message still returned.
        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();
        assert_eq!(
            messages.len(),
            1,
            "tampered message should be skipped, valid message returned"
        );

        let content_b64 = messages[0]["content"].as_str().unwrap();
        let decoded = BASE64.decode(content_b64).unwrap();
        assert_eq!(decoded, b"valid message");
    }

    // -------------------------------------------------------------------
    // Test D1b: Corrupt MessagePack returns 404 (same as not-found)
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn message_corrupt_msgpack_returns_404_not_500() {
        // A blob that cannot be deserialized as BroadcastEnvelope must
        // return the same 404 response as "blob not found" to prevent a
        // decryption oracle.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "corrupt_msgpack_ctx";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store garbage bytes as a blob.
        let blob_bytes = vec![0xFF, 0xFE, 0xFD];
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);
        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Must be identical to the genuine "blob not found" response.
        assert_eq!(json["code"], "NOT_FOUND");
        assert_eq!(json["error"], "unknown blob_id");
    }

    // -------------------------------------------------------------------
    // Test D2: Purged epoch key returns 410 Gone (not 500)
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn message_purged_epoch_returns_410_gone() {
        // Seal a message at epoch 0, then purge epoch 0 from the
        // projected context (simulating a Full-scope governance ban).
        // The message_handler should return 410 Gone.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "purge_410_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);

        // Rotate to epoch 1 and retain only epoch 1 (purge epoch 0).
        let (key1, _) = rotate_broadcast_key(&key, 1000).unwrap();
        projected.insert_key(key1);
        let retain = std::collections::HashSet::from([1]);
        projected.retain_only_epochs(&retain);
        assert!(projected.key_for_epoch(0).is_none());
        assert!(projected.key_for_epoch(1).is_some());

        let routing_id = projected.routing_id;
        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store a blob encrypted at epoch 0 (the purged epoch).
        let envelope = test_seal(&key, b"old content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);
        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::GONE);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "content revoked");
        assert_eq!(json["code"], "GONE");
    }

    // -------------------------------------------------------------------
    // Test E: Conditional GET after routing_id fix (BLACK-HTTP-005)
    // -------------------------------------------------------------------

    #[tokio::test]
    async fn message_conditional_get_cross_context_returns_404_not_304() {
        // This test verifies that the conditional GET (If-None-Match) does
        // NOT short-circuit before the routing_id ownership check. An
        // attacker sending If-None-Match for a blob from routing_A to
        // routing_B must get 404, not 304.
        let key_a = generate_broadcast_key("did:dht:alice");
        let key_b = generate_broadcast_key("did:dht:bob");
        let ctx_a =
            ProjectedContext::new("ctx_a_304", key_a.clone(), BroadcastAdmission::Open, None);
        let ctx_b = ProjectedContext::new("ctx_b_304", key_b, BroadcastAdmission::Open, None);
        let routing_id_a = ctx_a.routing_id;
        let routing_id_b = ctx_b.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id_a, ctx_a);
        projected_map.insert(routing_id_b, ctx_b);

        let storage = InMemoryBlobStorage::new();

        // Store blob under routing_A.
        let envelope = test_seal(&key_a, b"secret of A");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id_a, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id_a, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        // Request via routing_B with If-None-Match matching the blob_id.
        let routing_b_hex = hex_encode(&routing_id_b);
        let blob_hex = hex_encode(&blob_id);
        let etag_value = format!("\"{blob_hex}\"");
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_b_hex}/messages/{blob_hex}"
            ))
            .header("If-None-Match", &etag_value)
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::NOT_FOUND,
            "cross-context conditional GET must return 404, not 304"
        );

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "unknown blob_id");
    }

    // -----------------------------------------------------------------------
    // Rate limiting tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn rate_limit_returns_429_when_exceeded() {
        // Set rate to 2 req/s so the third request is rate-limited.
        let state = test_state_with_rate(HashMap::new(), InMemoryBlobStorage::new(), 2);
        let routing_hex = hex_encode(&[0xAA; 32]);
        let uri = format!("/scp/broadcast/{routing_hex}/feed");

        // First two requests should succeed (404 for unknown routing, but not 429).
        for i in 0..2 {
            let router = broadcast_projection_router(Arc::clone(&state));
            let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
            let resp = router.oneshot(req).await.unwrap();
            assert_ne!(
                resp.status(),
                HttpStatus::TOO_MANY_REQUESTS,
                "request {i} should not be rate-limited"
            );
        }

        // Third request should be rate-limited (429).
        let router = broadcast_projection_router(Arc::clone(&state));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::TOO_MANY_REQUESTS,
            "third request should be rate-limited"
        );
    }

    #[tokio::test]
    async fn rate_limit_allows_different_ips() {
        // Verify the limiter uses per-IP buckets via the PublishRateLimiter API directly.
        let limiter = scp_transport::relay::rate_limit::PublishRateLimiter::new(
            1,
            scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
        );
        let ip_a: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let ip_b: std::net::IpAddr = "10.0.0.2".parse().unwrap();

        // First request from each IP should be allowed.
        assert!(limiter.check(ip_a).await, "ip_a first request should pass");
        assert!(limiter.check(ip_b).await, "ip_b first request should pass");

        // Second request from ip_a should be rate-limited.
        assert!(
            !limiter.check(ip_a).await,
            "ip_a second request should be rate-limited"
        );

        // Second request from ip_b should also be rate-limited (separate bucket, same rate).
        assert!(
            !limiter.check(ip_b).await,
            "ip_b second request should be rate-limited"
        );
    }

    // -----------------------------------------------------------------------
    // UCAN validation for gated projection endpoints
    // -----------------------------------------------------------------------

    use scp_core::context::params::{ProjectionOverride, ProjectionPolicy, ProjectionRule};
    use scp_did::DID;

    #[tokio::test]
    async fn feed_open_context_serves_without_auth() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "open_no_auth_ctx";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store a message.
        let envelope = test_seal(&key, b"public content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        // Request without any Authorization header — should succeed.
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        // Verify public cache-control header.
        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(
            cache_control,
            "public, max-age=30, stale-while-revalidate=300"
        );
    }

    #[tokio::test]
    async fn feed_gated_context_rejects_without_auth() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_no_auth_ctx";
        let projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Gated, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::UNAUTHORIZED);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "Authorization required for gated broadcast");
        assert_eq!(json["code"], "UNAUTHORIZED");
    }

    #[tokio::test]
    async fn feed_gated_context_rejects_malformed_auth() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_bad_auth_ctx";
        let projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Gated, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);

        // Test 1: "Basic" scheme (not Bearer).
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", "Basic dXNlcjpwYXNz")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::UNAUTHORIZED);

        // Test 2: "Bearer" with invalid JWT (not 3 segments).
        let router = broadcast_projection_router(test_state_with(
            {
                let mut m = HashMap::new();
                let key2 = generate_broadcast_key("did:dht:alice");
                let p2 = ProjectedContext::new(context_id, key2, BroadcastAdmission::Gated, None);
                m.insert(p2.routing_id, p2);
                m
            },
            InMemoryBlobStorage::new(),
        ));

        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", "Bearer not-a-valid-jwt")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::UNAUTHORIZED);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "UNAUTHORIZED");
    }

    #[tokio::test]
    async fn message_gated_context_rejects_without_auth() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_msg_no_auth";
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Gated, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        let envelope = test_seal(&key, b"secret content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::UNAUTHORIZED);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "Authorization required for gated broadcast");
        assert_eq!(json["code"], "UNAUTHORIZED");
    }

    #[tokio::test]
    async fn gated_context_returns_private_cache_headers() {
        // Create a gated context with member keys and a properly signed UCAN.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_cache_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        let envelope = test_seal(&key, b"gated content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);

        // Build a properly signed UCAN JWT with messages:read capability.
        let ucan_token = build_signed_test_ucan(context_id, &signing_key);

        // Test feed endpoint.
        let router = broadcast_projection_router(Arc::clone(&state));
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cache_control, "private, max-age=30");

        // Test per-message endpoint.
        let router = broadcast_projection_router(state);
        let blob_hex = hex_encode(&blob_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{blob_hex}"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cache_control, "private, immutable, max-age=31536000");
    }

    // -----------------------------------------------------------------------
    // effective_projection_rule unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn effective_rule_open_no_policy() {
        let rule = effective_projection_rule(BroadcastAdmission::Open, None, None);
        assert_eq!(rule, ProjectionRule::Public);
    }

    #[test]
    fn effective_rule_gated_no_policy() {
        let rule = effective_projection_rule(BroadcastAdmission::Gated, None, None);
        assert_eq!(rule, ProjectionRule::Gated);
    }

    #[test]
    fn effective_rule_with_policy_default() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: vec![],
        };
        let rule = effective_projection_rule(BroadcastAdmission::Open, Some(&policy), None);
        assert_eq!(rule, ProjectionRule::Gated);
    }

    #[test]
    fn effective_rule_per_author_override() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:special_author"),
                rule: ProjectionRule::Public,
            }],
        };
        // Non-matching author falls back to default.
        let rule = effective_projection_rule(
            BroadcastAdmission::Open,
            Some(&policy),
            Some("did:dht:other"),
        );
        assert_eq!(rule, ProjectionRule::Gated);

        // Matching author gets override.
        let rule = effective_projection_rule(
            BroadcastAdmission::Open,
            Some(&policy),
            Some("did:dht:special_author"),
        );
        assert_eq!(rule, ProjectionRule::Public);
    }

    #[test]
    fn effective_rule_no_author_uses_default() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:someone"),
                rule: ProjectionRule::Public,
            }],
        };
        // No author DID → default rule.
        let rule = effective_projection_rule(BroadcastAdmission::Open, Some(&policy), None);
        assert_eq!(rule, ProjectionRule::Gated);
    }

    // -----------------------------------------------------------------------
    // validate_projection_policy tests
    // -----------------------------------------------------------------------

    #[test]
    fn validate_policy_rejects_public_default_on_gated() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Public,
            overrides: vec![],
        };
        let result = validate_projection_policy(BroadcastAdmission::Gated, Some(&policy));
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "gated context cannot have public projection rule"
        );
    }

    #[test]
    fn validate_policy_rejects_public_override_on_gated() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:some_author"),
                rule: ProjectionRule::Public,
            }],
        };
        let result = validate_projection_policy(BroadcastAdmission::Gated, Some(&policy));
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "gated context cannot have public per-author projection override"
        );
    }

    #[test]
    fn validate_policy_accepts_gated_default_on_gated() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Gated,
            overrides: vec![],
        };
        assert!(validate_projection_policy(BroadcastAdmission::Gated, Some(&policy),).is_ok());
    }

    #[test]
    fn validate_policy_accepts_public_on_open() {
        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Public,
            overrides: vec![],
        };
        assert!(validate_projection_policy(BroadcastAdmission::Open, Some(&policy),).is_ok());
    }

    #[test]
    fn validate_policy_accepts_none_on_gated() {
        assert!(validate_projection_policy(BroadcastAdmission::Gated, None).is_ok());
    }

    // -----------------------------------------------------------------------
    // Feed per-author override filtering
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn feed_filters_per_author_gated_messages_without_auth() {
        use scp_core::crypto::sender_keys::broadcast::rotate_broadcast_key;

        // Open context with per-author Gated override for alice.
        // Bob's messages should be visible without auth; alice's should not.
        let alice_key = generate_broadcast_key("did:dht:alice");
        let bob_key_epoch0 = generate_broadcast_key("did:dht:bob");
        let (bob_key, _) = rotate_broadcast_key(&bob_key_epoch0, 1_000).unwrap();
        let context_id = "feed_per_author_filter_ctx";

        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Public,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:alice"),
                rule: ProjectionRule::Gated,
            }],
        };

        // Register member keys for UCAN crypto verification.
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let mut projected = ProjectedContext::new(
            context_id,
            alice_key.clone(),
            BroadcastAdmission::Open,
            Some(policy),
        );
        projected.keys.insert(bob_key.epoch(), bob_key.clone());
        projected.member_keys.insert(issuer_did, pk);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store alice's message (should be filtered from unauthenticated feed).
        let alice_env = test_seal(&alice_key, b"alice secret");
        let alice_env_bytes = rmp_serde::to_vec(&alice_env).unwrap();
        let alice_bytes = test_helpers::wrap_in_outer_envelope(routing_id, alice_env_bytes);
        let alice_blob_id = {
            let mut h = Sha256::new();
            h.update(&alice_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, alice_blob_id, None, HOUR, alice_bytes)
            .await
            .unwrap();

        // Store bob's message (should be visible without auth).
        let bob_env = test_seal(&bob_key, b"bob public");
        let bob_env_bytes = rmp_serde::to_vec(&bob_env).unwrap();
        let bob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, bob_env_bytes);
        let bob_blob_id = {
            let mut h = Sha256::new();
            h.update(&bob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, bob_blob_id, None, HOUR, bob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let routing_hex = hex_encode(&routing_id);

        // Request feed WITHOUT auth — should only include bob's message.
        let router = broadcast_projection_router(Arc::clone(&state));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        // Verify private cache-control (response varies by auth).
        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cache_control, "private, max-age=30");

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();

        // Only bob's message should be in the feed.
        assert_eq!(
            messages.len(),
            1,
            "feed should filter alice's gated message"
        );
        assert_eq!(messages[0]["author_did"], "did:dht:bob");

        // Request feed WITH a signed UCAN — should include both messages.
        let ucan_token = build_signed_test_ucan(context_id, &signing_key);
        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();
        assert_eq!(
            messages.len(),
            2,
            "authenticated feed should include both messages"
        );
    }

    // -----------------------------------------------------------------------
    // UCAN temporal validation tests
    // -----------------------------------------------------------------------

    #[test]
    fn validate_ucan_rejects_expired_token() {
        // Build a UCAN with exp in the past.
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let payload = UcanPayload {
            iss: "did:dht:test".to_owned(),
            aud: "did:dht:test".to_owned(),
            exp: 1, // expired (1970-01-01T00:00:01)
            nbf: None,
            nnc: "nonce".to_owned(),
            att: vec![Attenuation {
                with: "scp:ctx:test_ctx/messages:read".to_owned(),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let h = serde_json::to_vec(&header).unwrap();
        let p = serde_json::to_vec(&payload).unwrap();
        let token = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(&h),
            URL_SAFE_NO_PAD.encode(&p),
            URL_SAFE_NO_PAD.encode(vec![0u8; 64]),
        );

        let result = validate_projection_ucan_structural(&token, "test_ctx");
        assert!(result.is_err(), "expired UCAN should be rejected");
    }

    #[test]
    fn validate_ucan_rejects_not_yet_valid_token() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let payload = UcanPayload {
            iss: "did:dht:test".to_owned(),
            aud: "did:dht:test".to_owned(),
            exp: u64::MAX,
            nbf: Some(u64::MAX - 1), // not valid until far future
            nnc: "nonce".to_owned(),
            att: vec![Attenuation {
                with: "scp:ctx:test_ctx/messages:read".to_owned(),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let h = serde_json::to_vec(&header).unwrap();
        let p = serde_json::to_vec(&payload).unwrap();
        let token = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(&h),
            URL_SAFE_NO_PAD.encode(&p),
            URL_SAFE_NO_PAD.encode(vec![0u8; 64]),
        );

        let result = validate_projection_ucan_structural(&token, "test_ctx");
        assert!(result.is_err(), "not-yet-valid UCAN should be rejected");
    }

    // -----------------------------------------------------------------------
    // Per-author override handler integration test
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn message_handler_enforces_per_author_gated_override_on_open_context() {
        use scp_core::crypto::sender_keys::broadcast::rotate_broadcast_key;

        // Open context with a per-author Gated override for "did:dht:alice".
        // Default is Public (because Open admission + no default_rule override),
        // but alice's content requires auth due to the per-author override.
        let alice_key = generate_broadcast_key("did:dht:alice");
        let bob_key_epoch0 = generate_broadcast_key("did:dht:bob");
        // Rotate bob's key to epoch 1 so it doesn't collide with alice's epoch 0.
        let (bob_key, _) = rotate_broadcast_key(&bob_key_epoch0, 1_000).unwrap();
        let context_id = "open_per_author_override_ctx";

        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Public,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:alice"),
                rule: ProjectionRule::Gated,
            }],
        };

        // Register member keys for UCAN crypto verification.
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let mut projected = ProjectedContext::new(
            context_id,
            alice_key.clone(),
            BroadcastAdmission::Open,
            Some(policy),
        );
        // Insert bob's key (epoch 1) so messages from both authors can be decrypted.
        projected.keys.insert(bob_key.epoch(), bob_key.clone());
        projected.member_keys.insert(issuer_did, pk);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store a message from alice (who has a Gated override).
        let alice_envelope = test_seal(&alice_key, b"alice private content");
        let alice_envelope_bytes = rmp_serde::to_vec(&alice_envelope).unwrap();
        let alice_blob_bytes =
            test_helpers::wrap_in_outer_envelope(routing_id, alice_envelope_bytes);
        let alice_blob_id = {
            let mut h = Sha256::new();
            h.update(&alice_blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, alice_blob_id, None, HOUR, alice_blob_bytes)
            .await
            .unwrap();

        // Store a message from bob (no override — default Public applies).
        let bob_envelope = test_seal(&bob_key, b"bob public content");
        let bob_envelope_bytes = rmp_serde::to_vec(&bob_envelope).unwrap();
        let bob_blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, bob_envelope_bytes);
        let bob_blob_id = {
            let mut h = Sha256::new();
            h.update(&bob_blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, bob_blob_id, None, HOUR, bob_blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let routing_hex = hex_encode(&routing_id);

        // Request alice's message without auth → should be rejected (401)
        // because the per-author override makes alice's content Gated.
        let alice_hex = hex_encode(&alice_blob_id);
        let router = broadcast_projection_router(Arc::clone(&state));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{alice_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::UNAUTHORIZED,
            "alice's content should require auth due to per-author Gated override"
        );

        // Request bob's message without auth → should succeed (200)
        // because bob has no override and the default is Public.
        let bob_hex = hex_encode(&bob_blob_id);
        let router = broadcast_projection_router(Arc::clone(&state));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{bob_hex}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::OK,
            "bob's content should be public (no per-author override)"
        );

        // Request alice's message with a signed UCAN → should succeed (200).
        let ucan_token = build_signed_test_ucan(context_id, &signing_key);
        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/messages/{alice_hex}"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::OK,
            "alice's content should be accessible with valid UCAN"
        );

        // Verify private cache-control on alice's gated content.
        let cache_control = resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cache_control, "private, immutable, max-age=31536000");
    }

    // -----------------------------------------------------------------------
    // Helper: build a structurally valid test UCAN JWT
    // -----------------------------------------------------------------------

    /// Builds a structurally valid (but not cryptographically verified) UCAN JWT
    /// with a `messages:read` capability for the given context. The `aud` field
    /// is set to `scp:projection:<routing_id_hex>`. The signature is a dummy —
    /// suitable for testing the structural validation path in
    /// `validate_projection_ucan`, not the full 11-step pipeline.
    fn build_test_ucan(context_id: &str) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let routing_id = compute_routing_id(context_id);
        let routing_id_hex = hex_encode(&routing_id);

        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let payload = UcanPayload {
            iss: "did:dht:test_issuer".to_owned(),
            aud: format!("scp:projection:{routing_id_hex}"),
            exp: u64::MAX,
            nbf: None,
            nnc: "test-nonce-001".to_owned(),
            att: vec![Attenuation {
                with: format!("scp:ctx:{context_id}/messages:read"),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        // Dummy signature (32 bytes of zeros). Not cryptographically valid,
        // but parse_ucan only checks structural format.
        let signature = vec![0u8; 64];

        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json),
            URL_SAFE_NO_PAD.encode(&signature),
        )
    }

    // -----------------------------------------------------------------------
    // Helper: build a cryptographically signed test UCAN JWT
    // -----------------------------------------------------------------------

    /// Ed25519 keypair for test UCAN signing.
    fn test_signing_key() -> ed25519_dalek::SigningKey {
        let seed = [42u8; 32];
        ed25519_dalek::SigningKey::from_bytes(&seed)
    }

    /// Builds a cryptographically signed UCAN JWT with `messages:read`
    /// capability for the given context. The `aud` field is set to
    /// `scp:projection:<routing_id_hex>` as required by audience validation.
    fn build_signed_test_ucan(context_id: &str, signing_key: &ed25519_dalek::SigningKey) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let issuer_did = format!(
            "did:dht:z6Mk{}",
            bs58::encode(signing_key.verifying_key().as_bytes()).into_string()
        );

        let routing_id = compute_routing_id(context_id);
        let routing_id_hex = hex_encode(&routing_id);

        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = UcanPayload {
            iss: issuer_did,
            aud: format!("scp:projection:{routing_id_hex}"),
            exp: now + 3600,
            nbf: None,
            nnc: "test-nonce-signed-001".to_owned(),
            att: vec![Attenuation {
                with: format!("scp:ctx:{context_id}/messages:read"),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json),
        );

        let signature = signing_key.sign(signing_input.as_bytes());

        format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        )
    }

    // -----------------------------------------------------------------------
    // Full UCAN cryptographic verification tests (#1290)
    // -----------------------------------------------------------------------

    #[test]
    fn validate_ucan_accepts_valid_signature() {
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let context_id = "sig_valid_ctx";
        let token = build_signed_test_ucan(context_id, &signing_key);

        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex: hex_encode(&compute_routing_id(context_id)),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(result.is_ok(), "valid signed UCAN should be accepted");
    }

    #[test]
    fn validate_ucan_rejects_forged_signature() {
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let context_id = "sig_forged_ctx";

        // Build a token signed by a DIFFERENT key but claiming the issuer DID
        // of the original key. This simulates a forgery attack.
        let wrong_key = ed25519_dalek::SigningKey::from_bytes(&[99u8; 32]);
        let token = build_signed_test_ucan(context_id, &wrong_key);

        // But register the original key (not the forging key) in member_keys.
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex: hex_encode(&compute_routing_id(context_id)),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(result.is_err(), "forged UCAN signature should be rejected");
    }

    #[test]
    fn validate_ucan_rejects_unknown_issuer() {
        let signing_key = test_signing_key();

        let context_id = "sig_unknown_issuer_ctx";
        let token = build_signed_test_ucan(context_id, &signing_key);

        // Empty member_keys — issuer is not a known member.
        let validation_state = UcanValidationState {
            member_keys: HashMap::new(),
            revoked_tokens: HashSet::new(),
            routing_id_hex: hex_encode(&compute_routing_id(context_id)),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(
            result.is_err(),
            "UCAN from unknown issuer should be rejected"
        );
    }

    #[test]
    fn validate_ucan_rejects_wrong_capability() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        // Build a UCAN with messages:write instead of messages:read.
        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = UcanPayload {
            iss: issuer_did.clone(),
            aud: "did:dht:test_audience".to_owned(),
            exp: now + 3600,
            nbf: None,
            nnc: "test-nonce-wrong-cap".to_owned(),
            att: vec![Attenuation {
                with: "scp:ctx:wrong_cap_ctx/messages:write".to_owned(),
                can: "write".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json),
        );
        let signature = signing_key.sign(signing_input.as_bytes());
        let token = format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        );

        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex: hex_encode(&compute_routing_id("wrong_cap_ctx")),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, "wrong_cap_ctx", &validation_state, &cache);
        assert!(
            result.is_err(),
            "UCAN with wrong capability should be rejected"
        );
    }

    #[test]
    fn validate_ucan_rejects_revoked_token() {
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let context_id = "sig_revoked_ctx";
        let token = build_signed_test_ucan(context_id, &signing_key);

        // Revocation names the token by its UCAN identifier.
        let token_cid = ucan_identifier(&token);

        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let mut revoked_tokens = HashSet::new();
        revoked_tokens.insert(token_cid);

        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens,
            routing_id_hex: hex_encode(&compute_routing_id(context_id)),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(result.is_err(), "revoked UCAN should be rejected");
    }

    #[test]
    fn validate_ucan_caches_valid_token() {
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let context_id = "sig_cache_ctx";
        let token = build_signed_test_ucan(context_id, &signing_key);

        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let routing_id_hex = hex_encode(&compute_routing_id(context_id));
        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex: routing_id_hex.clone(),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        // First call: performs signature verification and caches.
        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(result.is_ok(), "first validation should succeed");

        // Check that the token is now cached.
        let token_cid = token_cache_key(&token);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            cache
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_valid(&token_cid, now),
            "token should be cached after successful validation"
        );

        // Second call: should succeed via cache (even if we remove the member key).
        let empty_state = UcanValidationState {
            member_keys: HashMap::new(),
            revoked_tokens: HashSet::new(),
            routing_id_hex,
        };
        let result = validate_projection_ucan(&token, context_id, &empty_state, &cache);
        assert!(result.is_ok(), "second validation should succeed via cache");
    }

    /// A token another signature replaces, over the same signing input and
    /// so under the same UCAN identifier, reads no cached verification of
    /// the genuine token: it is verified, and refused.
    ///
    /// Mutant: key the validation cache by `ucan_identifier`.
    #[test]
    fn validate_ucan_refuses_a_forged_signature_over_a_cached_token() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let context_id = "sig_forged_ctx";
        let token = build_signed_test_ucan(context_id, &signing_key);
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);
        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex: hex_encode(&compute_routing_id(context_id)),
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());
        assert!(validate_projection_ucan(&token, context_id, &validation_state, &cache).is_ok());

        let signing_input = token.rsplit_once('.').map(|(input, _)| input).unwrap();
        let forged = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode([0u8; 64]));
        assert_eq!(ucan_identifier(&forged), ucan_identifier(&token));
        assert!(
            validate_projection_ucan(&forged, context_id, &validation_state, &cache).is_err(),
            "a forged signature must not read the genuine token's cached verification"
        );
    }

    /// Revoking a token's UCAN identifier refuses the token even while a
    /// verification of it is cached.
    ///
    /// Mutant: check revocation only after a cache miss.
    #[test]
    fn validate_ucan_refuses_a_revoked_token_whose_verification_is_cached() {
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let context_id = "sig_cached_revoked_ctx";
        let token = build_signed_test_ucan(context_id, &signing_key);
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);
        let routing_id_hex = hex_encode(&compute_routing_id(context_id));
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());
        let live = UcanValidationState {
            member_keys: member_keys.clone(),
            revoked_tokens: HashSet::new(),
            routing_id_hex: routing_id_hex.clone(),
        };
        assert!(validate_projection_ucan(&token, context_id, &live, &cache).is_ok());

        let revoked = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::from([ucan_identifier(&token)]),
            routing_id_hex,
        };
        assert!(
            validate_projection_ucan(&token, context_id, &revoked, &cache).is_err(),
            "a revoked token must be refused although its verification is cached"
        );
    }

    #[tokio::test]
    async fn feed_gated_context_rejects_forged_ucan_with_member_keys() {
        // When member keys are configured, a structurally valid but
        // cryptographically invalid UCAN (dummy signature) is rejected.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_forged_ucan_ctx";

        // Create a gated context with a member key for a real issuer.
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let projected = ProjectedContext::with_member_keys(
            context_id,
            key,
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());

        // Use the dummy-signed UCAN (which was previously accepted by structural
        // validation). Now it should be rejected because signature verification
        // fails.
        let dummy_ucan = build_test_ucan(context_id);
        let router = broadcast_projection_router(state);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", format!("Bearer {dummy_ucan}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::UNAUTHORIZED,
            "forged UCAN should be rejected when member keys are configured"
        );
    }

    #[tokio::test]
    async fn feed_gated_context_accepts_signed_ucan_with_member_keys() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_signed_ucan_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();

        // Store a message so the feed isn't empty.
        let envelope = test_seal(&key, b"gated content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);

        let signed_ucan = build_signed_test_ucan(context_id, &signing_key);
        let router = broadcast_projection_router(state);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", format!("Bearer {signed_ucan}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::OK,
            "properly signed UCAN should be accepted"
        );
    }

    #[tokio::test]
    async fn public_context_does_not_require_ucan() {
        // Open contexts serve without any auth, even with member keys configured.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "public_no_ucan_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Open,
            None,
            member_keys,
        );
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();
        let envelope = test_seal(&key, b"public content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::OK,
            "public context should serve without auth"
        );
    }

    #[tokio::test]
    async fn gated_context_rejects_missing_auth_with_member_keys() {
        // Gated context with member keys still rejects requests without
        // any Authorization header.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_no_header_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let projected = ProjectedContext::with_member_keys(
            context_id,
            key,
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::UNAUTHORIZED,
            "missing auth should be rejected"
        );
    }

    // -----------------------------------------------------------------------
    // Review fix: revoked token cannot be re-cached
    // -----------------------------------------------------------------------

    #[test]
    fn revoked_token_cannot_be_recached() {
        let mut cache = ProjectionUcanCache::new();
        let token_cid = "deadbeef".to_owned();
        let ucan_id = "ucan-id".to_owned();
        let now = 1_000_000;

        // Insert a valid entry.
        cache.insert(token_cid.clone(), ucan_id.clone(), now);
        assert!(cache.is_valid(&token_cid, now));

        // Revoke the token by its UCAN identifier.
        cache.revoke(&ucan_id, now + 3600);
        assert!(
            !cache.is_valid(&token_cid, now),
            "revoked token should not be valid"
        );

        // Attempt to re-cache the same token — should be refused.
        cache.insert(token_cid.clone(), ucan_id.clone(), now);
        assert!(
            !cache.is_valid(&token_cid, now),
            "revoked token must not be re-cached via insert()"
        );

        // Also via insert_if_current.
        cache.insert_if_current(token_cid.clone(), ucan_id, now, cache.generation());
        assert!(
            !cache.is_valid(&token_cid, now),
            "revoked token must not be re-cached via insert_if_current()"
        );
    }

    // -----------------------------------------------------------------------
    // Review fix: empty member_keys on gated context -> 401
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn gated_context_empty_member_keys_rejects() {
        // A gated context with no member keys should return 401, not
        // fall back to structural-only validation.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "gated_empty_keys_ctx";

        // Create gated context with empty member_keys.
        let projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Gated, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();
        let envelope = test_seal(&key, b"some content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let routing_hex = hex_encode(&routing_id);

        // Provide a structurally valid UCAN — with no member keys, it
        // should be rejected (not structurally validated).
        let ucan_token = build_test_ucan(context_id);
        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            HttpStatus::UNAUTHORIZED,
            "gated context with empty member_keys should reject (not structural fallback)"
        );
    }

    // -----------------------------------------------------------------------
    // Review fix: wrong audience -> rejected
    // -----------------------------------------------------------------------

    #[test]
    fn validate_ucan_rejects_wrong_audience() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let context_id = "aud_wrong_ctx";
        let routing_id = compute_routing_id(context_id);
        let routing_id_hex = hex_encode(&routing_id);

        // Build a UCAN with a wrong audience (different routing_id).
        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = UcanPayload {
            iss: issuer_did.clone(),
            aud: "scp:projection:0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
            exp: now + 3600,
            nbf: None,
            nnc: "test-nonce-wrong-aud".to_owned(),
            att: vec![Attenuation {
                with: format!("scp:ctx:{context_id}/messages:read"),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json),
        );
        let signature = signing_key.sign(signing_input.as_bytes());
        let token = format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        );

        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex,
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(
            result.is_err(),
            "UCAN with wrong audience should be rejected"
        );
    }

    // -----------------------------------------------------------------------
    // Review fix: cache respects max capacity
    // -----------------------------------------------------------------------

    #[test]
    fn cache_respects_max_capacity() {
        let mut cache = ProjectionUcanCache::new();
        let now = 1_000_000;

        // Insert MAX_CACHE_ENTRIES + 100 entries.
        for i in 0..MAX_CACHE_ENTRIES + 100 {
            cache.insert(format!("cid_{i}"), format!("id_{i}"), now + (i as u64));
        }

        assert!(
            cache.entries.len() <= MAX_CACHE_ENTRIES,
            "cache should not exceed MAX_CACHE_ENTRIES (got {})",
            cache.entries.len()
        );
    }

    // -----------------------------------------------------------------------
    // Review fix: generation counter prevents stale re-caching
    // -----------------------------------------------------------------------

    #[test]
    fn generation_counter_prevents_stale_recaching() {
        let mut cache = ProjectionUcanCache::new();
        let now = 1_000_000;

        // Capture generation before "key rotation."
        let old_gen = cache.generation();

        // Simulate key rotation.
        cache.clear_and_bump_generation();
        let new_gen = cache.generation();
        assert_ne!(old_gen, new_gen, "generation should have been bumped");

        // Attempt to insert with the old generation — should be refused.
        cache.insert_if_current("stale_cid".to_owned(), "stale_id".to_owned(), now, old_gen);
        assert!(
            !cache.is_valid("stale_cid", now),
            "stale generation should prevent caching"
        );

        // Insert with the new generation — should succeed.
        cache.insert_if_current("fresh_cid".to_owned(), "fresh_id".to_owned(), now, new_gen);
        assert!(
            cache.is_valid("fresh_cid", now),
            "current generation should allow caching"
        );
    }

    // -----------------------------------------------------------------------
    // Review round 2: open context + per-author gated override + empty
    // member_keys -> 401 (not structural fallback)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn open_context_per_author_gated_empty_member_keys_rejects() {
        // An open context with a per-author Gated override but no member keys
        // should return 401 for the gated author, not structurally validate.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "open_gated_empty_keys_ctx";

        let policy = ProjectionPolicy {
            default_rule: ProjectionRule::Public,
            overrides: vec![ProjectionOverride {
                did: DID::from("did:dht:alice"),
                rule: ProjectionRule::Gated,
            }],
        };

        let projected = ProjectedContext::new(
            context_id,
            key.clone(),
            BroadcastAdmission::Open,
            Some(policy),
        );
        // member_keys is empty — no keys configured.
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let storage = InMemoryBlobStorage::new();
        let envelope = test_seal(&key, b"alice content");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        let state = test_state_with(projected_map, storage);
        let routing_hex = hex_encode(&routing_id);

        // Provide a structurally valid UCAN — should still get 401 because
        // member_keys is empty and the per-author override is Gated.
        let ucan_token = build_test_ucan(context_id);
        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/feed"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // The feed default rule is Public (so the feed endpoint itself passes),
        // but per-author filtering should reject alice's messages.
        // Since the default rule is Public, the handler returns 200
        // but alice's messages should be filtered out.
        assert_eq!(
            resp.status(),
            HttpStatus::OK,
            "open context default rule is Public, so 200 is returned"
        );

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let messages = json["messages"].as_array().unwrap();
        assert!(
            messages.is_empty(),
            "alice's messages should be filtered out — empty member_keys means gated auth fails"
        );
    }

    // -----------------------------------------------------------------------
    // Review round 2: wildcard capability rejected
    // -----------------------------------------------------------------------

    #[test]
    fn structural_validation_rejects_wildcard_capability() {
        // A UCAN with scp:ctx:*/messages:read should be rejected even though
        // it structurally matches via cap.matches(&required).
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let context_id = "wildcard_cap_ctx";

        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let payload = UcanPayload {
            iss: "did:dht:test_issuer".to_owned(),
            aud: "scp:projection:unused".to_owned(),
            exp: u64::MAX,
            nbf: None,
            nnc: "test-nonce-wildcard".to_owned(),
            att: vec![Attenuation {
                with: "scp:ctx:*/messages:read".to_owned(),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let signature = vec![0u8; 64];

        let token = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json),
            URL_SAFE_NO_PAD.encode(&signature),
        );

        let result = validate_projection_ucan_structural(&token, context_id);
        assert!(
            result.is_err(),
            "wildcard capability (scp:ctx:*/messages:read) should be rejected"
        );
    }

    #[test]
    fn full_validation_rejects_wildcard_capability() {
        // A properly signed UCAN with scp:ctx:*/messages:read should be
        // rejected by validate_projection_ucan.
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;
        use scp_core::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());

        let context_id = "wildcard_full_ctx";
        let routing_id = compute_routing_id(context_id);
        let routing_id_hex = hex_encode(&routing_id);

        let header = UcanHeader {
            alg: "EdDSA".to_owned(),
            typ: "JWT".to_owned(),
            ucv: "0.10.0".to_owned(),
            kid: None,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = UcanPayload {
            iss: issuer_did.clone(),
            aud: format!("scp:projection:{routing_id_hex}"),
            exp: now + 3600,
            nbf: None,
            nnc: "test-nonce-wildcard-full".to_owned(),
            att: vec![Attenuation {
                // Wildcard context — should be rejected
                with: "scp:ctx:*/messages:read".to_owned(),
                can: "read".to_owned(),
            }],
            prf: vec![],
            fct: None,
            nb: None,
        };

        let header_json = serde_json::to_vec(&header).unwrap();
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json),
        );
        let sig = signing_key.sign(signing_input.as_bytes());

        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let validation_state = UcanValidationState {
            member_keys,
            revoked_tokens: HashSet::new(),
            routing_id_hex,
        };
        let cache = std::sync::RwLock::new(ProjectionUcanCache::new());

        let result = validate_projection_ucan(&token, context_id, &validation_state, &cache);
        assert!(
            result.is_err(),
            "wildcard capability (scp:ctx:*/messages:read) should be rejected in full validation"
        );
    }

    // -----------------------------------------------------------------------
    // SiteConfig validation tests (§18.11.12)
    // -----------------------------------------------------------------------

    #[test]
    fn validate_hostname_rejects_empty() {
        assert!(validate_hostname("").is_err());
    }

    #[test]
    fn validate_hostname_rejects_too_long() {
        let long = "a".repeat(254);
        assert!(validate_hostname(&long).is_err());
    }

    #[test]
    fn validate_hostname_rejects_invalid_chars() {
        assert!(validate_hostname("my_host.com").is_err());
        assert!(validate_hostname("my host.com").is_err());
    }

    #[test]
    fn validate_hostname_rejects_leading_trailing_hyphen() {
        assert!(validate_hostname("-myhost.com").is_err());
        assert!(validate_hostname("myhost-.com").is_err());
    }

    #[test]
    fn validate_hostname_accepts_valid() {
        assert!(validate_hostname("mysite.example.com").is_ok());
        assert!(validate_hostname("a.b.c").is_ok());
        assert!(validate_hostname("my-site.example.com").is_ok());
    }

    #[test]
    fn validate_csp_rejects_unsafe_eval() {
        assert!(validate_csp("default-src 'self' 'unsafe-eval'").is_err());
    }

    #[test]
    fn validate_csp_rejects_unsafe_inline() {
        assert!(validate_csp("default-src 'self' 'unsafe-inline'").is_err());
    }

    #[test]
    fn validate_csp_rejects_unsafe_hashes() {
        assert!(validate_csp("script-src 'unsafe-hashes'").is_err());
    }

    #[test]
    fn validate_csp_rejects_bare_wildcard() {
        assert!(validate_csp("default-src *").is_err());
    }

    #[test]
    fn validate_csp_rejects_data_source() {
        assert!(validate_csp("default-src 'self' data:").is_err());
    }

    #[test]
    fn validate_csp_rejects_blob_source() {
        assert!(validate_csp("default-src 'self' blob:").is_err());
    }

    #[test]
    fn validate_csp_accepts_valid() {
        assert!(validate_csp("default-src 'self'").is_ok());
        assert!(validate_csp("default-src 'self'; img-src *.example.com").is_ok());
    }

    #[test]
    fn validate_csp_case_insensitive_forbidden_keywords() {
        // Mixed-case variants must also be rejected.
        assert!(validate_csp("default-src 'self' 'Unsafe-Eval'").is_err());
        assert!(validate_csp("default-src 'self' 'UNSAFE-INLINE'").is_err());
        assert!(validate_csp("script-src 'Unsafe-Hashes'").is_err());
        assert!(validate_csp("default-src 'self' Data:").is_err());
        assert!(validate_csp("default-src 'self' Blob:").is_err());
    }

    #[test]
    fn validate_site_config_rejects_node_hostname() {
        let config = SiteConfig {
            hostname: "node.example.com".into(),
            ..SiteConfig::default()
        };
        let existing = HashSet::new();
        assert!(validate_site_config(&config, Some("node.example.com"), &existing).is_err());
    }

    #[test]
    fn validate_site_config_rejects_duplicate_hostname() {
        let config = SiteConfig {
            hostname: "mysite.example.com".into(),
            ..SiteConfig::default()
        };
        let mut existing = HashSet::new();
        existing.insert("mysite.example.com".to_owned());
        assert!(validate_site_config(&config, None, &existing).is_err());
    }

    #[test]
    fn validate_site_config_rejects_zero_retention() {
        let config = SiteConfig {
            hostname: "mysite.example.com".into(),
            deploy_retention_count: 0,
            ..SiteConfig::default()
        };
        let existing = HashSet::new();
        assert!(validate_site_config(&config, None, &existing).is_err());
    }

    #[test]
    fn validate_site_config_rejects_excessive_retention() {
        let config = SiteConfig {
            hostname: "mysite.example.com".into(),
            deploy_retention_count: 9,
            ..SiteConfig::default()
        };
        let existing = HashSet::new();
        assert!(validate_site_config(&config, None, &existing).is_err());
    }

    #[test]
    fn validate_site_config_accepts_valid() {
        let config = SiteConfig {
            hostname: "mysite.example.com".into(),
            ..SiteConfig::default()
        };
        let existing = HashSet::new();
        assert!(validate_site_config(&config, None, &existing).is_ok());
    }

    // -----------------------------------------------------------------------
    // Deploy management tests (§18.11.11)
    // -----------------------------------------------------------------------

    #[test]
    fn commit_deploy_builds_path_index() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new("deploy-test", key, BroadcastAdmission::Open, None);
        ctx.set_site_config(SiteConfig {
            hostname: "test.example.com".into(),
            ..SiteConfig::default()
        });

        let mut entries = HashMap::new();
        let path = ContentPath::new("/index.html").unwrap();
        entries.insert(path.clone(), entry_raw([0xAA; 32]));

        let count = ctx.commit_deploy("deploy-1".into(), entries);
        assert_eq!(count, 1);

        let guard = ctx.path_index.load();
        let state = guard.as_ref().as_ref().unwrap();
        assert_eq!(state.deploy_id, "deploy-1");
        assert_eq!(state.index.get(&path).unwrap().blob_id, [0xAA; 32]);
    }

    #[test]
    fn commit_deploy_retains_previous() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut ctx =
            ProjectedContext::new("deploy-retention", key, BroadcastAdmission::Open, None);
        ctx.set_site_config(SiteConfig {
            hostname: "test2.example.com".into(),
            deploy_retention_count: 3,
            ..SiteConfig::default()
        });

        // Commit 3 deploys.
        let path = ContentPath::new("/index.html").unwrap();
        for i in 0..3 {
            let mut entries = HashMap::new();
            entries.insert(path.clone(), entry_raw([i; 32]));
            ctx.commit_deploy(format!("deploy-{i}"), entries);
        }

        // Current is deploy-2, history has deploy-1 and deploy-0 (retention=3, so 2 history).
        let guard = ctx.path_index.load();
        assert_eq!(guard.as_ref().as_ref().unwrap().deploy_id, "deploy-2");
        assert_eq!(ctx.deploy_history.len(), 2);
        assert_eq!(ctx.deploy_history[0].deploy_id, "deploy-1");
        assert_eq!(ctx.deploy_history[1].deploy_id, "deploy-0");
    }

    #[test]
    fn commit_deploy_evicts_beyond_retention() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new("deploy-evict", key, BroadcastAdmission::Open, None);
        ctx.set_site_config(SiteConfig {
            hostname: "test3.example.com".into(),
            deploy_retention_count: 2, // current + 1 historical
            ..SiteConfig::default()
        });

        let path = ContentPath::new("/index.html").unwrap();
        for i in 0..5 {
            let mut entries = HashMap::new();
            entries.insert(path.clone(), entry_raw([i; 32]));
            ctx.commit_deploy(format!("deploy-{i}"), entries);
        }

        // Current is deploy-4, history only has deploy-3 (retention=2).
        let guard = ctx.path_index.load();
        assert_eq!(guard.as_ref().as_ref().unwrap().deploy_id, "deploy-4");
        assert_eq!(ctx.deploy_history.len(), 1);
        assert_eq!(ctx.deploy_history[0].deploy_id, "deploy-3");
    }

    #[test]
    fn rollback_deploy_swaps_back() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new("deploy-rollback", key, BroadcastAdmission::Open, None);
        ctx.set_site_config(SiteConfig {
            hostname: "test4.example.com".into(),
            deploy_retention_count: 3,
            ..SiteConfig::default()
        });

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries1 = HashMap::new();
        entries1.insert(path.clone(), entry_raw([0x01; 32]));
        ctx.commit_deploy("deploy-1".into(), entries1);

        let mut entries2 = HashMap::new();
        entries2.insert(path.clone(), entry_raw([0x02; 32]));
        ctx.commit_deploy("deploy-2".into(), entries2);

        // Current is deploy-2. Rollback to deploy-1.
        assert!(ctx.rollback_deploy("deploy-1"));

        let guard = ctx.path_index.load();
        let state = guard.as_ref().as_ref().unwrap();
        assert_eq!(state.deploy_id, "deploy-1");
        assert_eq!(state.index.get(&path).unwrap().blob_id, [0x01; 32]);
    }

    #[test]
    fn rollback_nonexistent_deploy_fails() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut ctx =
            ProjectedContext::new("deploy-rollback-fail", key, BroadcastAdmission::Open, None);
        ctx.set_site_config(SiteConfig {
            hostname: "test5.example.com".into(),
            ..SiteConfig::default()
        });

        assert!(!ctx.rollback_deploy("nonexistent"));
    }

    #[test]
    fn load_manifest_rebuilds_index() {
        let key = generate_broadcast_key("did:dht:alice");
        let mut ctx = ProjectedContext::new("deploy-manifest", key, BroadcastAdmission::Open, None);
        ctx.set_site_config(SiteConfig {
            hostname: "test6.example.com".into(),
            ..SiteConfig::default()
        });

        let manifest = DeployManifest {
            deploy_id: "manifest-deploy".into(),
            entries: vec![
                DeployManifestEntry {
                    path: "/index.html".into(),
                    blob_id: hex_encode(&[0xAA; 32]),
                    content_hash: String::new(),
                    immutable: false,
                    content_type: Some("text/html".into()),
                },
                DeployManifestEntry {
                    path: "/style.css".into(),
                    blob_id: hex_encode(&[0xBB; 32]),
                    content_hash: String::new(),
                    immutable: false,
                    content_type: Some("text/css".into()),
                },
            ],
        };

        ctx.load_manifest(&manifest).unwrap();

        let guard = ctx.path_index.load();
        let state = guard.as_ref().as_ref().unwrap();
        assert_eq!(state.deploy_id, "manifest-deploy");
        assert_eq!(state.index.len(), 2);
        // content_type survives the manifest round-trip into the path index.
        let index_path = ContentPath::new("/index.html").unwrap();
        assert_eq!(
            state
                .index
                .get(&index_path)
                .unwrap()
                .content_type
                .as_deref(),
            Some("text/html")
        );
        let css_path = ContentPath::new("/style.css").unwrap();
        assert_eq!(
            state.index.get(&css_path).unwrap().content_type.as_deref(),
            Some("text/css")
        );
    }

    // -----------------------------------------------------------------------
    // Site endpoint integration tests (§18.11.10)
    // -----------------------------------------------------------------------

    use scp_core::context::broadcast_content::{
        BROADCAST_CONTENT_VERSION, BroadcastContent, ContentMetadata, MimeType,
    };

    use super::test_helpers::{entry_for, store_content_blob};

    #[tokio::test]
    async fn site_returns_correct_content_type_and_body() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_ctx_ok";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "mysite.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Create and store a BroadcastContent with path and content_type.
        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("deploy-1".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>Hello</h1>".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        // Commit deploy.
        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("deploy-1".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        // Check Content-Type.
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(ct, "text/html");

        // Check body.
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"<h1>Hello</h1>");
    }

    #[tokio::test]
    async fn site_handler_conditional_get_returns_304_before_decrypt() {
        // A conditional GET whose If-None-Match matches the
        // "<deploy_id>:<content_hash>" ETag must short-circuit to 304 BEFORE
        // the handler fetches and decrypts the blob (decryption-amplification
        // guard). The content_hash lives in the path index, captured at commit
        // time, so the 304 needs no plaintext.
        //
        // Hermetic proof of "before decrypt": the PathEntry points at a
        // blob_id that is ABSENT from blob storage. The fetch+decrypt path
        // would therefore return 404 (Ok(None) -> not_found_no_store). If the
        // handler still answers 304, it provably short-circuited before the
        // storage fetch. Remove the early-304 block and this test fails (404).
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_ctx_304_before_decrypt";
        let mut projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "early304.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        // Empty storage on purpose: the matched blob does not exist.
        let storage = InMemoryBlobStorage::new();

        let deploy_id = "deploy-early304";
        let content_hash =
            scp_core::context::broadcast_content::compute_etag(b"<h1>cached body</h1>");
        let absent_blob_id = [0x5A; 32];

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(
            path,
            PathEntry {
                blob_id: absent_blob_id,
                content_hash: content_hash.clone(),
                immutable: false,
                content_type: Some("text/html".into()),
            },
        );
        projected.commit_deploy(deploy_id.into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let etag_value = format!("\"{deploy_id}:{content_hash}\"");
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .header(axum::http::header::IF_NONE_MATCH, &etag_value)
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // Short-circuit before fetch+decrypt: 304, NOT 404.
        assert_eq!(resp.status(), HttpStatus::NOT_MODIFIED);

        // 304 carries the same revalidation headers as the 200/post-decrypt
        // path: the matching ETag and a must-revalidate Cache-Control.
        let headers = resp.headers().clone();
        let etag = headers
            .get(axum::http::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(etag, etag_value);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "public, max-age=0, must-revalidate");

        // Full header parity with the served 200/post-decrypt-304 path: the
        // early-304 emits the same Content-Type, captured in the path index at
        // commit time, so the two 304 paths are byte-identical for a mutable
        // asset.
        let ct = headers
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(ct, "text/html");

        // 304 has an empty body.
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body.is_empty());
    }

    #[tokio::test]
    async fn site_handler_conditional_get_non_matching_falls_through_to_decrypt() {
        // Counterpart to the early-304 proof: a NON-matching If-None-Match
        // must NOT short-circuit. With the blob absent from storage, falling
        // through to the fetch path yields 404 — proving the early-304 only
        // fires on an exact ETag match.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_ctx_304_nomatch";
        let mut projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "nomatch304.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let deploy_id = "deploy-nomatch";
        let content_hash =
            scp_core::context::broadcast_content::compute_etag(b"<h1>cached body</h1>");

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(
            path,
            PathEntry {
                blob_id: [0x5A; 32],
                content_hash,
                immutable: false,
                content_type: None,
            },
        );
        projected.commit_deploy(deploy_id.into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        // A stale/wrong ETag (different deploy id) must not match.
        let wrong_etag = format!("\"other-deploy:{}\"", "00".repeat(32));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .header(axum::http::header::IF_NONE_MATCH, &wrong_etag)
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // No short-circuit: fetch path runs, blob absent -> 404.
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);
    }

    #[tokio::test]
    async fn site_returns_all_security_headers() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_headers_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "headers.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/page.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-1".into()),
                etag: None,
                immutable: false,
            },
            body: b"hello".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/page.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-1".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/page.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let h = resp.headers();
        assert_eq!(
            h.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            h.get("content-security-policy").unwrap().to_str().unwrap(),
            "default-src 'self'"
        );
        assert_eq!(h.get("x-frame-options").unwrap().to_str().unwrap(), "DENY");
        assert!(
            h.get("strict-transport-security")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("max-age=63072000")
        );
        assert_eq!(
            h.get("cross-origin-opener-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            h.get("cross-origin-embedder-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "require-corp"
        );
        assert!(h.get("permissions-policy").is_some());
        assert_eq!(
            h.get("referrer-policy").unwrap().to_str().unwrap(),
            "same-origin"
        );
    }

    #[tokio::test]
    async fn site_immutable_content_uses_immutable_cache() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_immutable_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "immutable.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/assets/style.a1b2c3.css").unwrap()),
                content_type: Some(MimeType::new("text/css").unwrap()),
                deploy_id: Some("d-2".into()),
                etag: None,
                immutable: true,
            },
            body: b"body { color: red }".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/assets/style.a1b2c3.css").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-2".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/site/assets/style.a1b2c3.css"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cc.contains("immutable"));
        assert!(cc.contains("max-age=31536000"));
        // Open admission => public cache.
        assert!(cc.contains("public"));
    }

    #[tokio::test]
    async fn site_gated_immutable_uses_private_cache() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_gated_immutable_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let mut projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        projected.set_site_config(SiteConfig {
            hostname: "gated-immutable.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/assets/app.hash.js").unwrap()),
                content_type: Some(MimeType::new("application/javascript").unwrap()),
                deploy_id: Some("gated-d1".into()),
                etag: None,
                immutable: true,
            },
            body: b"console.log('gated')".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/assets/app.hash.js").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("gated-d1".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let ucan_token = build_signed_test_ucan(context_id, &signing_key);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/site/assets/app.hash.js"
            ))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        // Gated admission => private cache.
        assert_eq!(cc, "private, immutable, max-age=31536000");
    }

    #[tokio::test]
    async fn site_gated_non_immutable_uses_private_cache() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_gated_non_immutable_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let mut projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        projected.set_site_config(SiteConfig {
            hostname: "gated-non-immutable.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("gated-d2".into()),
                etag: None,
                immutable: false,
            },
            body: b"<html>gated mutable</html>".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("gated-d2".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let ucan_token = build_signed_test_ucan(context_id, &signing_key);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        // Gated admission + non-immutable => private, must-revalidate.
        assert_eq!(cc, "private, max-age=0, must-revalidate");
    }

    #[tokio::test]
    async fn site_must_revalidate_for_non_immutable() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_revalidate_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "reval.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-3".into()),
                etag: None,
                immutable: false,
            },
            body: b"<html>revalidate me</html>".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-3".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cc.contains("must-revalidate"));
        assert!(cc.contains("max-age=0"));

        // ETag should be present.
        assert!(resp.headers().get(axum::http::header::ETAG).is_some());
    }

    #[tokio::test]
    async fn site_404_returns_no_store() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_404_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "notfound.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        // Commit an empty deploy.
        projected.commit_deploy("empty-deploy".into(), HashMap::new());

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/site/nonexistent.html"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "no-store");
    }

    // -----------------------------------------------------------------------
    // Clean-URL fallback (§10.12.11): extensionless `<path>` -> `<path>.html`,
    // directory `<dir>/` (or `<dir>`) -> `<dir>/index.html`. Standard
    // static-host behavior; in-memory path-index only, no filesystem.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_extensionless_path_resolves_to_html() {
        // Only `/white-paper.html` is deployed; a request for `/white-paper`
        // (no extension) must resolve to it and serve it exactly.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_clean_html_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "clean-html.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/white-paper.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-clean-html".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>white paper</h1>".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/white-paper.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-clean-html".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        // Request WITHOUT the `.html` extension.
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/white-paper"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(ct, "text/html");

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"<h1>white paper</h1>");
    }

    #[tokio::test]
    async fn site_extensionless_conditional_get_304_before_decrypt() {
        // The pre-decrypt early-304 must work when the entry was reached via the
        // clean-URL fallback (extensionless `/white-paper` -> `/white-paper.html`),
        // not only on an exact-path match. The entry points at a blob that is
        // ABSENT from storage: if the handler reached fetch+decrypt it would
        // 404, so a 304 proves it short-circuited on the RESOLVED entry's
        // content_hash before decrypting.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_clean_304_ctx";
        let mut projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "clean-304.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        // Empty storage on purpose: the matched blob does not exist.
        let storage = InMemoryBlobStorage::new();

        let deploy_id = "d-clean-304";
        let content_hash = scp_core::context::broadcast_content::compute_etag(b"<h1>cached</h1>");
        let absent_blob_id = [0x7C; 32];

        // Only the `.html` form is in the index; the request omits the suffix.
        let path = ContentPath::new("/white-paper.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(
            path,
            PathEntry {
                blob_id: absent_blob_id,
                content_hash: content_hash.clone(),
                immutable: false,
                content_type: Some("text/html".into()),
            },
        );
        projected.commit_deploy(deploy_id.into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let etag_value = format!("\"{deploy_id}:{content_hash}\"");
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/white-paper"))
            .header(axum::http::header::IF_NONE_MATCH, &etag_value)
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // Short-circuit before fetch+decrypt of the absent blob: 304, not 404.
        assert_eq!(resp.status(), HttpStatus::NOT_MODIFIED);

        // The 304 carries the resolved entry's ETag and Content-Type.
        let headers = resp.headers().clone();
        assert_eq!(
            headers
                .get(axum::http::header::ETAG)
                .unwrap()
                .to_str()
                .unwrap(),
            etag_value,
        );
        assert_eq!(
            headers
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/html",
        );
    }

    #[tokio::test]
    async fn site_directory_request_resolves_to_index_html() {
        // `/docs/index.html` is deployed; both `/docs/` (trailing slash) and
        // `/docs` (bare) must resolve to it and serve it exactly.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_clean_dir_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "clean-dir.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/docs/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-clean-dir".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>docs index</h1>".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/docs/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-clean-dir".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);

        // Trailing-slash directory request.
        let req_slash = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/docs/"))
            .body(Body::empty())
            .unwrap();
        let resp_slash = router.clone().oneshot(req_slash).await.unwrap();
        assert_eq!(resp_slash.status(), HttpStatus::OK);
        let body_slash = resp_slash.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_slash[..], b"<h1>docs index</h1>");

        // Bare directory request (no trailing slash) resolves identically.
        let req_bare = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/docs"))
            .body(Body::empty())
            .unwrap();
        let resp_bare = router.oneshot(req_bare).await.unwrap();
        assert_eq!(resp_bare.status(), HttpStatus::OK);
        let ct = resp_bare
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(ct, "text/html");
        let body_bare = resp_bare.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_bare[..], b"<h1>docs index</h1>");
    }

    #[tokio::test]
    async fn site_trailing_slash_prefers_index_over_sibling_html() {
        // Both `/docs.html` and `/docs/index.html` are deployed. A trailing-slash
        // request (`/docs/`) explicitly names the directory, so it must serve
        // the directory index — NOT the sibling `/docs.html` — matching
        // nginx/Apache. A bare request (`/docs`) still serves `/docs.html`.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_clean_slash_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "clean-slash.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Sibling `/docs.html`.
        let sibling = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/docs.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-clean-slash".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>docs sibling html</h1>".to_vec(),
        };
        let sibling_blob = store_content_blob(&storage, routing_id, &key, &sibling).await;

        // Directory index `/docs/index.html`.
        let index_doc = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/docs/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-clean-slash".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>docs dir index</h1>".to_vec(),
        };
        let index_blob = store_content_blob(&storage, routing_id, &key, &index_doc).await;

        let mut entries = HashMap::new();
        entries.insert(
            ContentPath::new("/docs.html").unwrap(),
            entry_for(sibling_blob, &sibling),
        );
        entries.insert(
            ContentPath::new("/docs/index.html").unwrap(),
            entry_for(index_blob, &index_doc),
        );
        projected.commit_deploy("d-clean-slash".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);

        // Trailing-slash request resolves to the directory INDEX, not the
        // sibling `/docs.html`.
        let req_slash = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/docs/"))
            .body(Body::empty())
            .unwrap();
        let resp_slash = router.clone().oneshot(req_slash).await.unwrap();
        assert_eq!(resp_slash.status(), HttpStatus::OK);
        let body_slash = resp_slash.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_slash[..], b"<h1>docs dir index</h1>");

        // Bare (no trailing slash) request still serves the sibling `/docs.html`
        // via the extensionless fallback — unchanged behavior.
        let req_bare = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/docs"))
            .body(Body::empty())
            .unwrap();
        let resp_bare = router.oneshot(req_bare).await.unwrap();
        assert_eq!(resp_bare.status(), HttpStatus::OK);
        let body_bare = resp_bare.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body_bare[..], b"<h1>docs sibling html</h1>");
    }

    #[tokio::test]
    async fn site_clean_url_genuinely_missing_still_404s() {
        // A path with no exact, no `.html`, and no directory-index candidate in
        // the index must still 404 (Cache-Control: no-store) — the fallback
        // does not invent content.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_clean_miss_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "clean-miss.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Deploy ONE asset so the deploy is non-empty, but it does not match
        // any candidate derived from the requested path.
        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/white-paper.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-clean-miss".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>white paper</h1>".to_vec(),
        };
        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;
        let path = ContentPath::new("/white-paper.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-clean-miss".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/totally-missing"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);
        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "no-store");
    }

    #[test]
    fn resolve_site_entry_rejects_traversal_candidates() {
        // The fallback derives candidates via `ContentPath::new`, which rejects
        // `..` segments. A traversal-shaped request must never resolve to an
        // index entry — even one that, decoded naively, could escape the mount.
        let mut index: PathIndex = HashMap::new();
        // A "secret" sibling the attacker would want to reach.
        index.insert(
            ContentPath::new("/secret.html").unwrap(),
            entry_raw([0x11; 32]),
        );
        index.insert(
            ContentPath::new("/index.html").unwrap(),
            entry_raw([0x22; 32]),
        );

        // Traversal forms: each must yield None (no candidate validates).
        for traversal in [
            "/../secret",
            "/../secret.html",
            "/docs/../../secret",
            "/..",
            "/../",
            "/a/../secret",
        ] {
            assert!(
                resolve_site_entry(&index, traversal).is_none(),
                "traversal candidate {traversal} must not resolve",
            );
        }

        // Sanity: a legitimate extensionless request DOES resolve, proving the
        // resolver is wired (the traversal rejections above are meaningful).
        let resolved = resolve_site_entry(&index, "/secret").expect("clean URL resolves");
        assert_eq!(resolved.blob_id, [0x11; 32]);
    }

    #[tokio::test]
    async fn site_clean_url_traversal_request_404s() {
        // End-to-end: a traversal-shaped request through the live handler must
        // 404, never serving a sibling asset via the clean-URL fallback.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_clean_traversal_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "clean-traversal.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();
        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/secret.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("d-clean-traversal".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>secret</h1>".to_vec(),
        };
        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;
        let path = ContentPath::new("/secret.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("d-clean-traversal".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        // `%2e%2e` would be percent-decoded by axum; a literal `..` segment in
        // the wildcard tail reaches the handler and must be rejected.
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/sub/../secret"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);
    }

    #[tokio::test]
    async fn site_no_deploy_returns_404() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_no_deploy_ctx";
        let mut projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "nodeploy.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);
    }

    #[tokio::test]
    async fn site_no_site_config_returns_404() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_no_config_ctx";
        let projected = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        let routing_id = projected.routing_id;

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);
    }

    #[tokio::test]
    async fn site_atomic_deploy_switches_on_commit() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_atomic_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "atomic.example.com".into(),
            deploy_retention_count: 3,
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // First deploy: /index.html -> "v1"
        let content_v1 = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("v1".into()),
                etag: None,
                immutable: false,
            },
            body: b"version 1".to_vec(),
        };
        let blob_v1 = store_content_blob(&storage, routing_id, &key, &content_v1).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries1 = HashMap::new();
        entries1.insert(path.clone(), entry_for(blob_v1, &content_v1));
        projected.commit_deploy("v1".into(), entries1);

        // Second deploy: /index.html -> "v2"
        let content_v2 = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("v2".into()),
                etag: None,
                immutable: false,
            },
            body: b"version 2".to_vec(),
        };
        let blob_v2 = store_content_blob(&storage, routing_id, &key, &content_v2).await;

        let mut entries2 = HashMap::new();
        entries2.insert(path, entry_for(blob_v2, &content_v2));
        projected.commit_deploy("v2".into(), entries2);

        // Verify current deploy is v2.
        let guard = projected.path_index.load();
        assert_eq!(guard.as_ref().as_ref().unwrap().deploy_id, "v2");

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"version 2");
    }

    #[tokio::test]
    async fn site_legacy_messages_not_served() {
        // Legacy messages (no magic prefix) should return 404 on site endpoint.
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_legacy_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "legacy.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Store a legacy blob (raw bytes, no BroadcastContent magic).
        let envelope = test_seal(&key, b"just raw bytes");
        let envelope_bytes = rmp_serde::to_vec(&envelope).unwrap();
        let blob_bytes = test_helpers::wrap_in_outer_envelope(routing_id, envelope_bytes);
        let blob_id = {
            let mut h = Sha256::new();
            h.update(&blob_bytes);
            let r: [u8; 32] = h.finalize().into();
            r
        };
        storage
            .store(routing_id, blob_id, None, HOUR, blob_bytes)
            .await
            .unwrap();

        // Put this blob in the path index anyway.
        let path = ContentPath::new("/old-page.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_raw(blob_id));
        projected.commit_deploy("legacy-deploy".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/old-page.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // Legacy messages should return 404 on site endpoint.
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);
    }

    // -----------------------------------------------------------------------
    // Group 1: E2E Deploy Lifecycle — publish, commit, serve (§18.11.10)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_e2e_deploy_lifecycle_publish_commit_serve() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "e2e_deploy_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "e2e.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Serialize BroadcastContent with test payload.
        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("deploy-e2e".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>E2E</h1>".to_vec(),
        };

        // Encrypt with seal_broadcast (via helper), store blob.
        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        // Commit deploy.
        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("deploy-e2e".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        // GET /site/index.html via oneshot.
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();

        // Assert 200.
        assert_eq!(resp.status(), HttpStatus::OK);

        // Assert Content-Type: text/html.
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(ct, "text/html");

        // Assert Cache-Control has must-revalidate (non-immutable content).
        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(cc.contains("must-revalidate"), "Cache-Control: {cc}");

        // Assert ETag present.
        assert!(
            resp.headers().get(axum::http::header::ETAG).is_some(),
            "ETag header must be present"
        );

        // Assert all 8 security headers.
        let h = resp.headers();
        assert_eq!(
            h.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            h.get("content-security-policy").unwrap().to_str().unwrap(),
            "default-src 'self'"
        );
        assert_eq!(h.get("x-frame-options").unwrap().to_str().unwrap(), "DENY");
        assert!(
            h.get("strict-transport-security")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("max-age=63072000")
        );
        assert_eq!(
            h.get("cross-origin-opener-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            h.get("cross-origin-embedder-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "require-corp"
        );
        assert!(h.get("permissions-policy").is_some());
        assert_eq!(
            h.get("referrer-policy").unwrap().to_str().unwrap(),
            "same-origin"
        );

        // Assert body.
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"<h1>E2E</h1>");
    }

    // -----------------------------------------------------------------------
    // Group 2: Atomic Deploy Switch (§18.11.11)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_atomic_deploy_serves_correct_version() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "atomic_version_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "atomic-v.example.com".into(),
            deploy_retention_count: 3,
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Deploy v1: /index.html->"v1", /style.css->"v1-css"
        let v1_html = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("v1".into()),
                etag: None,
                immutable: false,
            },
            body: b"v1".to_vec(),
        };
        let v1_css = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/style.css").unwrap()),
                content_type: Some(MimeType::new("text/css").unwrap()),
                deploy_id: Some("v1".into()),
                etag: None,
                immutable: false,
            },
            body: b"v1-css".to_vec(),
        };
        let blob_v1_html = store_content_blob(&storage, routing_id, &key, &v1_html).await;
        let blob_v1_css = store_content_blob(&storage, routing_id, &key, &v1_css).await;

        let path_html = ContentPath::new("/index.html").unwrap();
        let path_css = ContentPath::new("/style.css").unwrap();
        let mut entries1 = HashMap::new();
        entries1.insert(path_html.clone(), entry_for(blob_v1_html, &v1_html));
        entries1.insert(path_css.clone(), entry_for(blob_v1_css, &v1_css));
        projected.commit_deploy("v1".into(), entries1);

        // Deploy v2: /index.html->"v2", /style.css->"v2-css"
        let v2_html = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("v2".into()),
                etag: None,
                immutable: false,
            },
            body: b"v2".to_vec(),
        };
        let v2_css = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/style.css").unwrap()),
                content_type: Some(MimeType::new("text/css").unwrap()),
                deploy_id: Some("v2".into()),
                etag: None,
                immutable: false,
            },
            body: b"v2-css".to_vec(),
        };
        let blob_v2_html = store_content_blob(&storage, routing_id, &key, &v2_html).await;
        let blob_v2_css = store_content_blob(&storage, routing_id, &key, &v2_css).await;

        let mut entries2 = HashMap::new();
        entries2.insert(path_html, entry_for(blob_v2_html, &v2_html));
        entries2.insert(path_css, entry_for(blob_v2_css, &v2_css));
        projected.commit_deploy("v2".into(), entries2);

        // Verify both serve v2 (no mixed state) after atomic deploy switch.
        let mut pm = HashMap::new();
        pm.insert(routing_id, projected);
        let state = test_state_with(pm, storage);
        let routing_hex = hex_encode(&routing_id);

        let router = broadcast_projection_router(Arc::clone(&state));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"v2");

        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/style.css"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"v2-css");
    }

    // -----------------------------------------------------------------------
    // Group 3: Deploy Rollback E2E (§18.11.11)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_rollback_serves_previous_via_http() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "rollback_http_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "rollback.example.com".into(),
            deploy_retention_count: 3,
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Deploy v1.
        let v1_content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("v1".into()),
                etag: None,
                immutable: false,
            },
            body: b"rollback-v1".to_vec(),
        };
        let blob_v1 = store_content_blob(&storage, routing_id, &key, &v1_content).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries1 = HashMap::new();
        entries1.insert(path.clone(), entry_for(blob_v1, &v1_content));
        projected.commit_deploy("v1".into(), entries1);

        // Deploy v2.
        let v2_content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("v2".into()),
                etag: None,
                immutable: false,
            },
            body: b"rollback-v2".to_vec(),
        };
        let blob_v2 = store_content_blob(&storage, routing_id, &key, &v2_content).await;

        let mut entries2 = HashMap::new();
        entries2.insert(path, entry_for(blob_v2, &v2_content));
        projected.commit_deploy("v2".into(), entries2);

        // Verify v2 is the current deploy.
        {
            let guard = projected.path_index.load();
            assert_eq!(guard.as_ref().as_ref().unwrap().deploy_id, "v2");
        }

        // Rollback to v1.
        assert!(projected.rollback_deploy("v1"));

        // Verify v1 content served via HTTP after rollback.
        let routing_hex = hex_encode(&routing_id);
        let mut pm = HashMap::new();
        pm.insert(routing_id, projected);
        let state = test_state_with(pm, storage);

        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"rollback-v1");
    }

    // -----------------------------------------------------------------------
    // Group 4: Gated Site Auth (§18.11.10 + §18.11.5)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_gated_rejects_without_ucan() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_gated_reject_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let mut projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        projected.set_site_config(SiteConfig {
            hostname: "gated-site.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("gated-d1".into()),
                etag: None,
                immutable: false,
            },
            body: b"gated content".to_vec(),
        };
        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("gated-d1".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        // Request without auth -> 401.
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn site_gated_accepts_valid_signed_ucan() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_gated_accept_ctx";

        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut member_keys = HashMap::new();
        member_keys.insert(issuer_did, pk);

        let mut projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            member_keys,
        );
        projected.set_site_config(SiteConfig {
            hostname: "gated-accept.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("gated-d2".into()),
                etag: None,
                immutable: false,
            },
            body: b"gated accepted".to_vec(),
        };
        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("gated-d2".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, storage);
        let router = broadcast_projection_router(state);

        // Request with valid signed UCAN -> 200.
        let ucan_token = build_signed_test_ucan(context_id, &signing_key);
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .header("Authorization", format!("Bearer {ucan_token}"))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"gated accepted");
    }

    // -----------------------------------------------------------------------
    // Group 8: Manifest Reload (§18.11.10)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_manifest_reload_serves_after_restart() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "manifest_reload_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "manifest.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        let storage = InMemoryBlobStorage::new();

        // Commit deploy with 2 assets.
        let html_content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("mfst-d1".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>Manifest</h1>".to_vec(),
        };
        let css_content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/style.css").unwrap()),
                content_type: Some(MimeType::new("text/css").unwrap()),
                deploy_id: Some("mfst-d1".into()),
                etag: None,
                immutable: false,
            },
            body: b"body { margin: 0 }".to_vec(),
        };

        let blob_html = store_content_blob(&storage, routing_id, &key, &html_content).await;
        let blob_css = store_content_blob(&storage, routing_id, &key, &css_content).await;

        let path_html = ContentPath::new("/index.html").unwrap();
        let path_css = ContentPath::new("/style.css").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path_html, entry_for(blob_html, &html_content));
        entries.insert(path_css, entry_for(blob_css, &css_content));
        projected.commit_deploy("mfst-d1".into(), entries);

        // Extract the deploy manifest.
        let manifest = DeployManifest {
            deploy_id: "mfst-d1".into(),
            entries: vec![
                DeployManifestEntry {
                    path: "/index.html".into(),
                    blob_id: hex_encode(&blob_html),
                    content_hash: scp_core::context::broadcast_content::compute_etag(
                        &html_content.body,
                    ),
                    immutable: html_content.metadata.immutable,
                    content_type: html_content
                        .metadata
                        .content_type
                        .as_ref()
                        .map(|m| m.as_str().to_owned()),
                },
                DeployManifestEntry {
                    path: "/style.css".into(),
                    blob_id: hex_encode(&blob_css),
                    content_hash: scp_core::context::broadcast_content::compute_etag(
                        &css_content.body,
                    ),
                    immutable: css_content.metadata.immutable,
                    content_type: css_content
                        .metadata
                        .content_type
                        .as_ref()
                        .map(|m| m.as_str().to_owned()),
                },
            ],
        };

        // Create a NEW projected context (simulating restart).
        let mut reloaded = ProjectedContext::new(context_id, key, BroadcastAdmission::Open, None);
        reloaded.set_site_config(SiteConfig {
            hostname: "manifest.example.com".into(),
            ..SiteConfig::default()
        });
        assert_eq!(reloaded.routing_id, routing_id);

        // Load manifest to rebuild the path index.
        reloaded.load_manifest(&manifest).unwrap();

        // Verify HTTP serving works from the reloaded manifest.
        let mut pm = HashMap::new();
        pm.insert(routing_id, reloaded);
        let state = test_state_with(pm, storage);

        let routing_hex = hex_encode(&routing_id);

        let router = broadcast_projection_router(Arc::clone(&state));
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"<h1>Manifest</h1>");

        let router = broadcast_projection_router(state);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/style.css"))
            .body(Body::empty())
            .unwrap();
        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), HttpStatus::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"body { margin: 0 }");
    }

    // -----------------------------------------------------------------------
    // Group 9+10: 404 with Security Headers (§18.11.10)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn site_404_includes_all_security_headers() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_404_sec_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "sec404.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;

        // Commit an empty deploy so the site is "active" but the path doesn't exist.
        projected.commit_deploy("empty-deploy".into(), HashMap::new());

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let state = test_state_with(projected_map, InMemoryBlobStorage::new());
        let router = broadcast_projection_router(state);

        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!(
                "/scp/broadcast/{routing_hex}/site/nonexistent.html"
            ))
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();

        // Assert 404.
        assert_eq!(resp.status(), HttpStatus::NOT_FOUND);

        // Assert no-store cache control.
        let cc = resp
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "no-store");

        // Assert all 8 security headers present.
        let h = resp.headers();
        assert_eq!(
            h.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            h.get("content-security-policy").unwrap().to_str().unwrap(),
            "default-src 'self'"
        );
        assert_eq!(h.get("x-frame-options").unwrap().to_str().unwrap(), "DENY");
        assert!(
            h.get("strict-transport-security")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("max-age=63072000")
        );
        assert_eq!(
            h.get("cross-origin-opener-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            h.get("cross-origin-embedder-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "require-corp"
        );
        assert!(h.get("permissions-policy").is_some());
        assert_eq!(
            h.get("referrer-policy").unwrap().to_str().unwrap(),
            "same-origin"
        );
    }

    // -----------------------------------------------------------------------
    // E2E workflow: broadcast content delivery lifecycle
    // -----------------------------------------------------------------------

    /// Asserts all 8 security headers are present on a response.
    fn assert_security_headers(h: &axum::http::HeaderMap) {
        assert_eq!(
            h.get("x-content-type-options").unwrap().to_str().unwrap(),
            "nosniff"
        );
        assert_eq!(
            h.get("content-security-policy").unwrap().to_str().unwrap(),
            "default-src 'self'"
        );
        assert_eq!(h.get("x-frame-options").unwrap().to_str().unwrap(), "DENY");
        assert!(
            h.get("strict-transport-security")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("max-age=63072000")
        );
        assert_eq!(
            h.get("cross-origin-opener-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            h.get("cross-origin-embedder-policy")
                .unwrap()
                .to_str()
                .unwrap(),
            "require-corp"
        );
        assert!(h.get("permissions-policy").is_some());
        assert_eq!(
            h.get("referrer-policy").unwrap().to_str().unwrap(),
            "same-origin"
        );
    }

    /// Issues a GET to the site path and returns `(status, headers, body_bytes)`.
    async fn site_get(
        state: &Arc<NodeState>,
        routing_hex: &str,
        path: &str,
        auth_header: Option<&str>,
    ) -> (HttpStatus, axum::http::HeaderMap, Vec<u8>) {
        let router = broadcast_projection_router(Arc::clone(state));
        let mut builder =
            Request::builder().uri(format!("/scp/broadcast/{routing_hex}/site/{path}"));
        if let Some(auth) = auth_header {
            builder = builder.header("Authorization", auth);
        }
        let req = builder.body(Body::empty()).unwrap();
        let resp = router.oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    /// Commits a deploy via the shared `NodeState` write lock.
    #[allow(clippy::significant_drop_tightening)]
    async fn commit_via_state(
        state: &Arc<NodeState>,
        routing_id: [u8; 32],
        deploy_id: &str,
        entries: HashMap<ContentPath, PathEntry>,
    ) -> usize {
        let mut guard = state.projected_contexts.write().await;
        let ctx = guard.get_mut(&routing_id).unwrap();
        ctx.commit_deploy(deploy_id.to_owned(), entries)
    }

    /// Rolls back to a previous deploy via the shared `NodeState` write lock.
    #[allow(clippy::significant_drop_tightening)]
    async fn rollback_via_state(
        state: &Arc<NodeState>,
        routing_id: [u8; 32],
        deploy_id: &str,
    ) -> bool {
        let mut guard = state.projected_contexts.write().await;
        let ctx = guard.get_mut(&routing_id).unwrap();
        ctx.rollback_deploy(deploy_id)
    }

    /// Builds a test `BroadcastContent` for a given path, content type, deploy
    /// ID, and body.
    fn make_content(path: &str, ct: &str, deploy_id: &str, body: &[u8]) -> BroadcastContent {
        BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new(path).unwrap()),
                content_type: Some(MimeType::new(ct).unwrap()),
                deploy_id: Some(deploy_id.into()),
                etag: None,
                immutable: false,
            },
            body: body.to_vec(),
        }
    }

    /// Full lifecycle: publish, commit, serve, update, rollback.
    #[tokio::test]
    async fn site_e2e_publish_commit_serve_rollback() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_e2e_lifecycle_ctx";
        let mut projected =
            ProjectedContext::new(context_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: "e2e-lifecycle.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;
        let routing_hex = hex_encode(&routing_id);
        let storage = InMemoryBlobStorage::new();

        // Publish and commit v1 (HTML + CSS).
        let v1_html = make_content("/index.html", "text/html", "deploy-v1", b"<h1>V1</h1>");
        let v1_css = make_content("/style.css", "text/css", "deploy-v1", b"body{color:red}");
        let v1_html_id = store_content_blob(&storage, routing_id, &key, &v1_html).await;
        let v1_css_id = store_content_blob(&storage, routing_id, &key, &v1_css).await;
        let mut e1 = HashMap::new();
        e1.insert(
            ContentPath::new("/index.html").unwrap(),
            entry_for(v1_html_id, &v1_html),
        );
        e1.insert(
            ContentPath::new("/style.css").unwrap(),
            entry_for(v1_css_id, &v1_css),
        );
        assert_eq!(projected.commit_deploy("deploy-v1".into(), e1), 2);

        let mut pm = HashMap::new();
        pm.insert(routing_id, projected);
        let state = test_state_with(pm, storage.clone());

        // Verify v1 HTML: status, Content-Type, body, security headers.
        let (status, headers, body) = site_get(&state, &routing_hex, "index.html", None).await;
        assert_eq!(status, HttpStatus::OK);
        assert_eq!(
            headers.get(axum::http::header::CONTENT_TYPE).unwrap(),
            "text/html"
        );
        assert_security_headers(&headers);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "public, max-age=0, must-revalidate");
        assert!(headers.get(axum::http::header::ETAG).is_some());
        assert_eq!(&body[..], b"<h1>V1</h1>");

        // Verify v1 CSS.
        let (status, headers, body) = site_get(&state, &routing_hex, "style.css", None).await;
        assert_eq!(status, HttpStatus::OK);
        assert_eq!(
            headers.get(axum::http::header::CONTENT_TYPE).unwrap(),
            "text/css"
        );
        assert_security_headers(&headers);
        assert_eq!(&body[..], b"body{color:red}");

        // Publish v2 HTML, commit v2.
        let v2_html = make_content("/index.html", "text/html", "deploy-v2", b"<h1>V2</h1>");
        let v2_html_id = store_content_blob(&storage, routing_id, &key, &v2_html).await;
        let mut e2 = HashMap::new();
        e2.insert(
            ContentPath::new("/index.html").unwrap(),
            entry_for(v2_html_id, &v2_html),
        );
        e2.insert(
            ContentPath::new("/style.css").unwrap(),
            entry_for(v1_css_id, &v1_css),
        );
        assert_eq!(
            commit_via_state(&state, routing_id, "deploy-v2", e2).await,
            2
        );

        // Verify v2 body.
        let (status, headers, body) = site_get(&state, &routing_hex, "index.html", None).await;
        assert_eq!(status, HttpStatus::OK);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "public, max-age=0, must-revalidate");
        assert!(headers.get(axum::http::header::ETAG).is_some());
        assert_eq!(&body[..], b"<h1>V2</h1>");

        // Rollback to v1, verify v1 body restored.
        assert!(rollback_via_state(&state, routing_id, "deploy-v1").await);
        let (status, headers, body) = site_get(&state, &routing_hex, "index.html", None).await;
        assert_eq!(status, HttpStatus::OK);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "public, max-age=0, must-revalidate");
        assert!(headers.get(axum::http::header::ETAG).is_some());
        assert_eq!(&body[..], b"<h1>V1</h1>");
        assert_security_headers(&headers);
    }

    /// Gated variant: publish, commit, serve with UCAN auth, rollback.
    #[tokio::test]
    async fn site_e2e_gated_publish_commit_serve_rollback() {
        let key = generate_broadcast_key("did:dht:alice");
        let context_id = "site_e2e_gated_ctx";
        let signing_key = test_signing_key();
        let pk = *signing_key.verifying_key().as_bytes();
        let issuer_did = format!("did:dht:z6Mk{}", bs58::encode(pk).into_string());
        let mut mk = HashMap::new();
        mk.insert(issuer_did, pk);

        let mut projected = ProjectedContext::with_member_keys(
            context_id,
            key.clone(),
            BroadcastAdmission::Gated,
            None,
            mk,
        );
        projected.set_site_config(SiteConfig {
            hostname: "gated-e2e.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id = projected.routing_id;
        let routing_hex = hex_encode(&routing_id);
        let storage = InMemoryBlobStorage::new();

        // Publish and commit v1.
        let v1 = make_content("/index.html", "text/html", "gated-v1", b"<h1>Gated V1</h1>");
        let v1_id = store_content_blob(&storage, routing_id, &key, &v1).await;
        let mut e1 = HashMap::new();
        e1.insert(
            ContentPath::new("/index.html").unwrap(),
            entry_for(v1_id, &v1),
        );
        assert_eq!(projected.commit_deploy("gated-v1".into(), e1), 1);

        let mut pm = HashMap::new();
        pm.insert(routing_id, projected);
        let state = test_state_with(pm, storage.clone());

        // Without UCAN -> 401.
        let (status, _, _) = site_get(&state, &routing_hex, "index.html", None).await;
        assert_eq!(status, HttpStatus::UNAUTHORIZED);

        // With valid signed UCAN -> 200 + correct body + security headers.
        let token = build_signed_test_ucan(context_id, &signing_key);
        let auth = format!("Bearer {token}");
        let (status, headers, body) =
            site_get(&state, &routing_hex, "index.html", Some(&auth)).await;
        assert_eq!(status, HttpStatus::OK);
        assert_eq!(
            headers.get(axum::http::header::CONTENT_TYPE).unwrap(),
            "text/html"
        );
        assert_security_headers(&headers);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "private, max-age=0, must-revalidate");
        assert!(headers.get(axum::http::header::ETAG).is_some());
        assert_eq!(&body[..], b"<h1>Gated V1</h1>");

        // Publish and commit v2.
        let v2 = make_content("/index.html", "text/html", "gated-v2", b"<h1>Gated V2</h1>");
        let v2_id = store_content_blob(&storage, routing_id, &key, &v2).await;
        let mut e2 = HashMap::new();
        e2.insert(
            ContentPath::new("/index.html").unwrap(),
            entry_for(v2_id, &v2),
        );
        commit_via_state(&state, routing_id, "gated-v2", e2).await;

        // Verify v2.
        let token = build_signed_test_ucan(context_id, &signing_key);
        let auth = format!("Bearer {token}");
        let (status, headers, body) =
            site_get(&state, &routing_hex, "index.html", Some(&auth)).await;
        assert_eq!(status, HttpStatus::OK);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "private, max-age=0, must-revalidate");
        assert!(headers.get(axum::http::header::ETAG).is_some());
        assert_eq!(&body[..], b"<h1>Gated V2</h1>");

        // Rollback to v1.
        assert!(rollback_via_state(&state, routing_id, "gated-v1").await);

        // Still 401 without UCAN after rollback.
        let (status, _, _) = site_get(&state, &routing_hex, "index.html", None).await;
        assert_eq!(status, HttpStatus::UNAUTHORIZED);

        // v1 body with UCAN after rollback.
        let token = build_signed_test_ucan(context_id, &signing_key);
        let auth = format!("Bearer {token}");
        let (status, headers, body) =
            site_get(&state, &routing_hex, "index.html", Some(&auth)).await;
        assert_eq!(status, HttpStatus::OK);
        assert_security_headers(&headers);
        let cc = headers
            .get(axum::http::header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap();
        assert_eq!(cc, "private, max-age=0, must-revalidate");
        assert!(headers.get(axum::http::header::ETAG).is_some());
        assert_eq!(&body[..], b"<h1>Gated V1</h1>");
    }
}
