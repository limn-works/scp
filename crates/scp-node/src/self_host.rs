//! Self-host site deployment core (`--self-host` mode).
//!
//! This module holds the transport-and-binary-independent core of the
//! `scp-node --self-host` flow: building an in-process
//! [`Supervisor`](scp_core::context::supervisor::Supervisor) connected to the
//! node's **own loopback relay**, publishing the static site assets as
//! encrypted [`BroadcastContent`](scp_core::context::BroadcastContent)
//! messages through the actor's one-turn broadcast publish path, enabling
//! broadcast site projection, and committing the deploy.
//!
//! The binary shell (`main.rs`) handles the binary-only concerns: CLI/env
//! parsing, the loud startup banner, NAT port-mapper construction/teardown,
//! and the long-lived [`serve`](crate::ApplicationNode) call. Everything that
//! is exercised by both the production binary and the integration test lives
//! here so the test runs the **same** code path as production.
//!
//! ## Architecture (per `.docs/guides/self-hosting-a-website-on-scp.md`)
//!
//! The website is only ever served over HTTP from the origin node. The
//! supervisor publishes encrypted envelopes onto the node's loopback relay;
//! [`commit_deploy`](crate::ApplicationNode::commit_deploy) scans that same
//! relay's blob storage, builds an immutable `path -> blob_id` index, and the
//! node's HTTP projection handler decrypts and serves plaintext on request.
//!
//! Provenance: specs §10.12 (Infrastructure & Self-Hosting) + §18
//! (Addressability & Deployment); ADR-032 / ADR-035 / ADR-042.

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use scp_clock::SystemClock;
use scp_dht::{DhtClient, DisabledDhtClient, PkarrDhtClient};
// `InMemoryDhtClient` backs the test-harness-only `build_memory_did_method`
// (`DhtMode::Memory`); it is a §17.17.3 nullifier, gated out of shipped builds.
#[cfg(any(test, feature = "testing"))]
use scp_dht::InMemoryDhtClient;
use scp_identity::dht::SequenceStore;
use scp_identity::{DidCache, DidDht, DidMethod as _, dht::IdentityError};
use scp_platform::sqlite::{SqliteKeyCustody, SqliteStorage};
use scp_platform::traits::Storage;
use scp_platform::{KeyCustody, PlatformError};
use scp_sqlite_pools::ConnectionFence;

use crate::config::{DhtMode, IdentitySource, NatSlot, Node, NodeConfig, Reach, TlsMode};
use crate::{ApplicationNode, NodeError, projection};

/// The site context's `epoch_retention` (spec 05 §5.16.2 item 11). The node
/// creates the site alone, so it fixes the value: 8, the value spec 05's own
/// `ContextParams` example uses, above the 2 past epochs the shipped MLS
/// configuration keeps.
const SITE_EPOCH_RETENTION: std::num::NonZeroU32 = std::num::NonZeroU32::MIN.saturating_add(7);

/// A single static asset to publish: HTTP path, content type, and body bytes.
///
/// `path` is a site-absolute path such as `/index.html`; `content_type` is the
/// MIME type to serve it with; `body` is the raw (plaintext) bytes.
#[derive(Debug, Clone)]
pub struct Asset {
    /// Site-absolute request path, e.g. `/index.html`.
    pub path: String,
    /// MIME type, e.g. `text/html`.
    pub content_type: String,
    /// Raw plaintext bytes.
    pub body: Vec<u8>,
}

/// Errors produced while deploying a self-hosted site.
#[derive(Debug, thiserror::Error)]
pub enum SelfHostError {
    /// Failed to connect the in-process supervisor to the loopback relay.
    #[error("failed to connect supervisor to loopback relay: {0}")]
    RelayConnect(String),
    /// Failed to register the broadcast context on the node.
    #[error("failed to register broadcast context on node: {0}")]
    RegisterContext(String),
    /// Failed to create the broadcast context in the supervisor.
    #[error("failed to create broadcast context in supervisor: {0}")]
    CreateContext(String),
    /// An asset path or content type was invalid.
    #[error("invalid asset metadata: {0}")]
    InvalidAsset(String),
    /// Publishing an asset failed.
    #[error("failed to publish asset '{path}': {source_msg}")]
    Publish {
        /// The asset path that failed.
        path: String,
        /// The underlying error message.
        source_msg: String,
    },
    /// Failed to resolve the broadcast key for the local author.
    #[error("failed to resolve broadcast key: {0}")]
    BroadcastKey(String),
    /// Failed to build the author's signer over custody (the key is absent,
    /// or is not the Ed25519 key a broadcast envelope needs).
    #[error("failed to build the author's signer: {0}")]
    Signer(String),
    /// Failed to build the site config.
    #[error("failed to build site config: {0}")]
    SiteConfig(String),
    /// Failed to enable broadcast projection.
    #[error("failed to enable broadcast projection: {0}")]
    EnableProjection(String),
    /// Committing the deploy failed.
    #[error("failed to commit deploy: {0}")]
    CommitDeploy(String),
    /// The committed asset count did not match the published count.
    #[error("commit_deploy count mismatch: committed {committed}, expected {expected}")]
    CommitCountMismatch {
        /// Number of assets actually committed.
        committed: usize,
        /// Number of assets that were published.
        expected: usize,
    },
    /// The Supervisor's tracked tasks did not all exit within
    /// [`SELF_HOST_DRAIN_DEADLINE`]. The caller must not close the storage the
    /// deployer's `DurableProviders` wrap: a task may still write through it.
    #[error(
        "supervisor drain did not finish within {deadline:?}{}",
        cause.as_deref().map(|c| format!(" (draining after: {c})")).unwrap_or_default()
    )]
    DrainTimedOut {
        /// The drain deadline that expired.
        deadline: Duration,
        /// The setup error that started the drain, when one did.
        cause: Option<String>,
    },
    /// The Supervisor drain task panicked or was cancelled before it finished.
    /// The caller must not close the storage the deployer's
    /// `DurableProviders` wrap: a task may still write through it.
    #[error(
        "supervisor drain failed: {failure}{}",
        cause.as_deref().map(|c| format!(" (draining after: {c})")).unwrap_or_default()
    )]
    DrainFailed {
        /// How the drain task ended.
        failure: scp_core::context::supervisor::JoinFailure,
        /// The setup error that started the drain, when one did.
        cause: Option<String>,
    },
}

/// How long a self-host drain waits for the Supervisor's tracked
/// tasks to exit.
pub const SELF_HOST_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

/// Drains `supervisor` (ADR-049 Decision 16) through
/// `Supervisor::drain_with_deadline`, waiting up to
/// [`SELF_HOST_DRAIN_DEADLINE`]. A drain that misses the deadline keeps
/// running to completion.
///
/// # Errors
///
/// [`SelfHostError::DrainTimedOut`] when the deadline passes first, and
/// [`SelfHostError::DrainFailed`] when the drain task panics or is cancelled;
/// each carries `cause`.
async fn drain_supervisor(
    supervisor: &Arc<scp_core::context::supervisor::Supervisor>,
    cause: Option<String>,
) -> Result<(), SelfHostError> {
    use scp_core::context::supervisor::JoinFailure;
    let deadline = tokio::time::Instant::now() + SELF_HOST_DRAIN_DEADLINE;
    let on_late = |late: Result<(), JoinFailure>| {
        if let Err(failure) = late {
            tracing::error!("late {}", self_host_drain_failed_message(failure));
        }
    };
    drain_result(
        &supervisor
            .drain_with_deadline(deadline, || (), on_late)
            .await,
        cause,
    )
}

/// Maps a self-host drain outcome onto [`SelfHostError`]: a timeout to
/// [`SelfHostError::DrainTimedOut`] and a panicked or cancelled drain to
/// [`SelfHostError::DrainFailed`], each carrying `cause`.
fn drain_result(
    outcome: &scp_core::context::supervisor::DrainWithDeadline<()>,
    cause: Option<String>,
) -> Result<(), SelfHostError> {
    use scp_core::context::supervisor::DrainWithDeadline;
    match outcome {
        DrainWithDeadline::Finished(()) => Ok(()),
        DrainWithDeadline::Failed(failure) => {
            tracing::error!("{}", self_host_drain_failed_message(*failure));
            Err(SelfHostError::DrainFailed {
                failure: *failure,
                cause,
            })
        }
        DrainWithDeadline::TimedOut => Err(SelfHostError::DrainTimedOut {
            deadline: SELF_HOST_DRAIN_DEADLINE,
            cause,
        }),
    }
}

/// Log line for a self-host Supervisor drain task that ended without
/// returning: a panic is named as a panic and a cancellation as a
/// cancellation.
const fn self_host_drain_failed_message(
    failure: scp_core::context::supervisor::JoinFailure,
) -> &'static str {
    match failure {
        scp_core::context::supervisor::JoinFailure::Panicked => {
            "self-host Supervisor drain panicked"
        }
        scp_core::context::supervisor::JoinFailure::Cancelled => {
            "self-host Supervisor drain was cancelled"
        }
    }
}

/// Drains `supervisor` on a path failing with `cause`. Returns `cause` when
/// the drain finishes, and the [`drain_supervisor`] error carrying it when
/// the drain does not.
async fn drain_after_failure(
    supervisor: &Arc<scp_core::context::supervisor::Supervisor>,
    cause: SelfHostError,
) -> SelfHostError {
    match drain_supervisor(supervisor, Some(cause.to_string())).await {
        Ok(()) => cause,
        Err(drain) => drain,
    }
}

/// Parameters for [`deploy_site`].
///
/// Bundled into a struct to keep the function signature small and to make the
/// call sites (production binary + integration test) self-documenting.
pub struct DeploySiteParams<'a, C: KeyCustody> {
    /// The node's DID string. Used as the broadcast author and the
    /// supervisor's local DID. Must equal `node.identity().did()`.
    pub node_did: String,
    /// The deterministic broadcast context id (hex, lowercase, <= 64 chars).
    pub context_id: String,
    /// The deploy id committed across all assets.
    pub deploy_id: String,
    /// RFC-1123 hostname placeholder for the site config. Reachability is via
    /// the routing-id path, not this hostname, but it must be non-empty and
    /// valid, and must not equal the node's own domain.
    pub hostname: String,
    /// The author's signing key handle (from `node.identity().identity()`).
    pub signing_key_handle: scp_platform::KeyHandle,
    /// The REAL document-derived governance
    /// [`KeyResolver`](scp_core::context::governance::KeyResolver) for the
    /// co-located participant (ADR-053 / spec §10.17). Build it with
    /// [`colocated_document_vm_key_resolver`] over a
    /// [`DualLayerResolver`](scp_identity::DualLayerResolver) that shares the
    /// node's [`DidCache`](scp_identity::DidCache); never the `|_, _| None` stub.
    pub key_resolver: scp_core::context::governance::KeyResolver,
    /// The caller's key custody backend. The deploy builds one
    /// `CommandSigner` over it, and every publish signs through that signer
    /// inside the actor turn (ADR-049 Decision 7a).
    pub custody: &'a Arc<C>,
    /// The loopback supervisor's durable providers — the saga journal + the
    /// `OpenMLS` `mls_storage` view bound into one
    /// [`DurableProviders`](scp_core::context::supervisor::DurableProviders)
    /// GUARANTEED to share a single [`Storage`] backend (spec §17.6 / §17.16 /
    /// ADR-049).
    ///
    /// The caller builds this via
    /// [`DurableProviders::from_handle`](scp_core::context::supervisor::DurableProviders::from_handle)
    /// over its chosen `Storage` backend (a `SQLite` handle distinct from the
    /// node's own storage, in production), so crash-recovery replay and the
    /// `OpenMLS` view share one backend by construction — the journal can never
    /// be wired to a divergent store.
    pub durable: scp_core::context::supervisor::DurableProviders,
    /// The loopback supervisor's REQUIRED context persistence (spec §17.17
    /// `SCP-CAPSEL-8000`: the runtime never substitutes a persistence that
    /// stores nothing). Build it over the SAME `Storage` handle as `durable`,
    /// e.g. a `ProtocolRepositoryContextBridge` over a `ProtocolRepository`
    /// on that handle, so snapshots, the saga journal, and the `OpenMLS` view
    /// share one backend (spec §17.6).
    pub persistence: Box<dyn scp_core::context::persistence::ContextPersistence>,
    /// The loopback supervisor's event log. Build it over the SAME `Storage`
    /// handle as `persistence`, e.g. a `MerkleEventLogProvider::with_persistence`
    /// over a `ProtocolRepositoryEventLogBridge` on that handle, so every
    /// event the supervisor logs survives a restart with its snapshots (spec
    /// sections 17.3 and 17.17; an event log with no store is a test
    /// construct).
    pub event_log: Box<dyn scp_core::context::builder::ContextEventLogProvider>,
    /// Where the loopback supervisor's relay connection keeps the delete
    /// token of each PUBLISH it sends (ADR-004 operations 1 and 5). Build it
    /// over the SAME `Storage` handle as `persistence`, as a
    /// [`StorageDeleteTokenStore`](scp_transport::delete_token::StorageDeleteTokenStore),
    /// so the tokens survive a restart with the snapshots.
    pub delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>,
    /// The custody that holds the node identity's wrapping key (spec 09
    /// §9.16.1), normally `single_custody_source` over `custody`. The loopback
    /// supervisor fails closed with `WrappingKeyCustodyUnavailable` when it
    /// answers `None` for the node identity.
    pub wrapping_custody: scp_core::context::supervisor::WrappingCustodySource,
    /// The static assets to publish, in deploy order.
    pub assets: &'a [Asset],
}

/// Returns the content type for a path based on its file extension.
///
/// The extension match is case-insensitive. Falls back to
/// `application/octet-stream` for unknown or missing extensions.
#[must_use]
pub fn content_type_for(path: &str) -> &'static str {
    let ext = std::path::Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html",
        "css" => "text/css",
        "js" | "mjs" => "application/javascript",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "txt" => "text/plain",
        "wasm" => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// The embedded default site (`index.html` + `style.css` + `app.js`).
///
/// These are compiled into the binary from
/// `crates/scp-node/assets/selfhost/` so the `--self-host` mode works with no
/// external files. When the operator supplies `--site-dir`, those files are
/// served instead (see `main.rs`).
const EMBEDDED_INDEX_HTML: &str = include_str!("../assets/selfhost/index.html");
const EMBEDDED_STYLE_CSS: &str = include_str!("../assets/selfhost/style.css");
const EMBEDDED_APP_JS: &str = include_str!("../assets/selfhost/app.js");

/// Builds the embedded default asset set.
///
/// When `node_did` is `Some`, a `<meta name="scp-did" content="...">` tag is
/// injected into the `<head>` of `index.html` so the page can surface the
/// node's DID (the bundled `app.js` reads it and degrades gracefully if
/// absent). Injection is a single, well-defined string replacement on the
/// known-good embedded HTML; if the expected `</head>` marker is not present
/// (it always is in the shipped asset), the HTML is served unmodified.
#[must_use]
pub fn embedded_assets(node_did: Option<&str>) -> Vec<Asset> {
    let index_html = node_did.map_or_else(
        || EMBEDDED_INDEX_HTML.to_owned(),
        |did| inject_did_meta(EMBEDDED_INDEX_HTML, did),
    );
    vec![
        Asset {
            path: "/index.html".to_owned(),
            content_type: "text/html".to_owned(),
            body: index_html.into_bytes(),
        },
        Asset {
            path: "/style.css".to_owned(),
            content_type: "text/css".to_owned(),
            body: EMBEDDED_STYLE_CSS.as_bytes().to_vec(),
        },
        Asset {
            path: "/app.js".to_owned(),
            content_type: "application/javascript".to_owned(),
            body: EMBEDDED_APP_JS.as_bytes().to_vec(),
        },
    ]
}

/// Injects a `<meta name="scp-did" ...>` tag immediately before `</head>`.
///
/// HTML-escapes the DID's `&`, `<`, `>`, and `"` so a malformed DID cannot
/// break out of the attribute. Returns the input unchanged if `</head>` is
/// absent.
fn inject_did_meta(html: &str, did: &str) -> String {
    let escaped = did
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;");
    let meta = format!("  <meta name=\"scp-did\" content=\"{escaped}\" />\n");
    html.find("</head>").map_or_else(
        || html.to_owned(),
        |idx| {
            let mut out = String::with_capacity(html.len() + meta.len());
            out.push_str(&html[..idx]);
            out.push_str(&meta);
            out.push_str(&html[idx..]);
            out
        },
    )
}

/// Deploys the site through the full broadcast publish + projection pipeline.
///
/// Builds an in-process supervisor on the node's loopback relay, publishes
/// every asset through the actor's one-turn broadcast publish path, enables
/// broadcast site projection, and commits the deploy.
///
/// Returns the number of assets committed on success (always equal to
/// `params.assets.len()` — a mismatch is an error).
///
/// This is the shared core run by both the production `--self-host` binary
/// flow and the integration test, so both exercise identical wiring.
///
/// # Errors
///
/// Returns a [`SelfHostError`] if any stage fails: relay connect, DID
/// registration, context creation, asset publish, key resolution, projection
/// enable, or deploy commit.
///
/// Returns [`SelfHostError::DrainTimedOut`] when the Supervisor drain exceeds
/// [`SELF_HOST_DRAIN_DEADLINE`], and [`SelfHostError::DrainFailed`] when the
/// drain task panics or is cancelled; the caller must then leave the storage
/// behind `durable` open. Either error's `cause` is `Some` when a stage
/// failed before the drain, and `None` when the deploy had already committed:
/// a `None` cause means the assets are published, so a retry would publish a
/// second deploy.
pub async fn deploy_site<S, C>(
    node: &ApplicationNode<S>,
    params: DeploySiteParams<'_, C>,
) -> Result<usize, SelfHostError>
where
    S: Storage + 'static,
    C: KeyCustody + 'static,
{
    let DeploySiteParams {
        node_did,
        context_id,
        deploy_id,
        hostname,
        signing_key_handle,
        key_resolver,
        custody,
        durable,
        persistence,
        event_log,
        delete_tokens,
        wrapping_custody,
        assets,
    } = params;

    let deployer = SelfHostDeployer::start(
        node,
        node_did,
        context_id,
        hostname,
        signing_key_handle,
        key_resolver,
        durable,
        LoopbackStores {
            persistence,
            event_log,
            delete_tokens,
        },
        wrapping_custody,
    )
    .await?;

    let deploy_result = deployer.deploy(node, &deploy_id, custody, assets).await;
    // The caller owns the storage behind `durable`; drain before handing it
    // back so no tracked task outlives this call (ADR-049 Decision 16).
    match deploy_result {
        Ok(committed) => deployer.shutdown().await.map(|()| committed),
        Err(e) => Err(drain_after_failure(&deployer.supervisor, e).await),
    }
}

/// A long-lived self-host site deployer bound to ONE in-process supervisor and
/// its single broadcast group.
///
/// The setup work — building the loopback supervisor, registering the DID and
/// broadcast context, creating the MLS broadcast group, and enabling
/// projection with the group's broadcast key — happens exactly once in
/// [`start`](Self::start). Each call to [`deploy`](Self::deploy) then publishes
/// the supplied assets under a fresh `deploy_id` and commits, reusing the SAME
/// supervisor, group, and broadcast key/epoch.
///
/// Reusing one group across deploys is what makes the self-host refresh loop
/// correct: every published blob (current and prior deploys alike) is sealed
/// under the same epoch key, so a prior deploy's blobs stay decryptable right
/// up to the moment a new deploy's manifest is committed — there is no window
/// where the projected manifest points at blobs the projection can no longer
/// decrypt. (Building a fresh group per deploy would mint a new key at the same
/// initial epoch number, silently overwriting the prior key in the projection
/// registry and breaking decryption of the still-referenced prior blobs until
/// the commit completes.)
pub struct SelfHostDeployer {
    supervisor: Arc<scp_core::context::supervisor::Supervisor>,
    author_did: scp_did::DID,
    context_id: String,
    signing_key_handle: scp_platform::KeyHandle,
}

impl SelfHostDeployer {
    /// Performs the one-time setup: connects the loopback supervisor, registers
    /// the broadcast context on the node, creates the MLS broadcast group, and
    /// enables broadcast site projection under the group's broadcast key.
    ///
    /// # Errors
    ///
    /// Returns a [`SelfHostError`] if relay connect, DID/context registration,
    /// context creation, key resolution, or projection enable fails.
    /// Returns [`SelfHostError::DrainTimedOut`], carrying that failure as its
    /// `cause`, when the Supervisor drain after the failure exceeds
    /// [`SELF_HOST_DRAIN_DEADLINE`], and [`SelfHostError::DrainFailed`],
    /// carrying it the same way, when that drain task panics or is cancelled;
    /// the caller must then leave the storage behind `durable` open.
    // Provider-bootstrap entry: each argument is a distinct, required provider
    // the loopback supervisor needs (node, identity, hostname, signing key,
    // governance resolver, durable providers, the loopback stores, wrapping
    // custody).
    // The durable
    // saga journal and the
    // `mls_storage` view arrive bound into one `DurableProviders` so they cannot
    // be wired to divergent backends — mirroring the FFI
    // `with_providers_and_journal` bootstrap.
    #[allow(clippy::too_many_arguments)]
    pub async fn start<S>(
        node: &ApplicationNode<S>,
        node_did: String,
        context_id: String,
        hostname: String,
        signing_key_handle: scp_platform::KeyHandle,
        key_resolver: scp_core::context::governance::KeyResolver,
        durable: scp_core::context::supervisor::DurableProviders,
        stores: LoopbackStores,
        wrapping_custody: scp_core::context::supervisor::WrappingCustodySource,
    ) -> Result<Self, SelfHostError>
    where
        S: Storage + 'static,
    {
        let author_did: scp_did::DID = scp_did::DID::from(node_did.clone());

        // Build the in-process supervisor on the node's OWN loopback relay and
        // register the local DID + the broadcast context. The supervisor carries
        // the REAL document-derived governance resolver (ADR-053 / spec §10.17)
        // and the durable saga journal over the SAME `Storage` backend as
        // `mls_storage` — guaranteed by the `DurableProviders` newtype (§17.16 /
        // ADR-049).
        let supervisor = connect_loopback_supervisor(
            node,
            &node_did,
            &author_did,
            key_resolver,
            durable,
            stores,
            wrapping_custody,
        )
        .await?;
        // Every setup failure past this point drains the Supervisor before
        // returning, so no tracked task outlives the caller's storage
        // (ADR-049 Decision 16).
        let setup: Result<(), SelfHostError> = async {
            node.register_broadcast_context(
                context_id.clone(),
                Some("SCP Self-Host Site".to_owned()),
            )
            .await
            .map_err(|e| SelfHostError::RegisterContext(e.to_string()))?;
            let context_params = scp_core::context::ContextParams {
                mode: scp_core::context::params::ContextMode::Broadcast,
                // Broadcast contexts only support `MemoryScope::Full`;
                // `create_context` rejects any other scope for broadcast mode.
                memory_scope: scp_core::context::params::MemoryScope::Full,
                // A create must declare a non-empty ceiling (construction.md M2);
                // the site's author publishes content and its subscribers read
                // it, so the ceiling is messaging only.
                ceiling: vec![
                    scp_core::context::roles::Capability::MessagesRead,
                    scp_core::context::roles::Capability::MessagesWrite,
                ],
                ceiling_policy: scp_protocol::context::params::CeilingPolicy::Immutable,
                promotion_policy: scp_protocol::context::params::PromotionPolicy::NoPromotion,
                roles: Vec::new(),
                outlets: Vec::new(),
                ttl: None,
                // Spec 05 §5.13.3: at creation the admin is the creator.
                governance: scp_protocol::context::governance::GovernanceModelConfig::SingleAdmin {
                    admin_did: author_did.clone(),
                },
                template_id: None,
                economic_policy: None,
                metadata_visibility: scp_protocol::context::params::MetadataVisibilityPolicy::default(),
                projection_policy: None,
                max_chain_depth: None,
                max_nesting_depth: None,
                session_cap: None,
                counterparty_policy: scp_protocol::provenance::CounterpartyPolicy::default(),
                participation_requirements: Vec::new(),
                capability_requirements: scp_protocol::trust::CapabilityRequirements::default(),
                min_protocol_version: None,
                consequence_rules: Vec::new(),
                allow_automatic_access_revocation: false,
                stream_window_default: scp_protocol::context::params::default_stream_window_default(),
                stream_credit_stall_secs: scp_protocol::context::params::default_stream_credit_stall_secs(),
                stream_cancel_ack_secs: scp_protocol::context::params::default_stream_cancel_ack_secs(),
                stream_ucan_recheck_secs: scp_protocol::context::params::default_stream_ucan_recheck_secs(),
                max_concurrent_inbound_streams_per_invoker: scp_protocol::context::params::default_max_concurrent_inbound_streams_per_invoker(),
                max_concurrent_inbound_streams_per_origin_invoker: scp_protocol::context::params::default_max_concurrent_inbound_streams_per_origin_invoker(),
                max_concurrent_inbound_streams_per_outlet: scp_protocol::context::params::default_max_concurrent_inbound_streams_per_outlet(),
                pseudonym_rotation: None,
                outlet_registration_policy: scp_protocol::context::outlets::OutletRegistrationPolicy::empty(),
                extensions: Vec::new(),
                stream_seal_idle_secs: scp_protocol::context::params::default_stream_seal_idle_secs(),
                stream_max_duration_secs: scp_protocol::context::params::default_stream_max_duration_secs(),
                epoch_retention: SITE_EPOCH_RETENTION,
                // The creator draws the key (spec 05 §5.12.3).
                context_metadata_key: scp_protocol::context::params::ContextMetadataKey::random(),
                predecessor_root: None,
                node_list: None,
                parents: Vec::new(),
            };
            // The node's own relay hosts the site's context (§5.12.3.1): the
            // public URL it publishes in its DID document, not the loopback
            // address the in-process supervisor dials.
            supervisor
                .create_context(
                    context_id.clone(),
                    context_params,
                    author_did.clone(),
                    None,
                    vec![node.relay_url()],
                )
                .await
                .map_err(|e| SelfHostError::CreateContext(e.to_string()))?;

            // Enable projection ONCE with the group's broadcast key/epoch. Because
            // the group (and thus the key/epoch) is stable for this deployer's
            // lifetime, every later `deploy` publishes under the same key and the
            // registry needs no further key updates.
            enable_projection(&supervisor, node, &context_id, &node_did, hostname).await?;
            Ok(())
        }
        .await;
        if let Err(e) = setup {
            return Err(drain_after_failure(&supervisor, e).await);
        }

        Ok(Self {
            supervisor,
            author_did,
            context_id,
            signing_key_handle,
        })
    }

    /// Drains the deployer's Supervisor (ADR-049 Decision 16) on a detached
    /// task and waits up to [`SELF_HOST_DRAIN_DEADLINE`] for that drain to
    /// finish; a drain that misses the deadline keeps running. The owner calls
    /// this before it closes the storage the deployer's `DurableProviders`
    /// wrap. Every later [`deploy`] fails,
    /// because the Supervisor serves no context.
    ///
    /// # Errors
    ///
    /// [`SelfHostError::DrainTimedOut`] when a tracked task is still running
    /// at the deadline, and [`SelfHostError::DrainFailed`] when the drain
    /// task panics or is cancelled; the owner must then leave the storage
    /// open.
    ///
    /// [`deploy`]: Self::deploy
    pub async fn shutdown(&self) -> Result<(), SelfHostError> {
        drain_supervisor(&self.supervisor, None).await
    }

    /// Publishes `assets` under `deploy_id` through the reused supervisor/group
    /// and commits the deploy, returning the number of assets committed.
    ///
    /// Each call should use a fresh, unique `deploy_id` so `commit_deploy`
    /// counts only this deploy's blobs (prior deploys' blobs, still inside
    /// their TTL, carry earlier deploy ids and are ignored).
    ///
    /// # Errors
    ///
    /// Returns a [`SelfHostError`] if any asset publish fails, the commit
    /// fails, or the committed count does not match `assets.len()`.
    pub async fn deploy<S, C>(
        &self,
        node: &ApplicationNode<S>,
        deploy_id: &str,
        custody: &Arc<C>,
        assets: &[Asset],
    ) -> Result<usize, SelfHostError>
    where
        S: Storage + 'static,
        C: KeyCustody + 'static,
    {
        publish_assets(
            &self.supervisor,
            &self.context_id,
            &self.author_did,
            deploy_id,
            self.signing_key_handle,
            custody,
            assets,
        )
        .await?;

        let committed = node
            .commit_deploy(&self.context_id, deploy_id)
            .await
            .map_err(|e| SelfHostError::CommitDeploy(e.to_string()))?;
        if committed != assets.len() {
            return Err(SelfHostError::CommitCountMismatch {
                committed,
                expected: assets.len(),
            });
        }

        Ok(committed)
    }
}

/// Builds the co-located participant's document-derived governance resolver.
///
/// Wraps a [`DidResolver`](scp_identity::resolver::DidResolver) into the
/// governance [`KeyResolver`](scp_core::context::governance::KeyResolver) shape,
/// per ADR-053 / spec §10.17.
///
/// The returned closure resolves a voter's DID document live (cache-backed —
/// the `resolver` should share the node's [`DidCache`](scp_identity::DidCache),
/// whose sequence check is the load-bearing anti-rollback guard) and extracts
/// the Ed25519 verifying key for the *exact* signing key the caller claims
/// (`#active`) via the hoisted, shared
/// [`scp_identity::resolver::verifying_key_from_document`] (SHB-008) — the SAME
/// helper the FFI bridges' `document_vm_key_resolver` consumes. This makes the
/// bundled self-host participant a REAL participant: governance vote signatures
/// are verified against each voter's document-derived key, never the
/// `|_, _| None` stub the bundled path used to ship.
///
/// The async resolution is bridged to the sync `KeyResolver` signature with a
/// runtime-FLAVOR-aware match, mirroring the repo's other async→sync bridges
/// (the supervisor's `try_consume_hard_rate_limit_from_any_context`):
/// - **No ambient runtime** (a bare sync caller / `block_on`-driven entry):
///   `handle.block_on` drives the resolve directly.
/// - **Multi-thread runtime:** [`block_in_place`](tokio::task::block_in_place)
///   re-enters `handle` to await the resolve without starving a worker thread.
/// - **Current-thread runtime:** `block_in_place` is multi-thread-only and would
///   PANIC here, so the resolve is driven on a DEDICATED `std::thread` that
///   builds and `block_on`s its own current-thread runtime (see
///   [`colocated_resolve_vm_on_dedicated_thread`]). A governance vote MUST be
///   verified, never silently rejected by a runtime-bridging panic — so this
///   branch resolves the key rather than returning `None`.
///
/// # Anti-rollback guard (load-bearing vs. defense-in-depth)
///
/// The load-bearing anti-rollback mechanism is the shared
/// [`DidCache`](scp_identity::DidCache) sequence check performed INSIDE the
/// resolver's [`resolve`](scp_identity::resolver::DidResolver::resolve)
/// (operating on the node's shared cache). The FFI bridge's
/// `IdentityBackedDidResolver::verifying_key_for` additionally applies a
/// per-instance `seen_sequences` ratchet as defense-in-depth; that ratchet is
/// intentionally NOT replicated here. It is a non-load-bearing artifact of the
/// bridge's async→sync `IdentityBackedDidResolver` wrapper, and routing through
/// that wrapper is impossible from scp-node — the wrapper lives in
/// `scp-ffi-common`, which depends on scp-node, the dependency cycle this
/// co-located helper exists to avoid. Adding a redundant ratchet here would
/// re-check, in weaker per-instance form, a property the shared cache already
/// enforces soundly.
///
/// Per the `KeyResolver` contract, any resolution failure — unknown DID,
/// missing verification method, network-unavailable, downgrade, or a malformed
/// key — collapses to `None`, which the governance engine treats as a rejected
/// vote (fail closed). `None` here is the per-lookup miss, NOT a global stub.
///
/// This is the canonical builder for a co-located (bundled-shape) participant's
/// governance resolver. The production `host_site` path wires it over the node's
/// shared cache/DHT client (see [`build_shared_cache_key_resolver`]); external
/// callers constructing a [`DeploySiteParams`] (e.g. an integration test) build
/// it the same way over their own
/// [`DualLayerResolver`](scp_identity::DualLayerResolver).
pub fn colocated_document_vm_key_resolver<R: scp_identity::resolver::DidResolver + 'static>(
    resolver: Arc<R>,
    handle: tokio::runtime::Handle,
) -> scp_core::context::governance::KeyResolver {
    Arc::new(move |did: &scp_did::DID, kid: scp_did::SigningKeyId| {
        let resolver = Arc::clone(&resolver);
        let did_owned = did.as_ref().to_owned();
        let handle = handle.clone();
        // Bridge async -> sync with a runtime-FLAVOR-aware match. `block_in_place`
        // is multi-thread-only and PANICS on a current-thread runtime, so the
        // current-thread regime is driven on a dedicated thread instead.
        match tokio::runtime::Handle::try_current() {
            // No ambient runtime: drive the resolve directly on `handle`.
            Err(_) => {
                let outcome = handle.block_on(resolver.resolve(&did_owned)); // ci-allow: block-on: co-located KeyResolver async→sync bridge (no-runtime branch)
                let doc = outcome.ok().flatten()?;
                scp_identity::resolver::verifying_key_from_document(&doc.document, kid)
            }
            Ok(current) => match current.runtime_flavor() {
                // Multi-thread runtime: `block_in_place` re-enters `handle`.
                tokio::runtime::RuntimeFlavor::MultiThread => {
                    let outcome = tokio::task::block_in_place(|| {
                        handle.block_on(resolver.resolve(&did_owned)) // ci-allow: block-on: co-located KeyResolver async→sync bridge (multi-thread branch re-enters handle)
                    }); // ci-allow: block-on: co-located KeyResolver async→sync bridge (multi-thread block_in_place; mirrors try_consume_hard_rate_limit_from_any_context)
                    let doc = outcome.ok().flatten()?;
                    scp_identity::resolver::verifying_key_from_document(&doc.document, kid)
                }
                // Current-thread runtime: `block_in_place` would panic. Drive the
                // resolve on a dedicated thread that owns its own runtime, and
                // return the resolved key (a vote must be verified, not rejected).
                _ => colocated_resolve_vm_on_dedicated_thread(resolver, did_owned, kid),
            },
        }
    })
}

/// Dedicated-thread escape hatch for the current-thread-runtime regime, where
/// [`block_in_place`](tokio::task::block_in_place) would panic. Spawns a
/// `std::thread`, builds a current-thread tokio runtime there, `block_on`s the
/// resolve, extracts the requested verification-method key via the hoisted
/// [`scp_identity::resolver::verifying_key_from_document`], and returns it over
/// an mpsc channel.
///
/// Fails closed (`None`) on runtime-build failure or a join/recv error (the
/// thread panicked before sending) — the `KeyResolver` per-lookup miss
/// semantics — never panicking the governance caller. Mirrors the supervisor's
/// `run_rate_limit_on_dedicated_thread`.
fn colocated_resolve_vm_on_dedicated_thread<R: scp_identity::resolver::DidResolver + 'static>(
    resolver: Arc<R>,
    did_owned: String,
    kid: scp_did::SigningKeyId,
) -> Option<ed25519_dalek::VerifyingKey> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!(
                    error = %e,
                    "co-located KeyResolver dedicated runtime build failed; failing closed"
                );
                let _ = tx.send(None);
                return;
            }
        };
        let outcome = rt.block_on(resolver.resolve(&did_owned)); // ci-allow: block-on: co-located KeyResolver async→sync bridge (dedicated current-thread runtime for the current-thread-runtime regime; mirrors run_rate_limit_on_dedicated_thread)
        // Any error or absent document is a per-lookup miss (fail closed).
        let key = outcome.ok().flatten().and_then(|doc| {
            scp_identity::resolver::verifying_key_from_document(&doc.document, kid)
        });
        let _ = tx.send(key);
    });
    // A join/recv error (the thread panicked before sending) fails closed.
    rx.recv().ok().flatten()
}

/// The loopback supervisor's stores, over the `Storage` handle the caller chose.
///
/// They hold context snapshots and the event log (spec sections 17.3 and
/// 17.17), and the delete token of each PUBLISH its relay connection sends
/// (ADR-004 operations 1 and 5).
pub struct LoopbackStores {
    /// The context persistence (spec §17.17 `SCP-CAPSEL-8000`).
    pub persistence: Box<dyn scp_core::context::persistence::ContextPersistence>,
    /// The event log.
    pub event_log: Box<dyn scp_core::context::builder::ContextEventLogProvider>,
    /// The delete token store, normally a
    /// [`StorageDeleteTokenStore`](scp_transport::delete_token::StorageDeleteTokenStore).
    pub delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>,
}

/// Builds an in-process [`Supervisor`](scp_core::context::supervisor::Supervisor)
/// connected to the node's own loopback relay and registers `author_did` as a
/// local DID.
///
/// The supervisor publishes encrypted envelopes onto the same relay whose blob
/// storage the node's [`commit_deploy`](ApplicationNode::commit_deploy) scans,
/// closing the publish -> commit loop in-process.
///
/// `key_resolver` is the REAL document-derived governance resolver (built via
/// [`colocated_document_vm_key_resolver`] over a [`DualLayerResolver`](scp_identity::DualLayerResolver)
/// that shares the node's [`DidCache`](scp_identity::DidCache)). It is passed
/// straight into [`Supervisor::with_providers_and_journal`](scp_core::context::supervisor::Supervisor::with_providers_and_journal), so the co-located participant
/// verifies governance votes against each voter's published verification method
/// — never the `|_, _| None` stub the bundled path used to ship (ADR-053 / spec
/// §10.17).
async fn connect_loopback_supervisor<S>(
    node: &ApplicationNode<S>,
    node_did: &str,
    author_did: &scp_did::DID,
    key_resolver: scp_core::context::governance::KeyResolver,
    durable: scp_core::context::supervisor::DurableProviders,
    stores: LoopbackStores,
    wrapping_custody: scp_core::context::supervisor::WrappingCustodySource,
) -> Result<Arc<scp_core::context::supervisor::Supervisor>, SelfHostError>
where
    S: Storage + 'static,
{
    let relay_port = node.relay().bound_addr().port();
    let sourced = scp_transport::relay::connection::SourcedRelayUrl {
        url: format!("ws://127.0.0.1:{relay_port}/scp/v1"),
        source: scp_transport::relay::connection::RelayUrlSource::DhtResolved,
    };
    let profile = scp_transport::profile::TransportProfile::platform_default();
    // The loopback relay requires the node's bridge bearer token.
    let bearer = node.bridge_token_hex();
    let adapter = scp_transport::native::adapter::NativeRelayAdapter::connect_sourced_with_bearer(
        &sourced,
        Some(bearer),
        Some(&profile),
        // The node's supervisor publishes over this connection like any
        // interactive client, so it runs the profile's cover traffic.
        scp_transport::native::adapter::CoverTraffic::FromProfile,
        stores.delete_tokens,
    )
    .await
    .map_err(|e| SelfHostError::RelayConnect(e.to_string()))?;

    let transport: Box<dyn scp_core::context::builder::ContextTransportProvider> = Box::new(
        scp_transport::provider::RelayTransportProvider::new(adapter),
    );
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        node_did.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let (event_tx, _event_rx) = tokio::sync::broadcast::channel(1000);

    // Share the provider's exact hardened `Clock` Arc with the supervisor so the
    // "one hardened clock per node" invariant (see the `NodeMlsFactory::clock`
    // field doc, ADR-057 §Prereq-1) holds by construction — the supervisor does
    // not fabricate a second `SystemClock`. Read before `crypto` is moved below.
    let clock = crypto.clock();
    // The durable saga journal is built over the SAME `Storage` backend as
    // `mls_storage` so crash-recovery replay loads unresolved saga entries from
    // one store on restart — guaranteed by the `DurableProviders` newtype
    // (§17.16 / ADR-049).
    let supervisor = scp_core::context::supervisor::Supervisor::with_providers_and_journal(
        crypto,
        transport,
        stores.event_log,
        key_resolver,
        stores.persistence,
        None,
        Some(event_tx),
        Some(clock),
        durable,
        wrapping_custody,
        scp_core::context::domain_handlers(),
    );

    supervisor.register_local_did(author_did.clone()).await;

    Ok(supervisor)
}

/// Publishes each asset as a sealed [`BroadcastContent`](scp_core::context::BroadcastContent)
/// message through the actor's broadcast publish, which signs inside the actor
/// turn through one `CommandSigner` over `custody` (ADR-049 Decision 7a).
///
/// # Errors
///
/// [`SelfHostError::Publish`] naming the first asset whose publish fails, and
/// [`SelfHostError::Signer`] when the author's signer cannot be built.
async fn publish_assets<C>(
    supervisor: &scp_core::context::supervisor::Supervisor,
    context_id: &str,
    author_did: &scp_did::DID,
    deploy_id: &str,
    signing_key_handle: scp_platform::KeyHandle,
    custody: &Arc<C>,
    assets: &[Asset],
) -> Result<(), SelfHostError>
where
    C: KeyCustody + 'static,
{
    use scp_core::context::actor::commands::{BroadcastCommand, PublishBroadcastContentPayload};

    let signer = scp_core::context::actor::CommandSigner::from_custody(
        scp_platform::CustodySigner::new(
            Arc::clone(custody),
            signing_key_handle,
            scp_crypto::SigAlg::Ed25519,
        )
        .await
        .map_err(|e| SelfHostError::Signer(e.to_string()))?,
    );

    for asset in assets {
        let content_path = scp_core::context::ContentPath::new(asset.path.clone())
            .map_err(|e| SelfHostError::InvalidAsset(format!("path '{}': {e}", asset.path)))?;
        let mime_type =
            scp_core::context::MimeType::new(asset.content_type.clone()).map_err(|e| {
                SelfHostError::InvalidAsset(format!("content_type '{}': {e}", asset.content_type))
            })?;
        let etag = scp_core::context::compute_etag(&asset.body);
        let content = scp_core::context::BroadcastContent {
            version: scp_core::context::BROADCAST_CONTENT_VERSION,
            metadata: scp_core::context::ContentMetadata {
                path: Some(content_path),
                content_type: Some(mime_type),
                deploy_id: Some(deploy_id.to_owned()),
                etag: Some(etag),
                immutable: false,
            },
            body: asset.body.clone(),
        };

        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        let cmd = BroadcastCommand::PublishBroadcastContent {
            payload: Box::new(PublishBroadcastContentPayload {
                context_id: context_id.to_owned(),
                author_did: author_did.clone(),
                content,
                signer: signer.clone(),
            }),
            reply: reply_tx,
        };
        supervisor
            .dispatch_broadcast_command(cmd)
            .await
            .map_err(|e| SelfHostError::Publish {
                path: asset.path.clone(),
                source_msg: format!("dispatch failed: {e}"),
            })?;
        reply_rx
            .await
            .map_err(|e| SelfHostError::Publish {
                path: asset.path.clone(),
                source_msg: format!("actor reply channel closed: {e}"),
            })?
            .map_err(|e| SelfHostError::Publish {
                path: asset.path.clone(),
                source_msg: e.to_string(),
            })?;
    }

    Ok(())
}

/// Resolves the broadcast key for the local author and enables broadcast site
/// projection on the node so its HTTP endpoints can decrypt and serve the deploy.
async fn enable_projection<S>(
    supervisor: &scp_core::context::supervisor::Supervisor,
    node: &ApplicationNode<S>,
    context_id: &str,
    node_did: &str,
    hostname: String,
) -> Result<(), SelfHostError>
where
    S: Storage + 'static,
{
    let (key, epoch) = supervisor
        .get_broadcast_key_for_local_author(context_id, node_did)
        .await
        .map_err(|e| SelfHostError::BroadcastKey(e.to_string()))?;
    let broadcast_key = scp_core::crypto::sender_keys::BroadcastKey::from_parts(
        scp_core::crypto::sender_keys::SenderKey::from_bytes(*key),
        epoch,
        node_did.to_owned(),
    );

    let index_path = scp_core::context::ContentPath::new("/index.html")
        .map_err(|e| SelfHostError::SiteConfig(format!("index path: {e}")))?;
    let site_config = projection::SiteConfig {
        hostname,
        index_path,
        ..projection::SiteConfig::default()
    };

    node.enable_broadcast_projection_with_site(
        context_id,
        broadcast_key,
        scp_core::context::broadcast::BroadcastAdmission::Open,
        None,
        Some(site_config),
    )
    .await
    .map_err(|e| SelfHostError::EnableProjection(e.to_string()))
}

/// Computes the hex-encoded routing id (`SHA-256(context_id)`) used in the
/// node's HTTP serving path `/scp/broadcast/{routing_id}/site/{path}`.
#[must_use]
pub fn routing_id_hex(context_id: &str) -> String {
    hex::encode(projection::compute_routing_id(context_id))
}

// ===========================================================================
// host_site() library API
//
// The reusable core of the `scp-node --self-host` flow, exposed as a normal
// async Rust library call. The binary (`main.rs`) is a thin wrapper that reads
// env/CLI, prints its banner, and drives this with its own shutdown signal and
// an `on_ready` callback for the live-URL banner.
//
// Helpers that were previously private to `main.rs` (storage path/key
// resolution, the storage-backed sequence store, DID-method construction) live
// here so BOTH the self-host path and the full-node paths in `main.rs` call one
// shared, Result-returning implementation instead of duplicating exit-on-error
// logic. Storage location is read from the same env conventions
// (`XDG_DATA_HOME`, `HOME`, `SCP_STORAGE_KEY`) as before; self-host *policy*
// (port, TLS, reach/NAT, DHT mode) is supplied entirely via [`HostSiteConfig`].
// ===========================================================================

/// Default interval, in seconds, between self-host site re-deploys.
///
/// Site assets are published with a fixed 3600s blob TTL (`DEFAULT_BLOB_TTL` in
/// the transport envelope builder), after which the relay's blob store treats
/// them as expired and the projection 404s. Re-deploying on an interval well
/// under that TTL keeps the site continuously reachable. 1800s (half the TTL)
/// leaves ample margin for a slow or transiently-failing refresh to retry
/// before the previous deploy's blobs expire.
pub(crate) const SELF_HOST_DEPLOY_REFRESH_SECS: u64 = 1800;

/// RFC-1123 hostname placeholder for the self-host site projection.
///
/// Reachability is via the routing-id path (`/scp/broadcast/<rid>/site/...`),
/// which ignores the `Host` header, so this value is a non-empty, valid
/// placeholder only. It must not collide with the node's own domain — in
/// no-domain mode there is none, so any valid hostname is safe.
pub(crate) const SELF_HOST_HOSTNAME: &str = "selfhost.scp.local";

/// An optionally-present NAT port mapper handle, retained for clean teardown.
///
/// `Some` only when built with the `upnp` feature; `None` otherwise (no router
/// mapping is attempted, so there is nothing to release).
type OptionalPortMapper = Option<Arc<dyn scp_transport::nat::PortMapper>>;

/// Reports the live site details to the caller once the site is deployed and
/// the bound public listener is about to start serving.
///
/// The binary uses this to print its operator-facing "live URL" banner without
/// the library having to print anything itself.
#[derive(Debug, Clone)]
pub struct HostSiteReady {
    /// The deterministic broadcast context id for the site (hex `SHA-256` of
    /// the node DID).
    pub context_id: String,
    /// The node's DID string.
    pub node_did: String,
    /// The port the public listener bound (`0.0.0.0:<port>`). When
    /// [`HostSiteConfig::port`] is 0 this is the port the OS assigned.
    pub port: u16,
    /// The number of static assets deployed.
    pub asset_count: usize,
    /// Whether the listener serves plaintext HTTP (`true`) or self-signed HTTPS
    /// (`false`).
    pub plaintext: bool,
    /// The hex-encoded routing id (`SHA-256(context_id)`) used in the canonical
    /// SCP projection path `/scp/broadcast/<routing_id_hex>/site/...`.
    pub routing_id_hex: String,
}

/// Flat configuration object for [`host_site`] / [`host_site_until`] (ADR-052
/// Phase B-P3c).
///
/// This is the construction-pattern shape for the hosted-site entry point,
/// folding the former host-options booleans into the same enums
/// [`NodeConfig`](crate::NodeConfig) uses (M1): `plaintext` → [`tls: TlsMode`](TlsMode),
/// `skip_nat` → [`reach: Reach`](Reach), and the DHT client selection into an
/// explicit [`dht: DhtMode`](DhtMode).
///
/// It takes the name `HostSiteConfig`, not the bare `SiteConfig`, because that
/// name is already the FFI-exported [`crate::SiteConfig`] (virtual-host deploy
/// limits) — a compiler-level constraint, the one legitimate naming deviation
/// (see ADR-052 `§host_site` and `.docs/standards/construction.md`).
///
/// # No whole-struct `Default` (M4)
///
/// [`reach`](Self::reach) is an irreducible required decision (it is non-`Option`),
/// so there is **no** whole-struct `Default`. Use [`HostSiteConfig::defaults`]
/// for the spread idiom over a chosen `reach`.
///
/// # Local demo vs public hosting
///
/// [`HostSiteConfig::defaults`] is fail-safe: [`DhtMode::Disabled`] means the DID
/// document is NOT published to the DHT, [`TlsMode::SelfSigned`] serves HTTPS,
/// and the reach is whatever you pass. For a fully local demo, pass
/// [`Reach::Local`] (skips NAT probing) and set `tls: TlsMode::Plaintext` so no
/// router port is opened and the listener serves plain HTTP. For PUBLIC hosting,
/// pass [`Reach::NatTraversal`] and opt into [`DhtMode::Production`]
/// deliberately (it publishes the host's address bound to its DID to the global
/// Mainline DHT — a location disclosure). [`DhtMode::Disabled`] (no publish) is
/// the fail-safe, non-disclosing direction and is valid for every reach —
/// including [`Reach::NatTraversal`], the "reachable but not DHT-discoverable"
/// config (share the address out-of-band) — never an error. [`DhtMode::Memory`]
/// is the test-harness-only analog and is not a shipped option.
///
/// See the example at `crates/scp-node/examples/website.rs` and the guide
/// `.docs/guides/self-hosting-a-website-on-scp.md`. Until a production
/// substrate satisfies `09-security-model.md` §9.7.4.1 item 3a, [`host_site`]
/// and [`host_site_until`] fail on every build without the `testing` feature
/// whenever the resolved `storage_path` directory holds no persisted identity,
/// a first deployment included: they return [`HostSiteError::NodeBuild`]
/// holding `NodeError::IdentityCreation(IdentityError::NoIndependentSubstrate)`
/// (`SCP-IDENT-1100`) as a typed value,
/// and the example exits 1 with it. A
/// `testing` build creates the identity only through the test-harness
/// `InMemoryPreRotationCustody` stand-in.
pub struct HostSiteConfig {
    // --- Required (irreducible; no whole-struct Default — M4) ---
    /// How the hosted site is reached from the outside (addressing XOR).
    ///
    /// Folds the former `skip_nat` bool (M1): [`Reach::Local`] skips the
    /// STUN/NAT external-address probe and UPnP/NAT-PMP port mapping entirely
    /// (binding a loopback relay URL — correct behind a tunnel/proxy that
    /// terminates externally), while [`Reach::NatTraversal`] probes NAT and
    /// publishes a routable address.
    pub reach: Reach,
    /// The connection fence every `SQLCipher` store of the site opens under:
    /// the fence [`run_executable`](crate::run_executable) passes to an
    /// executable's body. [`host_site`] closes the stores it opened when the
    /// site stops and never fences the fence, because a fence enters its
    /// fenced state only when the process is ending (spec §17.6, Connections
    /// at Process Exit).
    pub fence: ConnectionFence,

    // --- Enums (M1) ---
    /// How TLS is provisioned for the public listener — the SAME enum as
    /// [`NodeConfig::tls`](crate::NodeConfig).
    ///
    /// Folds the former `plaintext` bool (M1): [`TlsMode::Plaintext`] serves
    /// plain HTTP (the hosted content is public broadcast content anyway, but
    /// HTTPS-Only browsers refuse `http://`); [`TlsMode::SelfSigned`] serves
    /// self-signed HTTPS.
    pub tls: TlsMode,
    /// Which DHT client to use. Defaults to the fail-safe [`DhtMode::Disabled`],
    /// which never touches the network (`Memory` is test-harness-only). Set
    /// [`DhtMode::Production`] to opt into
    /// public hosting — it publishes the host's public address bound to the node
    /// DID to the global Mainline DHT (an IP-to-identity / location disclosure).
    ///
    /// [`DhtMode::Disabled`] (no publish) is the fail-safe, non-disclosing
    /// direction and is valid with **any** [`reach`](Self::reach), including the
    /// publishing-capable [`Reach::NatTraversal`]: that pairing is the
    /// reachable-but-unpublished config (share the address out-of-band), never an
    /// error — the same M2 stance as [`NodeConfig`](crate::NodeConfig). Only
    /// [`DhtMode::Production`] discloses, so only it is an explicit opt-in.
    ///
    /// This value is **load-bearing**, not advisory: it is threaded into
    /// `NodeConfig.dht` (via `build_host_site_node`) and drives
    /// `publish_did_document_for_mode`, and it also selects the concrete
    /// DID-method client `D` in `dispatch_hosted_site_by_dht_mode`. The two are
    /// kept in agreement on every path (a Pkarr `D` with `dht: Disabled` never
    /// publishes; a `Disabled` `D` never sees a `Production` publish request).
    pub dht: DhtMode,

    // --- Defaulted fields ---
    /// Directory of static site files to host. `None` uses the embedded default
    /// site (with the node DID injected into `index.html`). When `Some`, the
    /// directory must contain an `index.html` at its root; every file under it
    /// is served verbatim.
    pub site_dir: Option<PathBuf>,
    /// Port the public listener binds on `0.0.0.0`. Defaults to the port of
    /// [`crate::DEFAULT_HTTP_BIND_ADDR`] (8443). 0 asks the OS for a free port;
    /// the listener is bound before the node is built, so the node's
    /// configuration, the NAT mapping, and [`HostSiteReady::port`] all carry
    /// the port it bound.
    pub port: u16,
    /// `SQLite` storage directory. `None` resolves to the XDG default
    /// (`$XDG_DATA_HOME/scp/node`, falling back to `$HOME/.local/share/scp/node`).
    pub storage_path: Option<PathBuf>,
    /// DHT HTTP gateway URLs threaded into the production pkarr client (validated
    /// via the shared `scp_dht::validate_gateway_url` contract). Empty by default
    /// (Mainline DHT only). Only consulted when [`dht`](Self::dht) is
    /// [`DhtMode::Production`] (the only publishing mode); a non-publishing
    /// [`DhtMode::Disabled`] node builds no pkarr client, so gateways are unused.
    pub dht_gateways: Vec<String>,
    /// Per-IP rate limit for the projection endpoints. Defaults to
    /// [`DEFAULT_PROJECTION_RATE_LIMIT`](crate::DEFAULT_PROJECTION_RATE_LIMIT).
    pub projection_rate_limit: u32,
    /// Interval between site re-deploys (to beat the blob TTL). Defaults to
    /// 1800s.
    pub refresh_interval: Duration,
    /// Optional callback invoked once, right after the initial deploy and TLS
    /// setup, before the public listener opens. Receives the live-site details
    /// so a caller (e.g. the binary) can print an operator banner. The library
    /// itself prints nothing.
    pub on_ready: Option<Box<dyn FnOnce(HostSiteReady) + Send>>,
    /// Unit-test seam: runs once after the deployer is built, with the
    /// deployer's Supervisor and the MLS store, so a test can hold a store
    /// clone in a task the drain does not stop. Compiled only for this
    /// crate's unit tests.
    #[cfg(test)]
    pub(crate) after_deployer_built: Option<AfterDeployerBuilt>,
}

/// The type of [`HostSiteConfig::after_deployer_built`].
#[cfg(test)]
pub(crate) type AfterDeployerBuilt =
    Box<dyn FnOnce(&Arc<scp_core::context::supervisor::Supervisor>, &Arc<SqliteStorage>) + Send>;

impl HostSiteConfig {
    /// Constructs a [`HostSiteConfig`] from the irreducible required fields
    /// (`reach` and `fence`), filling every other field with its **fail-safe**
    /// default (ADR-052 M4).
    ///
    /// Fail-safe defaults: `tls = TlsMode::SelfSigned`, `dht = DhtMode::Disabled`
    /// (no publish), `site_dir = None` (embedded site), `port =
    /// DEFAULT_HTTP_BIND_ADDR.port()`, `storage_path = None` (XDG default),
    /// `dht_gateways = []`, `projection_rate_limit = DEFAULT_PROJECTION_RATE_LIMIT`,
    /// `refresh_interval = 1800s`, `on_ready = None`.
    ///
    /// This enables the spread idiom. Because `reach` and `fence` are moved
    /// into the returned struct, the caller passes them to `defaults(...)`
    /// separate from any field it overrides:
    ///
    /// ```ignore
    /// HostSiteConfig {
    ///     tls: TlsMode::Plaintext,
    ///     ..HostSiteConfig::defaults(Reach::Local, fence)
    /// }
    /// ```
    #[must_use]
    pub fn defaults(reach: Reach, fence: ConnectionFence) -> Self {
        Self {
            reach,
            fence,
            tls: TlsMode::SelfSigned,
            dht: DhtMode::Disabled,
            site_dir: None,
            port: crate::DEFAULT_HTTP_BIND_ADDR.port(),
            storage_path: None,
            dht_gateways: Vec::new(),
            projection_rate_limit: crate::DEFAULT_PROJECTION_RATE_LIMIT,
            refresh_interval: Duration::from_secs(SELF_HOST_DEPLOY_REFRESH_SECS),
            on_ready: None,
            #[cfg(test)]
            after_deployer_built: None,
        }
    }
}

impl std::fmt::Debug for HostSiteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostSiteConfig")
            .field("reach", &self.reach)
            .field("fence", &self.fence)
            .field("tls", &tls_mode_label(&self.tls))
            .field("dht", &self.dht)
            .field("site_dir", &self.site_dir)
            .field("port", &self.port)
            .field("storage_path", &self.storage_path)
            .field("dht_gateways", &self.dht_gateways)
            .field("projection_rate_limit", &self.projection_rate_limit)
            .field("refresh_interval", &self.refresh_interval)
            .field("on_ready", &self.on_ready.as_ref().map(|_| "<callback>"))
            .finish_non_exhaustive()
    }
}

/// A short, non-secret label for a [`TlsMode`] for `Debug` output.
///
/// [`TlsMode`] is not `Debug` (its `Custom` variant carries an
/// `Arc<dyn TlsProvider>`), so [`HostSiteConfig`]'s `Debug` impl renders the
/// mode via this stable label instead.
const fn tls_mode_label(tls: &TlsMode) -> &'static str {
    match tls {
        TlsMode::SelfSigned => "SelfSigned",
        TlsMode::Acme { .. } => "Acme",
        TlsMode::Plaintext => "Plaintext",
        TlsMode::Terminated => "Terminated",
        TlsMode::Custom(_) => "Custom",
    }
}

/// Errors produced by [`host_site`] / [`host_site_until`], granular per stage so
/// a caller can distinguish (e.g.) a storage-permission failure from a deploy
/// failure.
#[derive(Debug, thiserror::Error)]
pub enum HostSiteError {
    /// The [`HostSiteConfig`] names something this deployment driver cannot serve
    /// (ADR-052 M3 — fail loud, never a silent no-op). The cases: a
    /// [`Reach::Domain`] (a hosted site builds a no-domain node, reached via its
    /// routing-id path, not a DNS domain), or a [`TlsMode`] the no-domain
    /// listener does not provision ([`TlsMode::Acme`] — no DNS name to provision
    /// for; [`TlsMode::Terminated`] / [`TlsMode::Custom`] — no upstream
    /// terminator here). The DHT axis is NOT a source of this error:
    /// [`DhtMode::Disabled`] (no publish) is the fail-safe direction and valid for
    /// every reach.
    #[error("invalid host-site config: {0}")]
    InvalidConfig(String),
    /// No explicit storage path was given and the environment names no
    /// absolute default location. Carries the typed
    /// [`StorageLocationError`], so a caller matches which variable to set.
    #[error("storage location error: {0}")]
    StorageLocation(StorageLocationError),
    /// The storage directory could not be created or written.
    #[error("storage path error: {0}")]
    StoragePath(String),
    /// The `SQLCipher` encryption key could not be resolved or generated.
    #[error("storage key error: {0}")]
    StorageKey(String),
    /// An encrypted `SQLite` database at `dir` could not be opened. Carries
    /// the typed [`PlatformError`], so a caller matches
    /// `StorageOpen { error: PlatformError::StorageLockHeld { .. }, .. }` to
    /// detect a directory whose lock is still held without reading the
    /// message text. The `PlatformError` text is in this variant's Display and
    /// not returned from `source()`, so a chain-walking reporter prints it
    /// once.
    #[error("failed to open SQLite storage at '{}': {error}", dir.display())]
    StorageOpen {
        /// The directory whose database failed to open.
        dir: PathBuf,
        /// The typed open failure from [`SqliteStorage::new`].
        error: PlatformError,
    },
    /// The deployer's encrypted `SQLite` MLS store refused to close after its
    /// Supervisor drained. The store keeps its connection and advisory lock.
    #[error("storage close error: {0}")]
    StorageClose(String),
    /// The deployer's Supervisor drain timed out or failed, so the MLS store
    /// was left open and keeps its connection and advisory lock.
    #[error("self-host deployer drain error: {0}")]
    Drain(SelfHostError),
    /// The persistent key custody backend failed to initialize.
    #[error("key custody error: {0}")]
    Custody(String),
    /// The persistent blob storage backend failed to open.
    #[error("blob storage error: {0}")]
    BlobStorage(String),
    /// The DID method (DHT client) could not be constructed.
    #[error("DID method error: {0}")]
    DidMethod(String),
    /// The application node failed to build. Carries the typed [`NodeError`],
    /// so a caller matches `NodeBuild(NodeError::IdentityCreation(
    /// IdentityError::NoIndependentSubstrate))` to detect that no independent
    /// next-set substrate exists without reading the message text. The `NodeError` text is
    /// in this variant's Display and not returned from `source()`, so a
    /// chain-walking reporter prints it once.
    #[error("node build error: {0}")]
    NodeBuild(NodeError),
    /// The site assets could not be loaded from the site directory.
    #[error("load assets error: {0}")]
    LoadAssets(String),
    /// The self-signed TLS configuration could not be built.
    #[error("TLS config error: {0}")]
    Tls(String),
    /// The site deploy (publish + commit) failed. The `SelfHostError` text is
    /// in this variant's Display and not returned from `source()`, so a
    /// chain-walking reporter prints it once.
    #[error("deploy error: {0}")]
    Deploy(SelfHostError),
    /// The deployer setup (loopback supervisor / broadcast group) failed.
    #[error("deployer setup error: {0}")]
    DeployerSetup(String),
    /// The public listener failed to start.
    #[error("serve error: {0}")]
    Serve(String),
    /// [`host_site`] could not register the operating system's shutdown
    /// signal handlers, so it would have no way to learn when to stop serving.
    /// [`host_site_until`] never returns this variant, because its caller
    /// supplies the shutdown future.
    #[error("shutdown signal error: {0}")]
    ShutdownSignal(scp_transport::shutdown::ShutdownSignalError),
}

/// Validates a [`HostSiteConfig`]'s `reach` / `tls` / `dht` triple and lowers
/// the construction-pattern enums onto the internal `(plaintext, skip_nat)`
/// booleans the no-domain self-host build path threads.
///
/// The fold (ADR-052 M1):
/// - `tls`: [`TlsMode::Plaintext`] ⇒ `plaintext = true` (plain HTTP listener);
///   [`TlsMode::SelfSigned`] ⇒ `plaintext = false` (self-signed HTTPS). The
///   no-domain self-host listener only provisions those two modes
///   ([`build_self_host_tls_config`]); [`TlsMode::Acme`], [`TlsMode::Terminated`],
///   and [`TlsMode::Custom`] are a loud [`HostSiteError::InvalidConfig`] (there
///   is no DNS name to provision for and no upstream terminator in this
///   deployment driver).
/// - `reach`: [`Reach::NatTraversal`] ⇒ `skip_nat = false` (probe NAT, publish a
///   routable address); [`Reach::Local`] ⇒ `skip_nat = true` (loopback relay URL).
///   [`Reach::Tunnel`] ⇒ `skip_nat = true` (loopback relay URL — correct behind a
///   tunnel/proxy) *and* emits a `tracing::warn!` that `public_url` is not yet
///   threaded in `host_site`. [`Reach::Domain`] is a loud error: `host_site` builds
///   a no-domain node, so a domain reach has no meaning here.
///
/// This lowering does NOT validate the DHT axis: [`DhtMode::Disabled`] (do not
/// publish the DID document) is the fail-safe, non-disclosing direction and is
/// valid for every [`Reach`], including the publishing-capable
/// [`Reach::NatTraversal`] — the reachable-but-unpublished self-host case
/// ("publicly reachable, address shared out-of-band, not published to the DHT").
/// Only [`DhtMode::Production`] discloses, and it is already a deliberate opt-in
/// ([`DhtMode::Disabled`] is the default), so there is nothing to reject — the same rule
/// [`NodeConfig`](crate::NodeConfig) enforces. `dht` is therefore not an input
/// here; it selects the DHT client downstream, not validity.
fn lower_host_site_reach_tls(reach: &Reach, tls: &TlsMode) -> Result<(bool, bool), HostSiteError> {
    let plaintext = match tls {
        TlsMode::Plaintext => true,
        TlsMode::SelfSigned => false,
        TlsMode::Acme { .. } => {
            return Err(HostSiteError::InvalidConfig(
                "TlsMode::Acme is not valid for host_site: a hosted site builds a no-domain node \
                 with no DNS name to provision a Let's Encrypt certificate for. Use \
                 TlsMode::SelfSigned or TlsMode::Plaintext."
                    .to_owned(),
            ));
        }
        TlsMode::Terminated => {
            return Err(HostSiteError::InvalidConfig(
                "TlsMode::Terminated is not valid for host_site: this deployment driver has no \
                 upstream TLS terminator. Use TlsMode::SelfSigned (self-signed HTTPS) or \
                 TlsMode::Plaintext (a tunnel/proxy adds TLS in front)."
                    .to_owned(),
            ));
        }
        TlsMode::Custom(_) => {
            return Err(HostSiteError::InvalidConfig(
                "TlsMode::Custom is not valid for host_site: the no-domain self-host listener \
                 provisions only self-signed or plaintext. Use TlsMode::SelfSigned or \
                 TlsMode::Plaintext."
                    .to_owned(),
            ));
        }
    };

    let skip_nat = match reach {
        Reach::NatTraversal => false,
        Reach::Local => true,
        Reach::Tunnel { public_url } => {
            tracing::warn!(
                public_url,
                "Reach::Tunnel.public_url is carried but not yet threaded in host_site; \
                 the node publishes a loopback relay URL. Configure the tunnel to forward \
                 to that loopback listener."
            );
            true
        }
        Reach::Domain { .. } => {
            return Err(HostSiteError::InvalidConfig(
                "Reach::Domain is not valid for host_site: a hosted site builds a no-domain node \
                 reached via its routing-id path, not a DNS domain. Use Reach::NatTraversal \
                 (public), Reach::Local, or Reach::Tunnel."
                    .to_owned(),
            ));
        }
    };

    Ok((plaintext, skip_nat))
}

/// Hosts a static website on SCP, serving until the process receives a Ctrl-C
/// (or platform shutdown) signal.
///
/// This is the library entry point behind `scp-node --self-host`. It builds a
/// no-domain [`ApplicationNode`] over persistent encrypted `SQLite` storage,
/// deploys the site through the real broadcast publish + projection pipeline,
/// opens the restricted public website surface, refreshes the deploy on an
/// interval (to beat the blob TTL), and tears everything down cleanly on
/// shutdown.
///
/// See [`HostSiteConfig`] for configuration (including the local-demo vs
/// public-hosting distinction), the example at
/// `crates/scp-node/examples/website.rs`, and the guide
/// `.docs/guides/self-hosting-a-website-on-scp.md`. Until a production
/// `PreRotationCustody` backend exists, this function fails on every build
/// without the `testing` feature whenever the resolved `storage_path`
/// directory holds no persisted identity, a first deployment included (see
/// `# Errors`), and the example exits 1 with that error. A `testing` build
/// creates the identity only through the test-harness
/// `InMemoryPreRotationCustody` stand-in.
///
/// The default [`DhtMode::Disabled`] publishes nothing to the network (fail-safe).
/// To make the site publicly reachable, opt in with [`DhtMode::Production`],
/// which publishes this node's public address bound to its DID to the global
/// Mainline DHT (an IP-to-identity / location disclosure).
///
/// To drive shutdown yourself (e.g. in a test or a custom binary), use
/// [`host_site_until`].
///
/// # Errors
///
/// Returns a [`HostSiteError`] if the config names something this deployment
/// driver cannot serve ([`HostSiteError::InvalidConfig`] — a [`Reach::Domain`]
/// or a non-self-host [`TlsMode`]; the DHT axis is never an error since
/// [`DhtMode::Disabled`] is valid for every reach) or any stage fails: storage
/// path/key resolution,
/// storage/custody/blob open, DID method construction, node build, asset load,
/// TLS config, deploy, or serve. Returns [`HostSiteError::ShutdownSignal`],
/// before any of those stages runs, when the operating system refuses the
/// SIGINT or SIGTERM handler.
///
/// After the shutdown signal, returns [`HostSiteError::Drain`] when the
/// deployer's Supervisor does not drain within [`SELF_HOST_DRAIN_DEADLINE`]
/// and [`HostSiteError::StorageClose`] when the MLS store refuses to close;
/// in both cases the store keeps its connection and advisory lock. A failure
/// after the deployer is built also returns one of those two variants,
/// carrying the original error, when its teardown leaves the store open.
/// Returns `Ok(())` when the shutdown drains and closes the store.
///
/// On every build without the `testing` feature, returns
/// [`HostSiteError::NodeBuild`] holding
/// `NodeError::IdentityCreation(IdentityError::NoIndependentSubstrate)`
/// (`SCP-IDENT-1100`) as a typed value whenever the resolved `storage_path`
/// directory holds no persisted identity, because no substrate satisfying
/// `09-security-model.md` §9.7.4.1 item 3a exists to create one.
pub async fn host_site(config: HostSiteConfig) -> Result<(), HostSiteError> {
    let shutdown =
        scp_transport::shutdown::shutdown_signal().map_err(HostSiteError::ShutdownSignal)?;
    host_site_until(config, shutdown).await
}

/// Like [`host_site`] but serves until the provided `shutdown` future resolves,
/// instead of installing a Ctrl-C handler.
///
/// This is the seam an example, a custom binary, or an integration test uses to
/// control the lifetime of the hosted site (e.g. a `oneshot`-backed future). The
/// `scp-node --self-host` binary passes its own platform shutdown signal here.
///
/// # Errors
///
/// See [`host_site`].
///
/// # Stores and the connection fence
///
/// Every `SQLCipher` store of the hosted site (the node, custody, and MLS
/// stores and the blob database) opens under [`HostSiteConfig::fence`], and
/// this function never fences that fence: a fence enters its fenced state
/// only when the process is ending, in its exit handler or at the end of
/// [`run_executable`](crate::run_executable) (spec §17.6, Connections at
/// Process Exit). After the shutdown drains, the function closes the MLS
/// store, and the node, custody and blob stores close when their last
/// reference drops as the function returns. When the drain times out or
/// fails ([`HostSiteError::Drain`]), the function leaves the MLS store open,
/// because a task the drain did not stop may still write through it. A task
/// that still holds a clone of that store after the function returns keeps
/// working on a connection the fence still tracks; the process continues, and
/// the drop of the last clone closes the connection and releases the store's
/// advisory lock. A store the function closed reports its closed-store error
/// to a clone instead.
pub async fn host_site_until<F>(config: HostSiteConfig, shutdown: F) -> Result<(), HostSiteError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let HostSiteConfig {
        reach,
        fence,
        tls,
        dht: dht_mode,
        site_dir,
        port,
        storage_path,
        dht_gateways,
        projection_rate_limit,
        refresh_interval,
        on_ready,
        #[cfg(test)]
        after_deployer_built,
    } = config;

    // -- Validate (TLS×Reach) and lower the construction-pattern enums onto
    //    the internal `plaintext` / `skip_nat` booleans the build path threads.
    //    `tls` folds `plaintext`; `reach` folds `skip_nat`. `DhtMode::Disabled`
    //    (no publish) is the fail-safe direction and valid for every reach, so
    //    the DHT axis needs no validation — `dht_mode` selects the DHT client
    //    downstream (the match below). --
    let (plaintext, skip_nat) = lower_host_site_reach_tls(&reach, &tls)?;

    // -- Bind the public listener first, so a `port` of 0 resolves to the port
    //    the OS assigned before anything (node config, NAT mapping, the ready
    //    signal) records it, and a port already in use fails before any state
    //    is opened. The listener serves only after the initial deploy. --
    let requested = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(requested)
        .await
        .map_err(|e| HostSiteError::Serve(format!("failed to bind {requested}: {e}")))?;
    let http_addr = listener
        .local_addr()
        .map_err(|e| HostSiteError::Serve(format!("failed to read the bound address: {e}")))?;
    let port = http_addr.port();

    // -- Storage path + key (Result-returning; never exits) --
    let storage_dir = resolve_storage_path(storage_path.as_ref())?;
    validate_storage_path(&storage_dir).await?;
    let storage_key = resolve_storage_key(&storage_dir).await?;

    tracing::info!(
        bind_addr = %http_addr,
        storage_path = %storage_dir.display(),
        mode = "self-host",
        "hosting site (SQLite storage, self-host)"
    );

    // -- Root storage + custody. The single root `SqliteStorage` handle owns the
    //    advisory lock on `{dir}/scp.db.lock`; it is shared via `Arc::clone`
    //    between the BEP44 sequence store and the node builder so there is
    //    exactly one lock holder. --
    let node_storage_arc = Arc::new(open_sqlite(&fence, &storage_dir, &storage_key).await?);
    let custody_storage = open_sqlite(&fence, &storage_dir.join("custody"), &storage_key).await?;
    let custody = Arc::new(
        SqliteKeyCustody::new(custody_storage)
            .await
            .map_err(|e| HostSiteError::Custody(e.to_string()))?,
    );

    // -- DID method per the requested DHT mode, then dispatch into the generic
    //    serve path. The two DHT modes produce DIFFERENT concrete DID-method
    //    types (`DidDht<InMemoryDhtClient>` vs `DidDht<PkarrDhtClient>`), so the
    //    rest of the flow is generic over `D` and called from each arm — exactly
    //    the shape the binary used for `run_self_host_with`. `Memory` never
    //    publishes the DID document. --
    let cache = Arc::new(DidCache::new());
    let sequence_store: Arc<dyn SequenceStore> =
        Arc::new(StorageSequenceStore::new(Arc::clone(&node_storage_arc)));

    let common = ServeHostedSite {
        listener,
        http_addr,
        port,
        plaintext,
        skip_nat,
        // `DhtMode` is `Copy`; the same value also drives the dispatch below.
        dht_mode,
        projection_rate_limit,
        refresh_interval,
        storage_dir,
        storage_key,
        fence,
        node_storage: node_storage_arc,
        custody,
        site_dir,
        on_ready,
        #[cfg(test)]
        after_deployer_built,
    };

    dispatch_hosted_site_by_dht_mode(
        dht_mode,
        &dht_gateways,
        common,
        cache,
        sequence_store,
        shutdown,
    )
    .await
}

/// Selects the DID method for the requested [`DhtMode`] and dispatches into the
/// generic [`serve_hosted_site`] path.
///
/// The co-located participant's governance resolver MUST share the node's
/// [`DidCache`] (consistency + the load-bearing cache-level anti-rollback
/// sequence guard) and resolve via the same DHT client the node uses. Each arm
/// builds a `DualLayerResolver` over the concrete `DidDht`'s shared
/// `cache()`/`dht_client()`, then lowers it to the object-safe governance
/// `KeyResolver` (ADR-053 / spec §10.17). The two DHT modes produce
/// DIFFERENT concrete DID-method types (`DidDht<DisabledDhtClient>` /
/// `DidDht<InMemoryDhtClient>` / `DidDht<PkarrDhtClient>`), so the rest of the
/// flow is generic over `D` and called from each arm.
async fn dispatch_hosted_site_by_dht_mode<F>(
    dht_mode: DhtMode,
    dht_gateways: &[String],
    common: ServeHostedSite,
    cache: Arc<DidCache>,
    sequence_store: Arc<dyn SequenceStore>,
    shutdown: F,
) -> Result<(), HostSiteError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let handle = tokio::runtime::Handle::current();
    match dht_mode {
        DhtMode::Disabled => {
            tracing::info!(
                "DhtMode::Disabled — DHT layer off: the DID document is NOT published (no address \
                 disclosed, fail-closed on publish) and the DHT resolution arm returns Ok(None). \
                 The relay layer is a NoOpRelayQuerier until SCP-RELAYRES-006, so resolution \
                 answers from the cache alone (the fail-safe default; set DhtMode::Production \
                 to host publicly)"
            );
            let did_method = build_disabled_did_method(cache);
            let key_resolver = build_shared_cache_key_resolver(
                did_method.dht_client(),
                Arc::clone(did_method.cache()),
                handle,
            );
            // `sequence_store` is unused for a non-publishing node; drop it
            // explicitly so the move is intentional, not an oversight.
            drop(sequence_store);
            serve_hosted_site(common, did_method, key_resolver, shutdown).await
        }
        // Gated `feature = "testing"` ONLY (ADR-062 A5) to match the
        // `DhtMode::Memory` variant's single activation path.
        #[cfg(feature = "testing")]
        DhtMode::Memory => {
            tracing::info!(
                "using InMemoryDhtClient — DID document will NOT be published to the network \
                 (test-harness-only; DhtMode::Disabled is the shipped no-publish value)"
            );
            let did_method =
                build_memory_did_method(Arc::clone(&common.custody), cache, sequence_store);
            let key_resolver = build_shared_cache_key_resolver(
                did_method.dht_client(),
                Arc::clone(did_method.cache()),
                handle,
            );
            serve_hosted_site(common, did_method, key_resolver, shutdown).await
        }
        DhtMode::Production => {
            tracing::warn!(
                "DhtMode::Production — publishing this node's public address bound to its DID \
                 to the global Mainline DHT (an IP-to-identity disclosure). Use DhtMode::Disabled \
                 to keep the DID document local."
            );
            let did_method = build_production_did_method(
                Arc::clone(&common.custody),
                cache,
                sequence_store,
                dht_gateways,
            )?;
            let key_resolver = build_shared_cache_key_resolver(
                did_method.dht_client(),
                Arc::clone(did_method.cache()),
                handle,
            );
            serve_hosted_site(common, did_method, key_resolver, shutdown).await
        }
    }
}

/// Builds the co-located participant's document-derived governance
/// [`KeyResolver`](scp_core::context::governance::KeyResolver) over a
/// [`DualLayerResolver`](scp_identity::DualLayerResolver) that SHARES the node's
/// [`DidCache`](scp_identity::DidCache) and resolves via the node's `dht_client`
/// (ADR-053 / spec §10.17).
///
/// Sharing the cache is load-bearing: the cache-level sequence check inside
/// [`resolve`](scp_identity::resolver::DidResolver::resolve) is the authoritative
/// anti-rollback guard, and operating on the node's shared cache keeps the
/// participant's view consistent with the node's. The relay layer is a
/// [`NoOpRelayQuerier`](scp_identity::resolver::NoOpRelayQuerier) for one honest
/// reason: no relay-client bind exists yet, so there is no relay to QUERY. That
/// wiring is SCP-RELAYRES-006. It is emphatically NOT because the node's own
/// loopback relay is unsuitable — it admits every public record through the
/// node's public-record store (`09-security-model.md` §9.10.12) and per
/// §3.10.2/§3.10.4 IS a DID-document QUERY source. Until
/// SCP-RELAYRES-006, the relay-client bind, lands, DID resolution here flows
/// through the DHT layer (and cache) alone.
fn build_shared_cache_key_resolver<D: scp_dht::DhtClient + 'static>(
    dht_client: Arc<D>,
    cache: Arc<DidCache>,
    handle: tokio::runtime::Handle,
) -> scp_core::context::governance::KeyResolver {
    let relay = Arc::new(scp_identity::resolver::NoOpRelayQuerier);
    let resolver = Arc::new(scp_identity::DualLayerResolver::without_healing(
        relay,
        dht_client,
        cache,
        Vec::new(),
    ));
    colocated_document_vm_key_resolver(resolver, handle)
}

/// The DHT-mode-independent inputs threaded from [`host_site_until`] into the
/// generic [`serve_hosted_site`] dispatch.
///
/// Bundled into a struct so the two DHT-mode call sites stay terse and the
/// generic function avoids a long positional argument list.
struct ServeHostedSite {
    /// The public listener, bound by [`host_site_until`] and served only after
    /// the initial deploy.
    listener: tokio::net::TcpListener,
    /// The listener's bound address.
    http_addr: SocketAddr,
    /// `http_addr.port()`.
    port: u16,
    plaintext: bool,
    skip_nat: bool,
    /// The caller-selected publish [`DhtMode`], threaded into
    /// [`build_host_site_node`] so `NodeConfig.dht` agrees with the concrete
    /// DID-method `D` that [`dispatch_hosted_site_by_dht_mode`] selected from the
    /// same value (never a re-derivation from `skip_nat`).
    dht_mode: DhtMode,
    projection_rate_limit: u32,
    refresh_interval: Duration,
    storage_dir: PathBuf,
    storage_key: Zeroizing<[u8; 32]>,
    /// The fence the blob and MLS stores open under, from
    /// [`HostSiteConfig::fence`].
    fence: ConnectionFence,
    node_storage: Arc<SqliteStorage>,
    custody: Arc<SqliteKeyCustody>,
    site_dir: Option<PathBuf>,
    on_ready: Option<Box<dyn FnOnce(HostSiteReady) + Send>>,
    /// [`HostSiteConfig::after_deployer_built`].
    #[cfg(test)]
    after_deployer_built: Option<AfterDeployerBuilt>,
}

/// Builds the node over the concrete `did_method`, deploys the site, opens the
/// restricted public surface, and serves until `shutdown` resolves.
///
/// Parameterized over the DID method `D` so both the production-pkarr and
/// in-memory DHT modes share this body (mirrors the binary's
/// `run_self_host_with`).
// A single linear build → deploy → serve orchestration; each step must be
// sequenced with its own error/teardown handling, so it reads as one flat body
// rather than fragmenting into helpers that would obscure the ordering.
#[allow(clippy::too_many_lines)]
async fn serve_hosted_site<DC, F>(
    common: ServeHostedSite,
    did_method: Arc<DidDht<DC, SystemClock>>,
    key_resolver: scp_core::context::governance::KeyResolver,
    shutdown: F,
) -> Result<(), HostSiteError>
where
    DC: DhtClient + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let ServeHostedSite {
        listener,
        http_addr,
        port,
        plaintext,
        skip_nat,
        dht_mode,
        projection_rate_limit,
        refresh_interval,
        storage_dir,
        storage_key,
        fence,
        node_storage,
        custody,
        site_dir,
        on_ready,
        #[cfg(test)]
        after_deployer_built,
    } = common;

    // -- Build the no-domain node (persistent blob storage + retained NAT mapper
    //    handles for clean teardown). On build failure the mappings are released
    //    best-effort before returning. --
    let (node, upnp_mapper, natpmp_mapper) = build_host_site_node(
        http_addr,
        &fence,
        &storage_dir,
        node_storage,
        Arc::clone(&custody),
        did_method,
        projection_rate_limit,
        skip_nat,
        dht_mode,
    )
    .await?;

    // The BEP44 sequence counter was bootstrapped inside the builder ahead of
    // the startup publish (SCP-RELAYRES-004): `build_host_site_node` →
    // `build_no_domain_inner` → `seed_from_startup_publish` reserves the
    // startup entries, then calls `initialize_sequence_for_mode`, then
    // publishes, so the node above already published at the
    // correct next sequence. No post-build seq step here.
    let node_did = node.identity().did().to_owned();

    // -- Self-DID republishing needs no wiring here. `build_no_domain_inner`
    //    started the cycle inside the builder above, over the DHT client this
    //    node's own `DidMethod` publishes through, seeded from the node's
    //    published-record slot (see `crate::republish`). `node.shutdown()`, at
    //    the end of `run_refresh_and_serve_until_shutdown`, stops it; dropping
    //    the node without shutting it down hits the cycle's `Drop` backstop. --

    let context_id = self_host_context_id(&node_did);

    // -- Load the site assets once. The embedded default injects the node DID. --
    let assets = match load_self_host_assets(site_dir.as_ref(), &node_did).await {
        Ok(a) => Arc::new(a),
        Err(e) => {
            release_self_host_mappings(upnp_mapper, natpmp_mapper, port).await;
            return Err(HostSiteError::LoadAssets(e));
        }
    };
    let asset_count = assets.len();

    // -- Build the deployer ONCE (one supervisor/group/key, reused for the
    //    initial deploy and every refresh). The co-located participant carries
    //    the REAL document-derived governance resolver (ADR-053 / spec §10.17). --
    let mls_store = match open_sqlite(&fence, &storage_dir.join("mls"), &storage_key).await {
        Ok(store) => Arc::new(store),
        Err(e) => {
            release_self_host_mappings(upnp_mapper, natpmp_mapper, port).await;
            return Err(e);
        }
    };
    let deployer = match build_host_site_deployer(
        node.as_ref(),
        &custody,
        mls_store,
        &node_did,
        &context_id,
        key_resolver,
    )
    .await
    {
        Ok((d, mls_store)) => (Arc::new(d), mls_store),
        Err(e) => {
            release_self_host_mappings(upnp_mapper, natpmp_mapper, port).await;
            return Err(e);
        }
    };
    let (deployer, mls_store) = deployer;
    #[cfg(test)]
    if let Some(hook) = after_deployer_built {
        hook(&deployer.supervisor, &mls_store);
    }

    // -- Initial deploy BEFORE the bound public listener serves. --
    if let Err(e) = deployer
        .deploy(node.as_ref(), &mint_deploy_id(), &custody, &assets)
        .await
    {
        release_self_host_mappings(upnp_mapper, natpmp_mapper, port).await;
        return Err(
            retire_deployer_after_failure(&deployer, &mls_store, HostSiteError::Deploy(e)).await,
        );
    }
    tracing::info!(committed = asset_count, "self-host site deployed");

    // -- Mount the single deployed site at the ORIGIN ROOT so a browser loading
    //    index.html resolves its root-absolute `/style.css` etc. --
    let default_routing_id = projection::compute_routing_id(&context_id);
    node.set_default_site_routing_id(default_routing_id);

    // -- Notify the caller the site is ready (binary prints the live URL). --
    if let Some(cb) = on_ready {
        cb(HostSiteReady {
            context_id: context_id.clone(),
            node_did: node_did.clone(),
            port,
            asset_count,
            plaintext,
            routing_id_hex: routing_id_hex(&context_id),
        });
    }

    // -- Build the TLS config and open the RESTRICTED public surface in the
    //    background. On either failure the retained NAT mappings are released
    //    best-effort before returning. --
    if let Err(e) = open_self_host_public_surface(
        node.as_ref(),
        listener,
        http_addr,
        plaintext,
        port,
        &upnp_mapper,
        &natpmp_mapper,
    )
    .await
    {
        return Err(retire_deployer_after_failure(&deployer, &mls_store, e).await);
    }

    // -- Run the refresh + NAT-renewal loops, await shutdown, and tear down. --
    run_refresh_and_serve_until_shutdown(RefreshAndServe {
        deployer: Arc::clone(&deployer),
        node,
        custody,
        assets,
        refresh_interval,
        port,
        upnp_mapper,
        natpmp_mapper,
        shutdown,
    })
    .await;

    // The refresh loop has exited, so the deployer's Supervisor is the last
    // writer to the MLS store: drain it, then close the store.
    retire_deployer(&deployer, &mls_store).await?;
    tracing::info!("host_site stopped");
    Ok(())
}

/// Drains the deployer's Supervisor, then closes the MLS store its
/// `DurableProviders` wrap (ADR-049 Decision 16: drain before close).
///
/// # Errors
///
/// [`HostSiteError::Drain`] when the Supervisor does not drain within
/// [`SELF_HOST_DRAIN_DEADLINE`], and [`HostSiteError::StorageClose`] when the
/// store refuses to close; in both cases the store keeps its connection and
/// advisory lock.
async fn retire_deployer(
    deployer: &SelfHostDeployer,
    mls_store: &SqliteStorage,
) -> Result<(), HostSiteError> {
    deployer.shutdown().await.map_err(HostSiteError::Drain)?;
    mls_store.close().map_err(|e| {
        HostSiteError::StorageClose(format!("failed to close MLS SQLite storage: {e}"))
    })
}

/// [`retire_deployer`] on a path failing with `cause`. Returns `cause` when
/// the teardown succeeds, and the teardown error carrying `cause` when it
/// fails (see [`teardown_outcome`]).
async fn retire_deployer_after_failure(
    deployer: &SelfHostDeployer,
    mls_store: &SqliteStorage,
    cause: HostSiteError,
) -> HostSiteError {
    teardown_outcome(retire_deployer(deployer, mls_store).await, cause)
}

/// Picks the error a failing path returns after it settles the MLS store.
/// A successful teardown returns `cause`. A teardown that left the store
/// open returns its own error with `cause` attached: a drain timeout or
/// failure as [`HostSiteError::Drain`] carrying `cause` in
/// [`SelfHostError::DrainTimedOut`] or [`SelfHostError::DrainFailed`], and a
/// refused close as [`HostSiteError::StorageClose`] naming `cause`.
fn teardown_outcome(teardown: Result<(), HostSiteError>, cause: HostSiteError) -> HostSiteError {
    match teardown {
        Ok(()) => cause,
        Err(HostSiteError::Drain(SelfHostError::DrainTimedOut {
            deadline,
            cause: None,
        })) => HostSiteError::Drain(SelfHostError::DrainTimedOut {
            deadline,
            cause: Some(cause.to_string()),
        }),
        Err(HostSiteError::Drain(SelfHostError::DrainFailed {
            failure,
            cause: None,
        })) => HostSiteError::Drain(SelfHostError::DrainFailed {
            failure,
            cause: Some(cause.to_string()),
        }),
        Err(HostSiteError::StorageClose(close)) => {
            HostSiteError::StorageClose(format!("{close} (closing after: {cause})"))
        }
        Err(other) => other,
    }
}

/// Builds the self-signed multi-SAN TLS config (unless `plaintext`) and opens the
/// restricted public self-host surface in the background.
///
/// On either the TLS-config or serve failure the retained NAT mappings are
/// released best-effort (via a clone of the handles; the caller keeps ownership
/// for the renewal loop on success) before the error is returned.
async fn open_self_host_public_surface<S>(
    node: &ApplicationNode<S>,
    listener: tokio::net::TcpListener,
    http_addr: SocketAddr,
    plaintext: bool,
    port: u16,
    upnp_mapper: &OptionalPortMapper,
    natpmp_mapper: &OptionalPortMapper,
) -> Result<(), HostSiteError>
where
    S: scp_platform::EncryptedStorage + 'static,
{
    let tls_config = match build_self_host_tls_config(&node.relay_url(), http_addr.ip(), plaintext)
    {
        Ok(c) => c,
        Err(e) => {
            release_self_host_mappings(upnp_mapper.clone(), natpmp_mapper.clone(), port).await;
            return Err(e);
        }
    };

    if let Err(e) = node.serve_self_host_on_listener(listener, tls_config).await {
        release_self_host_mappings(upnp_mapper.clone(), natpmp_mapper.clone(), port).await;
        return Err(HostSiteError::Serve(e.to_string()));
    }

    Ok(())
}

/// Inputs to [`run_refresh_and_serve_until_shutdown`]. Bundled into a struct so
/// the call site stays terse and the function avoids a long argument list.
struct RefreshAndServe<S: scp_platform::EncryptedStorage, F> {
    deployer: Arc<SelfHostDeployer>,
    node: Arc<ApplicationNode<S>>,
    custody: Arc<SqliteKeyCustody>,
    assets: Arc<Vec<Asset>>,
    refresh_interval: Duration,
    port: u16,
    upnp_mapper: OptionalPortMapper,
    natpmp_mapper: OptionalPortMapper,
    shutdown: F,
}

/// Spawns the periodic refresh loop and the NAT-mapping renewal loop, serves
/// until `shutdown` resolves, then tears everything down in the order that
/// avoids a spurious deploy-failure ERROR and a renewal/removal race.
async fn run_refresh_and_serve_until_shutdown<S, F>(args: RefreshAndServe<S, F>)
where
    S: scp_platform::EncryptedStorage + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let RefreshAndServe {
        deployer,
        node,
        custody,
        assets,
        refresh_interval,
        port,
        upnp_mapper,
        natpmp_mapper,
        shutdown,
    } = args;

    // -- Periodic re-deploy to beat the blob TTL. The loop owns its own
    //    cancellation token so it can drain BEFORE `node.shutdown()`. --
    let refresh_cancel = tokio_util::sync::CancellationToken::new();
    let refresh = spawn_site_refresh_loop(
        deployer,
        Arc::clone(&node),
        custody,
        assets,
        refresh_interval,
        refresh_cancel.clone(),
    );

    // -- Renew the NAT port-mapping lease at 50% TTL. The mapper handles only
    //    exist under the `upnp` feature; otherwise this is a harmless no-op. --
    let renewal_cancel = tokio_util::sync::CancellationToken::new();
    let renewal_mappers: Vec<Arc<dyn scp_transport::nat::PortMapper>> =
        [&upnp_mapper, &natpmp_mapper]
            .into_iter()
            .filter_map(|m| m.as_ref().map(Arc::clone))
            .collect();
    let renewal =
        crate::spawn_self_host_mapping_renewal(renewal_mappers, port, renewal_cancel.clone());

    // -- Serve until the injected shutdown future resolves. --
    shutdown.await;
    tracing::warn!("shutdown signal received — stopping self-host site refresh and listener");

    // Teardown ordering (mirrors the binary):
    //  1. Cancel + AWAIT the refresh loop first so any in-flight deploy drains
    //     before the node is torn down (prevents a spurious deploy-failure ERROR).
    //  2. `node.shutdown()` cancels the node's token.
    //  3. Cancel + AWAIT renewal BEFORE releasing mappings so renewal can never
    //     re-issue a mapping concurrently with its removal.
    refresh_cancel.cancel();
    let _ = refresh.await;
    node.shutdown();
    renewal_cancel.cancel();
    let _ = renewal.await;
    release_self_host_mappings(upnp_mapper, natpmp_mapper, port).await;
}

// ---------------------------------------------------------------------------
// Storage path / key resolution (shared with main.rs full-node paths)
// ---------------------------------------------------------------------------

/// Resolves the storage directory path from an explicit path, env var, or XDG
/// default.
///
/// Priority: `cli_path` > `$XDG_DATA_HOME/scp/node` > `$HOME/.local/share/scp/node`.
/// (The `SCP_STORAGE_PATH` env var is resolved by the binary into `cli_path`.)
///
/// An unset `XDG_DATA_HOME` falls through to `HOME`. A set but empty or
/// relative `XDG_DATA_HOME`, and an unset, empty or relative `HOME` that the
/// lookup reaches, are each an error rather than a default: an empty or
/// relative base resolves against the working directory, so a node started
/// from two working directories would open two storage directories and two
/// identities. (The XDG Base Directory Specification tells a reader to ignore
/// an empty or relative `XDG_DATA_HOME`; this resolver refuses it instead, so
/// an operator who set it learns the value was not used.)
///
/// An explicit path is used as given, and may be relative (the deployment
/// guide's recipes pass `./data`). An empty explicit path, such as a set but
/// empty `SCP_STORAGE_PATH`, is refused: it names no directory, and the
/// filesystem calls downstream would resolve it to the working directory.
///
/// # Errors
///
/// Returns [`HostSiteError::StorageLocation`] carrying
/// [`StorageLocationError::ExplicitPathEmpty`] for an empty explicit path, or,
/// when no explicit path is given and the environment yields no absolute base,
/// the [`StorageLocationError`] that names the variable at fault.
pub fn resolve_storage_path(cli_path: Option<&PathBuf>) -> Result<PathBuf, HostSiteError> {
    if let Some(path) = cli_path {
        if path.as_os_str().is_empty() {
            return Err(HostSiteError::StorageLocation(
                StorageLocationError::ExplicitPathEmpty,
            ));
        }
        return Ok(path.clone());
    }
    default_storage_path(
        std::env::var_os("XDG_DATA_HOME").as_deref(),
        std::env::var_os("HOME").as_deref(),
    )
    .map_err(HostSiteError::StorageLocation)
}

/// Why no storage location could be resolved: an empty explicit path, or an
/// environment that yields no absolute default.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageLocationError {
    /// The explicit storage path (`--storage-path`, `SCP_STORAGE_PATH`, or
    /// `HostSiteConfig::storage_path`) is empty.
    #[error(
        "the explicit storage path is empty (is SCP_STORAGE_PATH set to an empty \
         value?); pass a directory, or unset SCP_STORAGE_PATH to use the default"
    )]
    ExplicitPathEmpty,
    /// `XDG_DATA_HOME` is set to an empty value.
    #[error(
        "XDG_DATA_HOME is set but empty; set it to an absolute directory, unset it, \
         or pass an explicit storage path"
    )]
    XdgDataHomeEmpty,
    /// `XDG_DATA_HOME` names a relative path.
    #[error(
        "XDG_DATA_HOME is {:?}, a relative path that resolves against the working \
         directory; set it to an absolute directory, unset it, or pass an explicit \
         storage path", .value.display().to_string()
    )]
    XdgDataHomeNotAbsolute {
        /// The value `XDG_DATA_HOME` carried.
        value: PathBuf,
    },
    /// `XDG_DATA_HOME` is unset and `HOME` is unset or empty.
    #[error(
        "HOME is unset or empty and XDG_DATA_HOME is unset; set HOME or XDG_DATA_HOME \
         to an absolute directory, or pass an explicit storage path"
    )]
    HomeUnset,
    /// `XDG_DATA_HOME` is unset and `HOME` names a relative path.
    #[error(
        "HOME is {:?}, a relative path that resolves against the working directory, \
         and XDG_DATA_HOME is unset; set HOME or XDG_DATA_HOME to an absolute \
         directory, or pass an explicit storage path", .value.display().to_string()
    )]
    HomeNotAbsolute {
        /// The value `HOME` carried.
        value: PathBuf,
    },
}

/// [`resolve_storage_path`] without an explicit path, over explicit
/// `XDG_DATA_HOME` and `HOME` values, so a test covers every case without
/// mutating the process environment.
fn default_storage_path(
    xdg_data_home: Option<&std::ffi::OsStr>,
    home: Option<&std::ffi::OsStr>,
) -> Result<PathBuf, StorageLocationError> {
    // XDG Base Directory Specification: $XDG_DATA_HOME or $HOME/.local/share.
    let data_home = if let Some(xdg) = xdg_data_home {
        if xdg.is_empty() {
            return Err(StorageLocationError::XdgDataHomeEmpty);
        }
        let xdg = Path::new(xdg);
        if !xdg.is_absolute() {
            return Err(StorageLocationError::XdgDataHomeNotAbsolute {
                value: xdg.to_path_buf(),
            });
        }
        xdg.to_path_buf()
    } else {
        let home = home
            .filter(|home| !home.is_empty())
            .map(Path::new)
            .ok_or(StorageLocationError::HomeUnset)?;
        if !home.is_absolute() {
            return Err(StorageLocationError::HomeNotAbsolute {
                value: home.to_path_buf(),
            });
        }
        home.join(".local").join("share")
    };
    Ok(data_home.join("scp").join("node"))
}

/// Runs `work` on tokio's blocking pool and returns its result.
///
/// Every file and database operation on the self-host start path runs
/// through this function: a directory creation, a key-file read or write, a
/// `SQLCipher` open with its schema statements, or a site directory read.
/// Run inline in an async function, that work stalls the tokio worker thread
/// and every task scheduled on it, for a time that grows with the disk's
/// latency and, for a site directory, with the site's size. Dropping the
/// returned future leaves `work` running to completion, and its result is
/// then dropped.
///
/// `lost` builds the error returned when the blocking task panicked or the
/// runtime shut down under it.
async fn on_blocking_pool<T, F>(
    work: F,
    lost: impl FnOnce(String) -> HostSiteError,
) -> Result<T, HostSiteError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, HostSiteError> + Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| lost(format!("the blocking task failed: {e}")))?
}

/// Validates that the storage directory can be created and is writable.
///
/// The check runs on tokio's blocking pool.
///
/// # Errors
///
/// Returns [`HostSiteError::StoragePath`] if the directory cannot be created or
/// is not writable.
pub async fn validate_storage_path(dir: &Path) -> Result<(), HostSiteError> {
    let dir = dir.to_path_buf();
    on_blocking_pool(
        move || validate_storage_path_blocking(&dir),
        HostSiteError::StoragePath,
    )
    .await
}

/// The body of [`validate_storage_path`], which blocks.
fn validate_storage_path_blocking(dir: &Path) -> Result<(), HostSiteError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        HostSiteError::StoragePath(format!(
            "cannot create storage directory '{}': {e}",
            dir.display()
        ))
    })?;
    // Verify writability with a probe file.
    let probe = dir.join(".scp-write-probe");
    std::fs::write(&probe, b"probe").map_err(|e| {
        HostSiteError::StoragePath(format!(
            "storage directory '{}' is not writable: {e}",
            dir.display()
        ))
    })?;
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Resolves or generates the `SQLCipher` encryption key.
///
/// Reads from `SCP_STORAGE_KEY` (hex-encoded 32 bytes). If unset, generates a
/// random key and writes it to `{storage_dir}/.key` (mode 0600 on Unix); on
/// subsequent runs reads it back. All intermediate buffers are
/// [`Zeroizing`](zeroize::Zeroizing). The key-file work runs on tokio's
/// blocking pool.
///
/// Without the env var, the key comes from [`resolve_storage_key_file`].
///
/// # Errors
///
/// Returns [`HostSiteError::StorageKey`] if the env key is invalid, the key file
/// has the wrong length, or the file cannot be read/created/written.
pub async fn resolve_storage_key(storage_dir: &Path) -> Result<Zeroizing<[u8; 32]>, HostSiteError> {
    let env_key = std::env::var("SCP_STORAGE_KEY").ok().map(Zeroizing::new);
    resolve_storage_key_from(storage_dir, env_key).await
}

/// [`resolve_storage_key`] with the `SCP_STORAGE_KEY` value passed in, so a
/// test does not read the ambient environment.
async fn resolve_storage_key_from(
    storage_dir: &Path,
    env_key: Option<Zeroizing<String>>,
) -> Result<Zeroizing<[u8; 32]>, HostSiteError> {
    let storage_dir = storage_dir.to_path_buf();
    on_blocking_pool(
        move || resolve_storage_key_blocking(&storage_dir, env_key.as_deref().map(String::as_str)),
        HostSiteError::StorageKey,
    )
    .await
}

/// Reads the `SQLCipher` key stored in `{storage_dir}/.key`, or generates a
/// random one and stores it there (mode 0600 on Unix). The work runs on
/// tokio's blocking pool.
///
/// A generated key reaches `.key` through
/// [`scp_platform::durable_file::create`], which publishes a synced temporary
/// file under the final name without replacing a file already there, then
/// syncs the directory. So the key is durable before any database is written
/// under it, and a crash leaves either no `.key` or the whole key, never an
/// empty or partial file that would strand the databases. When another
/// process published `.key` first, its key is read back and returned. Every
/// call first removes any temporary copy of the key that a crashed write left
/// in `storage_dir`.
///
/// # Errors
///
/// Returns [`HostSiteError::StorageKey`] if the key file has the wrong length
/// or cannot be read, created or written.
pub async fn resolve_storage_key_file(
    storage_dir: &Path,
) -> Result<Zeroizing<[u8; 32]>, HostSiteError> {
    resolve_storage_key_from(storage_dir, None).await
}

/// The body of [`resolve_storage_key`], which blocks on the key file.
fn resolve_storage_key_blocking(
    storage_dir: &Path,
    env_key: Option<&str>,
) -> Result<Zeroizing<[u8; 32]>, HostSiteError> {
    // Env var first.
    if let Some(hex_key) = env_key {
        let bytes = Zeroizing::new(hex::decode(hex_key).map_err(|e| {
            HostSiteError::StorageKey(format!("SCP_STORAGE_KEY is not valid hex: {e}"))
        })?);
        if bytes.len() != 32 {
            return Err(HostSiteError::StorageKey(format!(
                "SCP_STORAGE_KEY must be 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            )));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&bytes);
        return Ok(key);
    }

    // Existing key file, after removing any copy of a key a crashed write left.
    let key_file = storage_dir.join(".key");
    scp_platform::durable_file::remove_stale_temporaries(&key_file);
    if key_file.exists() {
        return read_storage_key_file(&key_file);
    }

    // Generate a new key and publish it durably before any store uses it.
    std::fs::create_dir_all(storage_dir).map_err(|e| {
        HostSiteError::StorageKey(format!("failed to create storage directory: {e}"))
    })?;
    let mut key = Zeroizing::new([0u8; 32]);
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *key);
    match scp_platform::durable_file::create(&key_file, &*key)
        .map_err(|e| HostSiteError::StorageKey(format!("key file: {e}")))?
    {
        scp_platform::durable_file::Created::Written => Ok(key),
        scp_platform::durable_file::Created::AlreadyPresent => read_storage_key_file(&key_file),
    }
}

/// Reads a 32-byte storage key from `key_file`.
fn read_storage_key_file(key_file: &Path) -> Result<Zeroizing<[u8; 32]>, HostSiteError> {
    let data = Zeroizing::new(std::fs::read(key_file).map_err(|e| {
        HostSiteError::StorageKey(format!(
            "failed to read key file {}: {e}",
            key_file.display()
        ))
    })?);
    if data.len() != 32 {
        return Err(HostSiteError::StorageKey(format!(
            "key file {} has invalid length {} (expected 32)",
            key_file.display(),
            data.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&data);
    Ok(key)
}

/// Opens an encrypted `SQLite` database, returning a
/// [`HostSiteError::StorageOpen`] on failure.
///
/// The open runs on tokio's blocking pool, under `fence` (spec §17.6,
/// Connections at Process Exit).
///
/// # Errors
///
/// Returns [`HostSiteError::StorageOpen`] if the database cannot be opened.
pub async fn open_sqlite(
    fence: &ConnectionFence,
    dir: &Path,
    key: &Zeroizing<[u8; 32]>,
) -> Result<SqliteStorage, HostSiteError> {
    let fence = fence.clone();
    let dir = dir.to_path_buf();
    let lost_dir = dir.clone();
    let key = key.clone();
    on_blocking_pool(
        move || {
            SqliteStorage::new(&fence, &dir, &key)
                .map_err(|error| HostSiteError::StorageOpen { dir, error })
        },
        move |message| HostSiteError::StorageOpen {
            dir: lost_dir,
            error: PlatformError::StorageError(message),
        },
    )
    .await
}

// ---------------------------------------------------------------------------
// Storage-backed SequenceStore (shared)
// ---------------------------------------------------------------------------

/// [`SequenceStore`] backed by a [`Storage`] implementation.
///
/// Persists BEP44 sequence numbers to the same storage backend as the rest of
/// the node state. Key format: `bep44/seq/{did}`.
pub struct StorageSequenceStore<S: Storage> {
    storage: Arc<S>,
}

impl<S: Storage> StorageSequenceStore<S> {
    /// Wraps `storage` as a BEP44 sequence store.
    #[must_use]
    pub const fn new(storage: Arc<S>) -> Self {
        Self { storage }
    }
}

impl<S: Storage + 'static> SequenceStore for StorageSequenceStore<S> {
    fn load(
        &self,
        did: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, IdentityError>> + Send + '_>> {
        let key = format!("bep44/seq/{did}");
        Box::pin(async move {
            let data = self
                .storage
                .retrieve(&key)
                .await
                .map_err(IdentityError::Platform)?;
            match data {
                Some(bytes) if bytes.len() == 8 => {
                    let mut buf = [0u8; 8];
                    buf.copy_from_slice(&bytes);
                    Ok(Some(u64::from_le_bytes(buf)))
                }
                Some(bytes) => {
                    tracing::warn!(
                        key = %key,
                        len = bytes.len(),
                        "BEP44 sequence data has unexpected length (expected 8), treating as absent"
                    );
                    Ok(None)
                }
                None => Ok(None),
            }
        })
    }

    fn store(
        &self,
        did: &str,
        seq: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), IdentityError>> + Send + '_>> {
        let key = format!("bep44/seq/{did}");
        let bytes = seq.to_le_bytes();
        Box::pin(async move {
            self.storage
                .store(&key, &bytes)
                .await
                .map_err(IdentityError::Platform)
        })
    }
}

// ---------------------------------------------------------------------------
// DID method construction (shared)
// ---------------------------------------------------------------------------

/// Builds the **test-harness-only** in-memory DID method (`DhtMode::Memory`).
///
/// The returned method signs with `custody` and persists its BEP44 sequence in
/// `sequence_store`, but its [`InMemoryDhtClient`] is a §17.17.3 resolve
/// nullifier — a publish reaches no peer and a resolve sees no peer's writes.
/// Compiled only under `feature = "testing"` (ADR-062 §Decision 1, D-B); shipped
/// nodes use [`build_disabled_did_method`] (no-publish) or
/// [`build_production_did_method`] (real Pkarr).
#[cfg(any(test, feature = "testing"))]
#[must_use]
pub fn build_memory_did_method(
    custody: Arc<SqliteKeyCustody>,
    cache: Arc<DidCache>,
    sequence_store: Arc<dyn SequenceStore>,
) -> Arc<DidDht<InMemoryDhtClient, SystemClock>> {
    let dht_client = Arc::new(InMemoryDhtClient::new());
    let sign_fn = DidDht::<InMemoryDhtClient, SystemClock>::make_sign_fn(custody);
    Arc::new(DidDht::with_client_signer_and_store(
        dht_client,
        cache,
        sign_fn,
        sequence_store,
    ))
}

/// Builds the DHT-layer-off DID method (`DhtMode::Disabled` — the shipped
/// no-publish value).
///
/// The DHT arm is a [`DisabledDhtClient`]: publish fails closed (no address is
/// disclosed) and resolve contributes an honest `Ok(None)` — never a fabricated
/// or in-memory answer (ADR-062 §Decision 1, A2). The method shares the node's
/// [`DidCache`] with the co-located resolver but carries no signer (it never
/// publishes). The [`DualLayerResolver`](scp_identity::DualLayerResolver)
/// composes the relay layer around the off DHT arm, but the relay layer
/// `host_site` wires is a
/// [`NoOpRelayQuerier`](scp_identity::resolver::NoOpRelayQuerier) that also
/// answers `Ok(None)` until SCP-RELAYRES-006, so resolution answers from the
/// cache alone.
#[must_use]
pub fn build_disabled_did_method(
    cache: Arc<DidCache>,
) -> Arc<DidDht<DisabledDhtClient, SystemClock>> {
    Arc::new(DidDht::with_client_and_cache(
        Arc::new(DisabledDhtClient),
        cache,
    ))
}

/// Builds the production pkarr DID method (publishes DID docs to the DHT).
///
/// The returned method signs with `custody`, persists its BEP44 sequence in
/// `sequence_store`, and publishes via a [`PkarrDhtClient`] built over the
/// Mainline DHT plus any `dht_gateways`.
///
/// # Errors
///
/// Returns [`HostSiteError::DidMethod`] if the pkarr client cannot be built.
pub fn build_production_did_method(
    custody: Arc<SqliteKeyCustody>,
    cache: Arc<DidCache>,
    sequence_store: Arc<dyn SequenceStore>,
    dht_gateways: &[String],
) -> Result<Arc<DidDht<PkarrDhtClient, SystemClock>>, HostSiteError> {
    let dht_client = build_pkarr_client(dht_gateways)?;
    let sign_fn = DidDht::<PkarrDhtClient, SystemClock>::make_sign_fn(custody);
    Ok(Arc::new(DidDht::with_client_signer_and_store(
        dht_client,
        cache,
        sign_fn,
        sequence_store,
    )))
}

/// Builds a [`PkarrDhtClient`] over the Mainline DHT plus the supplied HTTP
/// gateway URLs (empty for Mainline-only).
///
/// # Errors
///
/// Returns [`HostSiteError::DidMethod`] if the client cannot be built.
pub fn build_pkarr_client(dht_gateways: &[String]) -> Result<Arc<PkarrDhtClient>, HostSiteError> {
    let mut dht_builder = PkarrDhtClient::builder();
    for gateway in dht_gateways {
        let gateway = gateway.trim();
        if !gateway.is_empty() {
            // The ONE shared gateway-URL validation contract
            // (`scp_dht::validate_gateway_url`), identical to the FFI-bridge
            // `ClientDhtConfig::into_client` — both fail closed on the same rule
            // (previously this path accepted any non-empty string, diverging from
            // the bridge which rejects malformed URLs).
            scp_dht::validate_gateway_url(gateway).map_err(|e| {
                HostSiteError::DidMethod(format!(
                    "invalid DHT gateway URL {:?}: {}",
                    e.url, e.reason
                ))
            })?;
            tracing::info!(gateway = %gateway, "adding DHT HTTP gateway");
            dht_builder = dht_builder.gateway_url(gateway);
        }
    }
    dht_builder
        .build()
        .map(Arc::new)
        .map_err(|e| HostSiteError::DidMethod(format!("failed to create PkarrDhtClient: {e}")))
}

// ---------------------------------------------------------------------------
// Self-host context id
// ---------------------------------------------------------------------------

/// Derives a deterministic, hex-encoded broadcast context id for the
/// self-hosted site from the node's DID (`SHA-256(did)`, 64 hex chars).
///
/// `register_broadcast_context` requires 1-64 lowercase hex characters. The id
/// is stable across restarts for a given identity, so the site's routing id
/// (and URL) is stable.
#[must_use]
pub fn self_host_context_id(node_did: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(node_did.as_bytes()))
}

// ---------------------------------------------------------------------------
// Asset loading
// ---------------------------------------------------------------------------

/// Loads the site assets to publish.
///
/// When `site_dir` is `Some`, every file under it is read recursively and
/// mapped to a site-absolute path (`<rel>` -> `/<rel>`), with content type
/// inferred from the extension. An `index.html` at the directory root is
/// required. User-supplied files are served verbatim (no DID injection).
///
/// When `site_dir` is `None`, the embedded default site is used and the node
/// DID is injected into `index.html`.
///
/// # Errors
///
/// Returns an error message if the directory is empty, lacks an `index.html` at
/// its root, or cannot be read.
pub async fn load_self_host_assets(
    site_dir: Option<&PathBuf>,
    node_did: &str,
) -> Result<Vec<Asset>, String> {
    match site_dir {
        None => Ok(embedded_assets(Some(node_did))),
        // The read takes time in proportion to the site's size, so it runs on
        // tokio's blocking pool.
        Some(dir) => {
            let dir = dir.clone();
            tokio::task::spawn_blocking(move || read_site_dir(&dir))
                .await
                .map_err(|e| format!("the task reading the site directory failed: {e}"))?
        }
    }
}

/// Reads every file under `dir` into an [`Asset`], sorted by path, and checks
/// that the directory holds at least one file and an `index.html` at its root.
fn read_site_dir(dir: &Path) -> Result<Vec<Asset>, String> {
    let mut assets = Vec::new();
    read_site_dir_recursive(dir, dir, &mut assets)?;
    if assets.is_empty() {
        return Err(format!(
            "site directory '{}' contains no files",
            dir.display()
        ));
    }
    if !assets.iter().any(|a| a.path == "/index.html") {
        return Err(format!(
            "site directory '{}' must contain an index.html at its root",
            dir.display()
        ));
    }
    assets.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(assets)
}

/// Recursively reads every file under `dir`, mapping each to an [`Asset`] whose
/// path is site-absolute relative to `root`.
fn read_site_dir_recursive(root: &Path, dir: &Path, out: &mut Vec<Asset>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read directory '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("failed to read entry in '{}': {e}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|e| format!("failed to stat '{}': {e}", path.display()))?;
        if file_type.is_dir() {
            read_site_dir_recursive(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("path '{}' is not under site root: {e}", path.display()))?;
            let rel_str = rel
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 path: '{}'", rel.display()))?;
            let site_path = format!("/{}", rel_str.replace('\\', "/"));
            let body = std::fs::read(&path)
                .map_err(|e| format!("failed to read file '{}': {e}", path.display()))?;
            let content_type = content_type_for(&site_path).to_owned();
            out.push(Asset {
                path: site_path,
                content_type,
                body,
            });
        }
        // Symlinks and other special files are skipped intentionally.
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Node + deployer construction
// ---------------------------------------------------------------------------

/// Derives the [`NatSlot`] (plus retained port-mapper handles for teardown) for a
/// hosted-site node from `skip_nat` and the build features.
///
/// A `skip_nat` host (or any non-`upnp` build) uses [`NatSlot::Auto`] and
/// constructs no mappers. Otherwise the `upnp` build wires a
/// [`DefaultNatStrategy`](crate::DefaultNatStrategy) with `UPnP` + NAT-PMP mappers
/// and KEEPS the handles so teardown can release them (`NatSlot::Auto` would lose
/// them). Split out of [`build_host_site_node`] as a readability seam so the NAT
/// derivation does not inflate the builder body. `HostSiteConfig` has no `nat`
/// field, so there is no config-level NAT injection point (unlike
/// `NodeConfig.nat`) — see #2162 to add one for parity + hermetic host-site tests.
fn derive_host_site_nat_slot(
    #[cfg_attr(not(feature = "upnp"), allow(unused_variables))] skip_nat: bool,
) -> (NatSlot, OptionalPortMapper, OptionalPortMapper) {
    #[cfg(feature = "upnp")]
    {
        if skip_nat {
            (NatSlot::Auto, None, None)
        } else {
            let upnp: Arc<dyn scp_transport::nat::PortMapper> =
                Arc::new(scp_transport::nat::UpnpPortMapper::new());
            let natpmp: Arc<dyn scp_transport::nat::PortMapper> =
                Arc::new(scp_transport::nat::NatPmpPortMapper::new());
            let strategy = crate::DefaultNatStrategy::new(None, None)
                .with_port_mapper(Arc::clone(&upnp))
                .with_fallback_mapper(Arc::clone(&natpmp));
            (
                NatSlot::Custom(Arc::new(strategy) as Arc<dyn crate::NatStrategy>),
                Some(upnp),
                Some(natpmp),
            )
        }
    }
    #[cfg(not(feature = "upnp"))]
    {
        (NatSlot::Auto, None, None)
    }
}

/// Builds the no-domain self-host [`ApplicationNode`] over persistent storage,
/// returning it behind an `Arc` alongside the retained NAT port-mapper handles.
///
/// Mirrors the binary's `build_self_host_node` but returns a [`HostSiteError`]
/// (releasing any established mappings best-effort) instead of exiting.
// Node builder internal: all parameters are required for server construction
// (the `dht_mode` was threaded in per ADR-062 Slice 1 R2-1 so the publish policy
// agrees with the selected DID-method client `D`).
#[allow(clippy::too_many_arguments)]
async fn build_host_site_node<D: scp_identity::DidMethod + 'static>(
    http_addr: SocketAddr,
    fence: &ConnectionFence,
    storage_dir: &Path,
    node_storage: Arc<SqliteStorage>,
    custody: Arc<SqliteKeyCustody>,
    did_method: Arc<D>,
    projection_rate_limit: u32,
    skip_nat: bool,
    dht_mode: DhtMode,
) -> Result<
    (
        Arc<ApplicationNode<Arc<SqliteStorage>>>,
        OptionalPortMapper,
        OptionalPortMapper,
    ),
    HostSiteError,
> {
    let blob_db = storage_dir.join("blobs");
    let blob_storage = scp_transport::native::storage::BlobStorageBackend::sqlite(fence, &blob_db)
        .await
        .map_err(|e| {
            HostSiteError::BlobStorage(format!(
                "failed to open persistent SQLite blob storage at '{}': {e}",
                blob_db.display()
            ))
        })?;

    // -- Reach from `skip_nat`: a `skip_nat` host reaches only locally, otherwise
    //    it NAT-traverses a routable address. --
    let reach = if skip_nat {
        Reach::Local
    } else {
        Reach::NatTraversal
    };

    // -- Publish `DhtMode` is the caller's selected `dht_mode` — the SAME value
    //    that selected the concrete DID-method `D` in
    //    `dispatch_hosted_site_by_dht_mode`. It is NOT re-derived from `skip_nat`.
    //    Re-deriving (`skip_nat ? Disabled : Production`) discarded `config.dht`,
    //    so a documented-valid `{reach: NatTraversal, dht: Disabled}` site
    //    selected `DisabledDhtClient` (via the dispatch) yet set
    //    `NodeConfig.dht = Production`, making `publish_did_document_for_mode`
    //    call `DisabledDhtClient::publish()` → `Err(DhtError::Disabled)` and fail
    //    `Node::start` on a legitimate non-publishing config. Threading the real
    //    `dht_mode` keeps the selected client `D` and the publish policy in
    //    agreement on every path (a Pkarr `D` with `dht: Disabled` never
    //    publishes; a `Disabled` `D` never sees a `Production` publish request). --
    let dht = dht_mode;

    // -- NAT slot with RETAINED mapper handles for clean teardown, derived from
    //    `skip_nat`/features by `derive_host_site_nat_slot`. `HostSiteConfig` has
    //    no `nat` field, so (unlike `NodeConfig.nat`) there is no injection seam
    //    here — see #2162 to add `nat: NatSlot` for parity + hermetic tests. --
    let (nat, upnp_mapper, natpmp_mapper) = derive_host_site_nat_slot(skip_nat);

    // `IdentitySource::Persisted` gives the self-host node a STABLE DID across
    // restarts: it creates+persists the identity on first boot and reloads it
    // thereafter from the root `node_storage`. `tls` defaults to
    // `TlsMode::SelfSigned`, a no-op on a no-domain reach.
    let config = NodeConfig {
        dht,
        nat,
        http_bind_addr: Some(http_addr),
        projection_rate_limit: Some(projection_rate_limit),
        // The self-host binary's operator-chosen backend: a durable, persistent
        // SQLite blob store (opened above, fail-closed on error). Passed as the
        // required `blob_storage` selection at this construction boundary — the
        // legitimate config default (an explicit caller choice), NOT a runtime
        // manufactured default (SCP-CAPINJECT-010 / spec §17.17.1).
        ..NodeConfig::defaults(
            reach,
            IdentitySource::Persisted {
                custody,
                did_method,
            },
            node_storage,
            blob_storage,
        )
    };

    match Node::start(config).await {
        Ok(n) => Ok((Arc::new(n), upnp_mapper, natpmp_mapper)),
        Err(e) => {
            // `Node::start` establishes the inbound port mapping during NAT tier
            // selection and CAN still fail afterward, so release best-effort.
            release_self_host_mappings(upnp_mapper, natpmp_mapper, http_addr.port()).await;
            Err(HostSiteError::NodeBuild(e))
        }
    }
}

/// Performs the one-time [`SelfHostDeployer`] setup over `mls_inner`, the
/// `SQLite` MLS store under `storage_dir/mls`, and returns the store with the
/// deployer so the caller can close it after [`SelfHostDeployer::shutdown`].
async fn build_host_site_deployer<S>(
    node: &ApplicationNode<S>,
    custody: &Arc<SqliteKeyCustody>,
    mls_inner: Arc<SqliteStorage>,
    node_did: &str,
    context_id: &str,
    key_resolver: scp_core::context::governance::KeyResolver,
) -> Result<(SelfHostDeployer, Arc<SqliteStorage>), HostSiteError>
where
    S: scp_platform::EncryptedStorage + 'static,
{
    // The durable saga journal and the `mls_storage` view are bound into one
    // `DurableProviders` derived from the SAME `Arc<SqliteStorage>`, so
    // crash-recovery replay and the `OpenMLS` view read and write one
    // `{storage_dir}/mls` SQLCipher store and cannot diverge by construction.
    // `DurableProviders::from_handle` is the only non-test constructor (§17.6 /
    // §17.16 / ADR-049): a reviewer proved that deriving the two providers via
    // separate calls let a single mutated constructor pass a fresh in-memory
    // store to the journal while leaving every gate/test green — binding them
    // into one newtype makes that divergence a compile error.
    let durable =
        scp_core::context::supervisor::DurableProviders::from_handle(Arc::clone(&mls_inner));
    // The loopback supervisor's context persistence over the SAME
    // `{storage_dir}/mls` SQLCipher store (spec §17.6), so context snapshots
    // survive a restart alongside the saga journal (§17.17 `SCP-CAPSEL-8000`).
    let persistence: Box<dyn scp_core::context::persistence::ContextPersistence> = Box::new(
        scp_core::store::context::ProtocolRepositoryContextBridge::new(Arc::new(
            scp_core::store::ProtocolRepository::new(Arc::clone(&mls_inner)),
        )),
    );
    // The loopback supervisor's event log over the same store, so its events
    // survive a restart with the snapshots (spec sections 17.3 and 17.17).
    let event_log: Box<dyn scp_core::context::builder::ContextEventLogProvider> = Box::new(
        scp_core::context::providers::MerkleEventLogProvider::with_persistence(Arc::new(
            scp_core::store::context::ProtocolRepositoryEventLogBridge::new(Arc::new(
                scp_core::store::ProtocolRepository::new(Arc::clone(&mls_inner)),
            )),
        )),
    );

    // The loopback relay connection's delete tokens over the same store, so
    // a restarted node can still delete what it published (ADR-004
    // operations 1 and 5).
    let delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore> =
        Arc::new(scp_transport::delete_token::StorageDeleteTokenStore::new(
            Arc::clone(&mls_inner),
            Arc::new(scp_clock::SystemClock),
        ));

    let signing_key_handle = node.identity().identity().active_signing_key;
    let started = SelfHostDeployer::start(
        node,
        node_did.to_owned(),
        context_id.to_owned(),
        SELF_HOST_HOSTNAME.to_owned(),
        signing_key_handle,
        key_resolver,
        durable,
        LoopbackStores {
            persistence,
            event_log,
            delete_tokens,
        },
        // The node identity's wrapping key lives in the node's own custody,
        // beside its signing keys (spec 09 §9.16.1).
        scp_core::context::supervisor::single_custody_source(Arc::clone(custody)),
    )
    .await;
    match started {
        Ok(deployer) => Ok((deployer, mls_inner)),
        Err(e) => Err(deployer_setup_failure(e, &mls_inner)),
    }
}

/// Maps a failed [`SelfHostDeployer::start`] onto [`HostSiteError`] and
/// settles the MLS store behind it.
fn deployer_setup_failure(e: SelfHostError, mls_store: &SqliteStorage) -> HostSiteError {
    match e {
        // The drain timed out or failed, so a tracked task may still write:
        // leave the store open.
        e @ (SelfHostError::DrainTimedOut { .. } | SelfHostError::DrainFailed { .. }) => {
            HostSiteError::Drain(e)
        }
        // `start` drained any Supervisor it built before failing, so the
        // store has no writer left.
        e => teardown_outcome(
            mls_store.close().map_err(|close| {
                HostSiteError::StorageClose(format!("failed to close MLS SQLite storage: {close}"))
            }),
            HostSiteError::DeployerSetup(e.to_string()),
        ),
    }
}

/// Mints a unique deploy id for a single self-host deploy run.
///
/// `commit_deploy` counts blobs whose decrypted `deploy_id` matches the
/// requested one; a constant id would count stale within-TTL blobs from a prior
/// run and trip a count mismatch. The id combines a nanosecond timestamp with OS
/// randomness so it is unique across runs.
fn mint_deploy_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let mut rand_bytes = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rand_bytes);
    format!("selfhost-{nanos:032x}-{}", hex::encode(rand_bytes))
}

/// Spawns the periodic site refresh loop, re-deploying every `period` (well
/// under the blob TTL) until `shutdown_token` is cancelled.
///
/// Each refresh reuses the deployer's supervisor/group/key, mints a fresh
/// `deploy_id`, and re-points the deploy manifest at fresh, full-TTL blobs.
fn spawn_site_refresh_loop<S>(
    deployer: Arc<SelfHostDeployer>,
    node: Arc<ApplicationNode<S>>,
    custody: Arc<SqliteKeyCustody>,
    assets: Arc<Vec<Asset>>,
    period: Duration,
    shutdown_token: tokio_util::sync::CancellationToken,
) -> tokio::task::JoinHandle<()>
where
    S: scp_platform::EncryptedStorage + 'static,
{
    let period = period.max(Duration::from_secs(1));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(period);
        // Skip the immediate first tick; the caller already performed the
        // initial deploy before opening the public port.
        interval.tick().await;
        loop {
            tokio::select! {
                () = shutdown_token.cancelled() => {
                    tracing::debug!("self-host refresh loop observed shutdown");
                    break;
                }
                _ = interval.tick() => {
                    match deployer
                        .deploy(node.as_ref(), &mint_deploy_id(), &custody, &assets)
                        .await
                    {
                        Ok(committed) => tracing::info!(
                            committed,
                            "self-host site refreshed (TTL renewal)"
                        ),
                        Err(e) => tracing::error!(
                            error = %e,
                            "self-host site refresh failed; will retry next interval"
                        ),
                    }
                }
            }
        }
    })
}

/// Best-effort release of the retained NAT port mappings on BOTH mappers.
///
/// Called on every exit path that occurs after the node (and thus its port
/// mapping) is built. The mapper handles are only ever `Some` under the `upnp`
/// feature; otherwise this is a no-op.
async fn release_self_host_mappings(
    upnp: OptionalPortMapper,
    natpmp: OptionalPortMapper,
    port: u16,
) {
    for (label, mapper) in [("upnp", upnp), ("natpmp", natpmp)] {
        if let Some(mapper) = mapper {
            match mapper.remove(port).await {
                Ok(()) => tracing::info!(mapper = label, port, "released NAT port mapping"),
                Err(e) => tracing::warn!(
                    mapper = label,
                    port,
                    error = %e,
                    "failed to release NAT port mapping; it will persist until lease expiry"
                ),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Self-signed TLS config for the self-host listener
// ---------------------------------------------------------------------------

/// Builds the self-signed multi-SAN TLS config for the self-host listener, or
/// returns `None` when `plaintext` is set.
///
/// The "be your own CA" no-DNS model: the certificate presents a SAN for every
/// address a browser might use (`localhost`, `127.0.0.1`, the bind IP when
/// concrete, and the external IP parsed from the node's relay URL). Browsers
/// show a one-time untrusted-certificate warning because there is no CA.
///
/// # Errors
///
/// Returns [`HostSiteError::Tls`] on certificate-generation or TLS-config
/// failure — there is no safe silent fallback to plaintext once HTTPS was
/// requested.
pub fn build_self_host_tls_config(
    relay_url: &str,
    bind_ip: std::net::IpAddr,
    plaintext: bool,
) -> Result<Option<scp_transport::tls::WebsiteTls>, HostSiteError> {
    if plaintext {
        tracing::warn!(
            "plaintext requested — serving plain HTTP (HTTPS-Only browsers will refuse \
             to open the site)"
        );
        return Ok(None);
    }

    let dns_sans = vec!["localhost".to_owned()];
    let mut ip_sans: Vec<std::net::IpAddr> =
        vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];

    if !bind_ip.is_unspecified() && !bind_ip.is_loopback() {
        ip_sans.push(bind_ip);
    }
    if let Some(external_ip) = external_ip_from_relay_url(relay_url)
        && !ip_sans.contains(&external_ip)
    {
        ip_sans.push(external_ip);
    }

    let cert = crate::tls::generate_self_signed_multi(&dns_sans, &ip_sans)
        .map_err(|e| HostSiteError::Tls(format!("failed to generate self-signed cert: {e}")))?;
    let website_tls = crate::tls::build_website_tls_config(&cert)
        .map_err(|e| HostSiteError::Tls(format!("failed to build TLS server config: {e}")))?;
    tracing::info!(
        dns_sans = ?dns_sans,
        ip_sans = ?ip_sans,
        "self-host serving self-signed HTTPS (TLS 1.3, X25519MLKEM768 first, no CA)"
    );
    Ok(Some(website_tls))
}

/// Parses the external IP from a no-domain relay URL of the form
/// `ws://<host>:<port>/scp/v1`, returning it only when `<host>` is a bare IP
/// literal (not a DNS name and not loopback/unspecified).
#[must_use]
pub fn external_ip_from_relay_url(relay_url: &str) -> Option<std::net::IpAddr> {
    let after_scheme = relay_url
        .split_once("://")
        .map_or(relay_url, |(_, rest)| rest);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h)?
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    let ip: std::net::IpAddr = host.parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() {
        None
    } else {
        Some(ip)
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// An absolute directory on the platform running the test. `Path::is_absolute`
    /// needs a drive prefix on Windows, where `/home/op` is relative.
    #[cfg(windows)]
    const ABSOLUTE_ROOT: &str = r"C:\scp-test";
    #[cfg(not(windows))]
    const ABSOLUTE_ROOT: &str = "/scp-test";

    fn absolute(name: &str) -> PathBuf {
        Path::new(ABSOLUTE_ROOT).join(name)
    }

    /// An unset, empty or relative `HOME` that the lookup reaches is refused
    /// with a variant naming it; `PathBuf::from("").join(".local")` is the
    /// relative `.local`, which lands under the working directory.
    #[test]
    fn default_storage_path_refuses_an_unset_empty_or_relative_home() {
        use std::ffi::OsStr;
        assert_eq!(
            default_storage_path(None, None),
            Err(StorageLocationError::HomeUnset)
        );
        assert_eq!(
            default_storage_path(None, Some(OsStr::new(""))),
            Err(StorageLocationError::HomeUnset)
        );
        assert_eq!(
            default_storage_path(None, Some(OsStr::new("data"))),
            Err(StorageLocationError::HomeNotAbsolute {
                value: PathBuf::from("data")
            })
        );
        assert_eq!(
            default_storage_path(None, Some(absolute("op").as_os_str())),
            Ok(absolute("op")
                .join(".local")
                .join("share")
                .join("scp")
                .join("node"))
        );
    }

    /// A set but empty or relative `XDG_DATA_HOME` is refused, even when an
    /// absolute `HOME` would serve, so an operator who set it learns it was
    /// not used; an absolute one wins over `HOME`.
    #[test]
    fn default_storage_path_refuses_an_empty_or_relative_xdg_data_home() {
        use std::ffi::OsStr;
        let home_dir = absolute("op");
        let home = Some(home_dir.as_os_str());
        assert_eq!(
            default_storage_path(Some(OsStr::new("")), home),
            Err(StorageLocationError::XdgDataHomeEmpty)
        );
        assert_eq!(
            default_storage_path(Some(OsStr::new("share")), home),
            Err(StorageLocationError::XdgDataHomeNotAbsolute {
                value: PathBuf::from("share")
            })
        );
        assert_eq!(
            default_storage_path(Some(absolute("data").as_os_str()), None),
            Ok(absolute("data").join("scp").join("node"))
        );
    }

    /// An explicit path bypasses the environment entirely, and a relative
    /// explicit path is kept as given (the deployment guide passes `./data`).
    #[test]
    fn resolve_storage_path_prefers_an_explicit_path() {
        for explicit in [absolute("srv"), PathBuf::from("./data")] {
            assert_eq!(
                resolve_storage_path(Some(&explicit)).expect("explicit path"),
                explicit
            );
        }
    }

    /// An empty explicit path (a set but empty `SCP_STORAGE_PATH`, or
    /// `--storage-path ""`) is refused instead of naming the working directory.
    #[test]
    fn resolve_storage_path_refuses_an_empty_explicit_path() {
        match resolve_storage_path(Some(&PathBuf::new())) {
            Err(HostSiteError::StorageLocation(StorageLocationError::ExplicitPathEmpty)) => {}
            other => panic!("an empty explicit storage path must be refused, got {other:?}"),
        }
    }

    /// The self-host drain failure line names a panic as a panic and a
    /// cancellation as a cancellation.
    #[test]
    fn self_host_drain_failed_message_never_names_a_cancellation_a_panic() {
        use scp_core::context::supervisor::JoinFailure;
        let panicked = self_host_drain_failed_message(JoinFailure::Panicked);
        assert!(panicked.contains("panicked"), "{panicked}");
        assert!(!panicked.contains("cancelled"), "{panicked}");
        let cancelled = self_host_drain_failed_message(JoinFailure::Cancelled);
        assert!(cancelled.contains("cancelled"), "{cancelled}");
        assert!(!cancelled.contains("panicked"), "{cancelled}");
    }

    /// A finished drain is `Ok`, a timeout is `DrainTimedOut` naming the
    /// deadline, and a panicked or cancelled drain is `DrainFailed` naming the
    /// failure and no deadline; both errors carry the cause.
    #[test]
    fn drain_result_keeps_a_failed_drain_apart_from_a_timeout() {
        use scp_core::context::supervisor::{DrainWithDeadline, JoinFailure};
        assert!(drain_result(&DrainWithDeadline::Finished(()), None).is_ok());

        let timed_out = drain_result(&DrainWithDeadline::TimedOut, Some("c".to_owned()));
        assert!(
            matches!(
                &timed_out,
                Err(SelfHostError::DrainTimedOut { deadline, cause: Some(c) })
                    if *deadline == SELF_HOST_DRAIN_DEADLINE && c == "c"
            ),
            "a timeout must be DrainTimedOut: {timed_out:?}"
        );

        for failure in [JoinFailure::Panicked, JoinFailure::Cancelled] {
            let failed = drain_result(&DrainWithDeadline::Failed(failure), Some("c".to_owned()));
            assert!(
                matches!(
                    &failed,
                    Err(SelfHostError::DrainFailed { failure: f, cause: Some(c) })
                        if *f == failure && c == "c"
                ),
                "a {failure:?} drain must be DrainFailed: {failed:?}"
            );
            let text = failed.err().map(|e| e.to_string()).unwrap_or_default();
            assert_eq!(
                text,
                format!("supervisor drain failed: {failure} (draining after: c)")
            );
            assert!(!text.contains("within"), "{text}");
        }
    }

    /// `NodeBuild` and `Deploy` each print their wrapped error once, in
    /// Display, and return no `source()`. That `host_site` returns the typed
    /// `NodeBuild(IdentityCreation(NoIndependentSubstrate))` on a shipped build
    /// is asserted over its real output by
    /// `pre_rotation_severance_host_site_returns_typed_node_build`.
    #[test]
    fn node_build_and_deploy_errors_print_their_wrapped_error_once() {
        let missing = HostSiteError::NodeBuild(NodeError::IdentityCreation(
            scp_identity::IdentityError::NoIndependentSubstrate,
        ));
        // The NodeError text is in Display only; returning it from `source()`
        // as well would print it twice in a chain-walking reporter.
        assert!(
            std::error::Error::source(&missing).is_none(),
            "NodeBuild must not return its NodeError from source(), Display already carries it"
        );
        assert!(
            missing
                .to_string()
                .starts_with("node build error: identity creation error: no substrate satisfies"),
            "Display keeps the message text: {missing}"
        );

        // `Deploy` wraps a typed error the same way and follows the same rule.
        let deploy = HostSiteError::Deploy(SelfHostError::CommitDeploy("x".to_owned()));
        assert!(
            std::error::Error::source(&deploy).is_none(),
            "Deploy must not return its SelfHostError from source(), Display already carries it"
        );
        assert_eq!(
            deploy.to_string(),
            "deploy error: failed to commit deploy: x"
        );
    }

    /// Whether `site` finished while the blocking pool's only thread was held,
    /// and its result, from the shared probe in
    /// `scp_platform::testing::blocking_pool`.
    fn finishes_while_the_blocking_pool_is_held<T, F>(site: F) -> (bool, T)
    where
        F: std::future::Future<Output = T>,
    {
        scp_platform::testing::blocking_pool::finishes_while_the_blocking_pool_is_held(site)
            .expect("run the blocking-pool probe")
    }

    /// Each blocking step `host_site_until` and the `scp-node` binary run
    /// before the node starts (the storage-path check, the storage-key file,
    /// a `SQLCipher` open, and the site-directory read) runs on tokio's
    /// blocking pool, so none of them holds the runtime's worker thread. Run
    /// inline, each finishes while the pool's only thread is held, and the
    /// assertion fails.
    #[test]
    fn start_path_file_work_runs_on_the_blocking_pool() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = tmp.path().join("storage");
        let site = tmp.path().join("site");
        std::fs::create_dir_all(&site).expect("create site dir");
        std::fs::write(site.join("index.html"), "<html></html>").expect("write index");

        let (early, result) =
            finishes_while_the_blocking_pool_is_held(validate_storage_path(&storage));
        result.expect("validate the storage path");
        assert!(!early, "validate_storage_path ran on the runtime thread");

        // The ambient `SCP_STORAGE_KEY` is not read, so a value in the
        // developer's shell cannot fail this step for the wrong reason.
        let (early, key) =
            finishes_while_the_blocking_pool_is_held(resolve_storage_key_from(&storage, None));
        let key = key.expect("resolve the storage key");
        assert!(!early, "resolve_storage_key ran on the runtime thread");

        let (early, store) = finishes_while_the_blocking_pool_is_held(open_sqlite(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &storage.join("mls"),
            &key,
        ));
        drop(store.expect("open the SQLCipher store"));
        assert!(!early, "open_sqlite ran on the runtime thread");

        let site_dir = Some(site);
        let (early, assets) = finishes_while_the_blocking_pool_is_held(load_self_host_assets(
            site_dir.as_ref(),
            "did:dht:test",
        ));
        assert_eq!(assets.expect("read the site").len(), 1);
        assert!(
            !early,
            "load_self_host_assets read the site on the runtime thread"
        );
    }

    /// A generated storage key is published whole under `.key` and leaves no
    /// temporary file behind, and a second resolution reads the same key
    /// back. A writer that left its temporary file, or published fewer than
    /// 32 bytes, fails here. The ordering this test cannot observe (the key
    /// synced to disk before any store is written under it) is carried by
    /// `scp_platform::durable_file::create`, whose own tests cover it.
    #[tokio::test]
    async fn a_generated_storage_key_is_published_whole_with_no_temporary() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = tmp.path().join("storage");

        let key = resolve_storage_key_from(&storage, None)
            .await
            .expect("generate the storage key");
        let on_disk = std::fs::read(storage.join(".key")).expect("read .key");
        assert_eq!(on_disk.as_slice(), &key[..], ".key holds the returned key");
        let names: Vec<String> = std::fs::read_dir(&storage)
            .expect("list the storage directory")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        assert_eq!(names, vec![".key".to_owned()], "no temporary file remains");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(storage.join(".key"))
                .expect("stat .key")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, ".key is owner-only");
        }

        let again = resolve_storage_key_from(&storage, None)
            .await
            .expect("read the storage key back");
        assert_eq!(&again[..], &key[..], "a second start reads the same key");
    }

    /// Reading an existing storage key removes the complete copy of a key that
    /// a write which crashed before its publish left beside `.key`. Without
    /// the sweep in `resolve_storage_key_blocking` the copy stays.
    #[tokio::test]
    async fn reading_the_storage_key_removes_a_crashed_writes_copy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage = tmp.path().join("storage");
        let key = resolve_storage_key_file(&storage)
            .await
            .expect("generate the storage key");
        let copy = storage.join(format!(".key.{:032x}.tmp", 9_u128));
        std::fs::write(&copy, [1u8; 32]).expect("plant a crashed write's copy");

        let again = resolve_storage_key_file(&storage)
            .await
            .expect("read the storage key back");
        assert_eq!(&again[..], &key[..]);
        assert!(!copy.exists(), "the read must remove the stale copy");
    }

    /// A setup drain that times out or fails reaches the caller as the typed
    /// `HostSiteError::Drain` and leaves the MLS store open with its lock; any
    /// other setup failure is `DeployerSetup` and closes the store.
    #[tokio::test]
    async fn deployer_setup_failure_keeps_store_open_only_on_unfinished_drain() {
        let key = [7u8; 32];
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("mls");
        let store = SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir,
            &key,
        )
        .expect("open store");

        let timed_out = SelfHostError::DrainTimedOut {
            deadline: SELF_HOST_DRAIN_DEADLINE,
            cause: Some("x".to_owned()),
        };
        let err = deployer_setup_failure(timed_out, &store);
        assert!(
            matches!(
                err,
                HostSiteError::Drain(SelfHostError::DrainTimedOut { .. })
            ),
            "a setup drain timeout must be HostSiteError::Drain, got {err:?}"
        );
        let held = open_sqlite(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir,
            &Zeroizing::new(key),
        )
        .await;
        assert!(
            matches!(
                &held,
                Err(HostSiteError::StorageOpen {
                    dir: d,
                    error: PlatformError::StorageLockHeld { .. },
                }) if *d == dir
            ),
            "the store must keep its lock after a setup drain timeout, and the \
             self-host open must report it typed: {:?}",
            held.err()
        );

        let drain_failed = SelfHostError::DrainFailed {
            failure: scp_core::context::supervisor::JoinFailure::Panicked,
            cause: Some("x".to_owned()),
        };
        let err = deployer_setup_failure(drain_failed, &store);
        assert!(
            matches!(err, HostSiteError::Drain(SelfHostError::DrainFailed { .. })),
            "a failed setup drain must be HostSiteError::Drain, got {err:?}"
        );
        let held = open_sqlite(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir,
            &Zeroizing::new(key),
        )
        .await;
        assert!(
            matches!(
                &held,
                Err(HostSiteError::StorageOpen {
                    error: PlatformError::StorageLockHeld { .. },
                    ..
                })
            ),
            "the store must keep its lock after a failed setup drain: {:?}",
            held.err()
        );

        let failed = SelfHostError::CommitDeploy("y".to_owned());
        let err = deployer_setup_failure(failed, &store);
        assert!(
            matches!(&err, HostSiteError::DeployerSetup(m) if m == "failed to commit deploy: y"),
            "a drained setup failure must be DeployerSetup, got {err:?}"
        );
        let reopened = open_sqlite(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir,
            &Zeroizing::new(key),
        )
        .await;
        assert!(
            reopened.is_ok(),
            "the store must release its lock after a drained setup failure: {:?}",
            reopened.err()
        );
    }

    /// A failing path returns its own error only when the teardown settles the
    /// store; a drain timeout, failed drain or refused close replaces it with the typed
    /// teardown error carrying it, so the caller learns the store stays open.
    #[test]
    fn teardown_outcome_surfaces_a_store_left_open() {
        let cause = || HostSiteError::Deploy(SelfHostError::CommitDeploy("x".to_owned()));

        let err = teardown_outcome(Ok(()), cause());
        assert!(
            matches!(&err, HostSiteError::Deploy(SelfHostError::CommitDeploy(m)) if m == "x"),
            "a settled teardown must return the original error, got {err:?}"
        );

        let timed_out = Err(HostSiteError::Drain(SelfHostError::DrainTimedOut {
            deadline: SELF_HOST_DRAIN_DEADLINE,
            cause: None,
        }));
        let err = teardown_outcome(timed_out, cause());
        assert!(
            matches!(
                &err,
                HostSiteError::Drain(SelfHostError::DrainTimedOut { deadline, cause: Some(c) })
                    if *deadline == SELF_HOST_DRAIN_DEADLINE
                        && c == "deploy error: failed to commit deploy: x"
            ),
            "a drain timeout must be Drain carrying the original error, got {err:?}"
        );

        let failed = Err(HostSiteError::Drain(SelfHostError::DrainFailed {
            failure: scp_core::context::supervisor::JoinFailure::Panicked,
            cause: None,
        }));
        let err = teardown_outcome(failed, cause());
        assert!(
            matches!(
                &err,
                HostSiteError::Drain(SelfHostError::DrainFailed {
                    failure: scp_core::context::supervisor::JoinFailure::Panicked,
                    cause: Some(c),
                }) if c == "deploy error: failed to commit deploy: x"
            ),
            "a failed drain must be Drain carrying the original error, got {err:?}"
        );

        let refused = Err(HostSiteError::StorageClose("refused".to_owned()));
        let err = teardown_outcome(refused, cause());
        assert!(
            matches!(
                &err,
                HostSiteError::StorageClose(m)
                    if m == "refused (closing after: deploy error: failed to commit deploy: x)"
            ),
            "a refused close must be StorageClose naming the original error, got {err:?}"
        );
    }

    /// A drain that times out while a Supervisor task still holds a clone of
    /// the MLS store leaves that store open and its fence unfenced: after
    /// `host_site_until` returns `HostSiteError::Drain`, the process
    /// continues, the clone still reads and writes, the fence still opens
    /// stores, and the drop of the last clone runs `sqlite3_close`, which
    /// checkpoints and deletes the store's write-ahead log (spec §17.6,
    /// Connections at Process Exit) and then releases the store's advisory
    /// lock, so the directory reopens. A fence that fenced when the function
    /// returned would make the clone report `StorageClosed` and leak the
    /// connection, which leaves the log in place.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_drain_error_leaves_a_held_store_clone_working_until_its_drop_closes_it() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage_dir = tmp.path().join("storage");
        let site_dir = tmp.path().join("site");
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");
        std::fs::create_dir_all(&site_dir).expect("create site dir");
        std::fs::write(site_dir.join("index.html"), "<html></html>").expect("write index");
        let fence = scp_sqlite_pools::ConnectionFence::new().expect("the fence constructs");

        let (clone_tx, clone_rx) = tokio::sync::oneshot::channel::<Arc<SqliteStorage>>();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let config = HostSiteConfig {
            tls: TlsMode::Plaintext,
            site_dir: Some(site_dir),
            port: 0,
            storage_path: Some(storage_dir.clone()),
            on_ready: Some(Box::new(move |_| {
                let _ = ready_tx.send(());
            })),
            after_deployer_built: Some(Box::new(move |supervisor, store| {
                let held = Arc::clone(store);
                clone_tx
                    .send(Arc::clone(store))
                    .unwrap_or_else(|_| panic!("the test holds the receiver"));
                // A tracked task the drain waits for, holding a store clone
                // until the test releases it.
                supervisor
                    .spawn_tracked_for_test("held-mls-store", async move {
                        let _ = release_rx.await;
                        drop(held);
                    })
                    .expect("spawn the tracked task");
            })),
            ..HostSiteConfig::defaults(Reach::Local, fence.clone())
        };
        let site = tokio::spawn(host_site_until(config, async move {
            let _ = shutdown_rx.await;
        }));
        tokio::time::timeout(std::time::Duration::from_mins(1), ready_rx)
            .await
            .expect("the site becomes ready within a minute")
            .expect("on_ready fires");
        let clone = clone_rx.await.expect("the seam sends the store clone");
        shutdown_tx.send(()).expect("send shutdown");
        let outcome = tokio::time::timeout(std::time::Duration::from_mins(1), site)
            .await
            .expect("host_site_until returns within a minute")
            .expect("host_site_until does not panic");
        assert!(
            matches!(
                outcome,
                Err(HostSiteError::Drain(SelfHostError::DrainTimedOut { .. }))
            ),
            "a held tracked task must time the drain out: {outcome:?}"
        );

        // The process continues, and the clone still works.
        clone
            .store("after-the-drain", b"v")
            .await
            .expect("the clone still writes after host_site_until returned");
        assert_eq!(
            clone
                .retrieve("after-the-drain")
                .await
                .expect("the clone still reads"),
            Some(b"v".to_vec())
        );
        // The fence still opens stores, so nothing fenced it.
        let other = tmp.path().join("other");
        SqliteStorage::new(&fence, &other, &[9u8; 32])
            .expect("the fence still opens a store after host_site_until returned");
        // The store keeps its connection and advisory lock while a clone lives.
        let wal = storage_dir.join("mls").join("scp.db-wal");
        assert!(wal.exists(), "the open store keeps its write-ahead log");

        // Dropping the last clone closes the connection: SQLite checkpoints
        // and deletes the log only in `sqlite3_close`, never when a connection
        // is leaked.
        drop(clone);
        release_tx.send(()).expect("release the tracked task");
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while wal.exists() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the last clone's drop must close the connection and delete {}",
                wal.display()
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        // The log's absence shows the connection closed, not that the lock is
        // free: `SqliteStorage` drops its connection before its lock file, and
        // the drop runs on the tracked task's thread, so the lock can still be
        // held here. The reopen itself is the evidence: it retries only while
        // the lock is held, and any other error fails at once.
        let key = resolve_storage_key(&storage_dir)
            .await
            .expect("the storage key");
        let reopened = loop {
            match SqliteStorage::new(&fence, &storage_dir.join("mls"), &key) {
                Err(PlatformError::StorageLockHeld { .. })
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                other => break other,
            }
        };
        reopened.expect("the last clone's drop releases the store's lock, so it reopens");
    }

    /// On a build without `testing`, `host_site_until` over an empty storage
    /// directory returns `HostSiteError::NodeBuild(NodeError::IdentityCreation(
    /// IdentityError::NoIndependentSubstrate))` (SCP-IDENT-1100), the typed
    /// value the rustdoc,
    /// `examples/website.rs`, and the deploying guide promise an embedder can
    /// match. The name carries `pre_rotation_severance` so the CI lane that
    /// runs `-p scp-node --lib -E 'test(pre_rotation_severance)'` without
    /// `testing` selects it.
    #[cfg(not(feature = "testing"))]
    #[tokio::test]
    async fn pre_rotation_severance_host_site_returns_typed_node_build() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let storage_dir = tmp.path().join("storage");
        let site_dir = tmp.path().join("site");
        std::fs::create_dir_all(&storage_dir).expect("create storage dir");
        std::fs::create_dir_all(&site_dir).expect("create site dir");
        std::fs::write(site_dir.join("index.html"), "<html></html>").expect("write index");

        let config = HostSiteConfig {
            tls: TlsMode::Plaintext,
            site_dir: Some(site_dir),
            port: 0,
            storage_path: Some(storage_dir),
            ..HostSiteConfig::defaults(
                Reach::Local,
                scp_sqlite_pools::ConnectionFence::new().expect("the fence constructs"),
            )
        };
        // A shutdown that never fires: a regression that builds the node would
        // serve until the timeout below and fail instead of hanging.
        let outcome = tokio::time::timeout(
            std::time::Duration::from_mins(1),
            host_site_until(config, std::future::pending::<()>()),
        )
        .await
        .expect("host_site_until must fail closed, not serve");
        match outcome {
            Err(HostSiteError::NodeBuild(NodeError::IdentityCreation(e))) => {
                assert_eq!(e.code(), "SCP-IDENT-1100");
            }
            other => panic!(
                "expected NodeBuild(IdentityCreation(NoIndependentSubstrate)) on a build without \
                 `testing`, got: {other:?}"
            ),
        }
    }

    // -----------------------------------------------------------------------
    // HostSiteConfig shape + reach/tls lowering (`lower_host_site_reach_tls`)
    //
    // These cover the ADR-052 P3c folds: `HostSiteConfig::defaults` is fail-safe
    // (M4 — no whole-struct Default, a reach-keyed factory instead), `plaintext`
    // is folded into `TlsMode`, `skip_nat` into `Reach`. `DhtMode::Disabled` (no
    // publish) is the fail-safe direction and valid for every reach, so the
    // lowering does not validate the DHT axis (M2: only `Production` discloses,
    // and it is the explicit opt-in; `Memory` is test-harness-only).
    // -----------------------------------------------------------------------

    /// `HostSiteConfig::defaults(reach, fence)` fills every non-required field
    /// with the fail-safe value: self-signed TLS, no-publish DHT, embedded site.
    #[test]
    fn defaults_are_fail_safe() {
        let config = HostSiteConfig::defaults(
            Reach::Local,
            scp_sqlite_pools::ConnectionFence::new().expect("the fence constructs"),
        );
        assert!(
            matches!(config.tls, TlsMode::SelfSigned),
            "defaults must serve self-signed HTTPS, not plaintext"
        );
        assert_eq!(
            config.dht,
            DhtMode::Disabled,
            "defaults must NOT publish to the DHT — `DhtMode::Disabled` is the \
             fail-safe no-publish value (ADR-062 §Decision 1; `Memory` is now \
             test-harness-only)"
        );
        assert!(
            config.site_dir.is_none(),
            "defaults must use the embedded site"
        );
        assert!(
            matches!(config.reach, Reach::Local),
            "defaults must carry the reach it was keyed on"
        );
    }

    /// `TlsMode::Plaintext` folds to `plaintext = true` (the former `plaintext`
    /// bool); `TlsMode::SelfSigned` folds to `plaintext = false`. Both pair with
    /// a non-publishing `Reach::Local`, so neither trips the M2 rule.
    #[test]
    fn tls_mode_folds_plaintext_bool() {
        let (plaintext, _skip_nat) = lower_host_site_reach_tls(&Reach::Local, &TlsMode::Plaintext)
            .expect("Local + Plaintext is a valid local-demo config");
        assert!(
            plaintext,
            "TlsMode::Plaintext must lower to a plaintext listener"
        );

        let (plaintext, _skip_nat) = lower_host_site_reach_tls(&Reach::Local, &TlsMode::SelfSigned)
            .expect("Local + SelfSigned is valid");
        assert!(
            !plaintext,
            "TlsMode::SelfSigned must lower to a (self-signed HTTPS) non-plaintext listener"
        );
    }

    /// `Reach::Local` / `Reach::Tunnel` fold to `skip_nat = true` (the former
    /// `skip_nat` bool); `Reach::NatTraversal` folds to `skip_nat = false`.
    #[test]
    fn reach_folds_skip_nat_bool() {
        let (_p, skip_nat) =
            lower_host_site_reach_tls(&Reach::Local, &TlsMode::Plaintext).expect("Local is valid");
        assert!(skip_nat, "Reach::Local must skip the NAT probe");

        let (_p, skip_nat) = lower_host_site_reach_tls(
            &Reach::Tunnel {
                public_url: "https://tunnel.example".to_owned(),
            },
            &TlsMode::Plaintext,
        )
        .expect("Tunnel lowers to skip_nat");
        assert!(skip_nat, "Reach::Tunnel must skip the NAT probe");

        let (_p, skip_nat) = lower_host_site_reach_tls(&Reach::NatTraversal, &TlsMode::SelfSigned)
            .expect("NatTraversal lowers to probe NAT");
        assert!(!skip_nat, "Reach::NatTraversal must probe NAT");
    }

    /// `Reach::NatTraversal` lowers cleanly regardless of DHT mode: the lowering
    /// validates only the TLS×Reach axis, never the DHT axis. `DhtMode::Disabled`
    /// (no publish) is the fail-safe direction and valid for every reach — the
    /// reachable-but-unpublished self-host case (publicly reachable via NAT
    /// traversal, address shared out-of-band, not published to the DHT). It is
    /// never an error; only `DhtMode::Production` discloses, and it is the
    /// explicit opt-in (M2).
    #[test]
    fn nat_traversal_lowers_for_both_dht_modes() {
        // `lower_host_site_reach_tls` no longer takes a `dht` arg — the DHT mode
        // does not affect reach/TLS lowering. The successful lowering is the
        // proof that a publishing-capable reach is accepted with the fail-safe
        // default (`DhtMode::Disabled`) DHT mode (the old, inverted rule rejected
        // a publishing-capable reach paired with a non-publishing DHT mode).
        let (_p, skip_nat) = lower_host_site_reach_tls(&Reach::NatTraversal, &TlsMode::SelfSigned)
            .expect("NatTraversal lowers cleanly; DHT mode does not gate validity");
        assert!(!skip_nat, "Reach::NatTraversal must probe NAT");
    }

    /// Gateway-normalization PARITY with the FFI-bridge
    /// [`ClientDhtConfig::into_client`](scp_ffi_common): [`build_pkarr_client`]
    /// TRIMS each gateway and SKIPS empty entries before validating against the
    /// shared [`scp_dht::validate_gateway_url`] contract. A whitespace-padded
    /// valid gateway is trimmed-then-accepted, a whitespace-only / empty entry is
    /// skipped (not an error), and a malformed gateway still fails closed. Both
    /// callers now accept/reject exactly these inputs — the "identical contract"
    /// the docs claim (companion:
    /// `into_client_trims_and_skips_gateways_like_the_node_path`).
    #[test]
    fn build_pkarr_client_trims_and_accepts_whitespace_padded_gateway() {
        // A whitespace-padded VALID gateway is trimmed then accepted.
        build_pkarr_client(&["  https://dns.example.org  ".to_owned()])
            .expect("a whitespace-padded valid gateway must be trimmed-then-accepted");

        // Whitespace-only / empty entries are skipped (not rejected) — same as an
        // empty gateway list, building the default direct-Mainline client.
        build_pkarr_client(&["   ".to_owned(), String::new()])
            .expect("whitespace-only / empty gateways must be skipped, not rejected");

        // A padded but MALFORMED gateway still fails closed (trim does not rescue).
        let malformed = build_pkarr_client(&["  not-a-valid-url  ".to_owned()]);
        assert!(
            matches!(malformed, Err(HostSiteError::DidMethod(_))),
            "a malformed gateway must still fail closed after trimming, got {malformed:?}"
        );
    }

    /// `Reach::Domain` has no meaning for the no-domain `host_site` deployment
    /// driver — a loud `InvalidConfig`.
    #[test]
    fn domain_reach_is_rejected_for_host_site() {
        let err = lower_host_site_reach_tls(
            &Reach::Domain {
                domain: "example.com".to_owned(),
            },
            &TlsMode::SelfSigned,
        )
        .expect_err("Reach::Domain is not valid for host_site");
        assert!(
            matches!(err, HostSiteError::InvalidConfig(_)),
            "Reach::Domain must be a loud InvalidConfig for host_site"
        );
    }

    /// `TlsMode::Acme` / `Terminated` / `Custom` are not provisionable by the
    /// no-domain self-host listener — each is a loud `InvalidConfig`.
    #[test]
    fn non_self_host_tls_modes_are_rejected() {
        for tls in [TlsMode::Acme { email: None }, TlsMode::Terminated] {
            let err = lower_host_site_reach_tls(&Reach::Local, &tls)
                .expect_err("Acme/Terminated are not valid for host_site");
            assert!(
                matches!(err, HostSiteError::InvalidConfig(_)),
                "{} must be a loud InvalidConfig",
                tls_mode_label(&tls)
            );
        }
    }

    // -----------------------------------------------------------------------
    // NAT mapping release on shutdown (`release_self_host_mappings`)
    //
    // A mock `PortMapper` records the port passed to `remove` (and that
    // `remove` was called at all). `map_port` / `renew` are never invoked by
    // `release_self_host_mappings`, so their arms return a benign error rather
    // than panicking. Lock-free atomics keep the test free of unwrap/expect,
    // matching the existing main.rs test style.
    // -----------------------------------------------------------------------

    /// A `PortMapper` mock that records the port passed to `remove`.
    struct RecordingMapper {
        /// The port passed to the most recent `remove` call (`0` = never called).
        removed_port: Arc<std::sync::atomic::AtomicU16>,
        /// Set true once `remove` is invoked.
        removed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl RecordingMapper {
        fn new() -> Self {
            Self {
                removed_port: Arc::new(std::sync::atomic::AtomicU16::new(0)),
                removed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }
    }

    impl scp_transport::nat::PortMapper for RecordingMapper {
        fn map_port(
            &self,
            _internal_port: u16,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            scp_transport::nat::PortMappingResult,
                            scp_transport::nat::PortMappingError,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            // Never called by `release_self_host_mappings`; return a benign error.
            Box::pin(async {
                Err(scp_transport::nat::PortMappingError::NotSupported(
                    "map_port is not exercised by release_self_host_mappings".to_owned(),
                ))
            })
        }

        fn renew(
            &self,
            _internal_port: u16,
        ) -> Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<
                            scp_transport::nat::PortMappingResult,
                            scp_transport::nat::PortMappingError,
                        >,
                    > + Send
                    + '_,
            >,
        > {
            // Never called by `release_self_host_mappings`; return a benign error.
            Box::pin(async {
                Err(scp_transport::nat::PortMappingError::NotSupported(
                    "renew is not exercised by release_self_host_mappings".to_owned(),
                ))
            })
        }

        fn remove(
            &self,
            internal_port: u16,
        ) -> Pin<
            Box<
                dyn std::future::Future<Output = Result<(), scp_transport::nat::PortMappingError>>
                    + Send
                    + '_,
            >,
        > {
            let removed_port = Arc::clone(&self.removed_port);
            let removed = Arc::clone(&self.removed);
            Box::pin(async move {
                removed_port.store(internal_port, std::sync::atomic::Ordering::SeqCst);
                removed.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
        }
    }

    /// `release_self_host_mappings` calls `remove(port)` on BOTH mappers when
    /// both are present — the graceful-shutdown teardown path.
    #[tokio::test]
    async fn release_self_host_mappings_removes_mapping_on_both_mappers() {
        const PORT: u16 = 8443;

        let upnp = Arc::new(RecordingMapper::new());
        let natpmp = Arc::new(RecordingMapper::new());
        let upnp_port = Arc::clone(&upnp.removed_port);
        let upnp_flag = Arc::clone(&upnp.removed);
        let natpmp_port = Arc::clone(&natpmp.removed_port);
        let natpmp_flag = Arc::clone(&natpmp.removed);

        release_self_host_mappings(
            Some(upnp as Arc<dyn scp_transport::nat::PortMapper>),
            Some(natpmp as Arc<dyn scp_transport::nat::PortMapper>),
            PORT,
        )
        .await;

        assert!(
            upnp_flag.load(std::sync::atomic::Ordering::SeqCst),
            "the upnp mapper's remove must be called"
        );
        assert_eq!(
            upnp_port.load(std::sync::atomic::Ordering::SeqCst),
            PORT,
            "the upnp mapper must be asked to remove the served port"
        );
        assert!(
            natpmp_flag.load(std::sync::atomic::Ordering::SeqCst),
            "the natpmp mapper's remove must be called"
        );
        assert_eq!(
            natpmp_port.load(std::sync::atomic::Ordering::SeqCst),
            PORT,
            "the natpmp mapper must be asked to remove the served port"
        );
    }

    /// With no mappers present (the non-`upnp` build, where both handles are
    /// `None`), `release_self_host_mappings` is a no-op and does not panic.
    #[tokio::test]
    async fn release_self_host_mappings_noop_when_no_mappers() {
        const PORT: u16 = 8443;
        // No mappers: nothing to remove. This must complete cleanly.
        release_self_host_mappings(None, None, PORT).await;
    }

    // -----------------------------------------------------------------------
    // Co-located participant KeyResolver (ADR-053 / spec §10.17)
    //
    // Proves the bundled self-host participant's governance resolver is the REAL
    // document-derived resolver — it resolves a registered DID's #active key and
    // fails closed (None) for an unknown DID — NOT the `|_, _| None` stub the
    // path used to ship.
    // -----------------------------------------------------------------------

    /// Seeds a self-certifying, BEP44-signed DID document into `dht`, returning
    /// the DID and its `#active` verifying key. The DID is derived from (and the
    /// document signed by) the identity key — the production self-certification
    /// invariant the `DualLayerResolver` enforces.
    async fn seed_self_host_identity(
        dht: &InMemoryDhtClient,
    ) -> (String, ed25519_dalek::VerifyingKey) {
        use ed25519_dalek::{Signer, SigningKey};
        use scp_dht::DhtClient;

        // Distinct identity (#0) and active (#active) keys.
        let identity_signing = SigningKey::from_bytes(&[11u8; 32]);
        let active_signing = SigningKey::from_bytes(&[22u8; 32]);
        let identity_public = identity_signing.verifying_key();
        let active_public = active_signing.verifying_key();

        let did = scp_identity::did_from_ed25519_public_key(identity_public.as_bytes());
        let pre_rotation_commitment: [u8; 32] = {
            use sha2::{Digest, Sha256};
            Sha256::digest(
                SigningKey::from_bytes(&[33u8; 32])
                    .verifying_key()
                    .as_bytes(),
            )
            .into()
        };
        let doc = scp_did::DidDocument::new(
            &did,
            identity_public.as_bytes(),
            active_public.as_bytes(),
            &pre_rotation_commitment,
        );

        // BEP44-sign the serialized document with the identity key (seq = 1).
        let value = doc.to_json().expect("doc serializes").into_bytes();
        let signable = scp_dht::bep44_signable(&value, 1);
        let signature: [u8; 64] = identity_signing.sign(&signable).to_bytes();
        dht.publish(identity_public.as_bytes(), &signature, &value, 1)
            .await
            .expect("publish to in-memory DHT");

        (did, active_public)
    }

    /// The co-located participant's `KeyResolver`, built via
    /// [`colocated_document_vm_key_resolver`] over a `DualLayerResolver` sharing an
    /// in-memory DHT + cache, resolves a registered DID's `#active` key and
    /// returns `None` for an unknown DID — proving it is the REAL
    /// document-derived resolver, not the constant-`None` stub.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn self_host_supervisor_keyresolver_resolves_active_key() {
        let dht = Arc::new(InMemoryDhtClient::new());
        let cache = Arc::new(DidCache::new());

        // Register a DID document into the shared in-memory DHT.
        let (did, active_public) = seed_self_host_identity(&dht).await;

        // Build the co-located participant resolver over the SHARED cache + DHT,
        // exactly as the production `host_site` path wires it.
        let resolver = Arc::new(scp_identity::DualLayerResolver::without_healing(
            Arc::new(scp_identity::resolver::NoOpRelayQuerier),
            Arc::clone(&dht),
            Arc::clone(&cache),
            Vec::new(),
        ));
        let key_resolver =
            colocated_document_vm_key_resolver(resolver, tokio::runtime::Handle::current());

        // A real resolver returns the document's #active key (NOT the None stub).
        let active_result = tokio::task::spawn_blocking({
            let key_resolver = Arc::clone(&key_resolver);
            let did = did.clone();
            move || key_resolver(&scp_did::DID::from(did), scp_did::SigningKeyId::Active)
        })
        .await
        .expect("resolver task joins");
        assert_eq!(
            active_result,
            Some(active_public),
            "the co-located KeyResolver must resolve the registered DID's #active \
             key (proves it is the real document-derived resolver, not |_,_| None)"
        );

        // An unknown DID fails closed (None) — also proving it is not a constant
        // that returns the same key for every input.
        let unknown_pk: [u8; 32] = [0x44; 32];
        let unknown_did = scp_identity::did_from_ed25519_public_key(&unknown_pk);
        let unknown = tokio::task::spawn_blocking({
            let key_resolver = Arc::clone(&key_resolver);
            move || {
                key_resolver(
                    &scp_did::DID::from(unknown_did),
                    scp_did::SigningKeyId::Active,
                )
            }
        })
        .await
        .expect("resolver task joins");
        assert!(
            unknown.is_none(),
            "an unknown DID must resolve to None (fail closed)"
        );
    }

    /// FINDING 1 (BLOCKER) regression: the co-located `KeyResolver` must resolve
    /// when invoked on a CURRENT-THREAD tokio runtime — the flavor a bare
    /// `#[tokio::test]` (and a current-thread-driven Supervisor) provides.
    ///
    /// The governance engine invokes the resolver synchronously while the
    /// Supervisor's runtime is ambient. The old bridge gated solely on
    /// `Handle::try_current().is_ok()` and then called `block_in_place`, which is
    /// MULTI-THREAD-ONLY and PANICS on a current-thread runtime — silently
    /// failing the vote instead of verifying it. This test calls the resolver
    /// DIRECTLY on the current-thread runtime's thread (no `spawn_blocking`
    /// hop-off to a multi-thread pool), so it exercises the current-thread
    /// branch: it MUST return `Some(expected_key)` without panicking. Against the
    /// pre-fix code this test panics; with the dedicated-thread bridge it passes.
    #[tokio::test]
    async fn colocated_document_vm_key_resolver_resolves_on_current_thread_runtime() {
        let dht = Arc::new(InMemoryDhtClient::new());
        let cache = Arc::new(DidCache::new());

        // Register a DID document into the shared in-memory DHT.
        let (did, active_public) = seed_self_host_identity(&dht).await;

        // Build the co-located participant resolver over the SHARED cache + DHT,
        // exactly as the production `host_site` path wires it. `Handle::current()`
        // here is the bare-`#[tokio::test]` CURRENT-THREAD runtime handle.
        let resolver = Arc::new(scp_identity::DualLayerResolver::without_healing(
            Arc::new(scp_identity::resolver::NoOpRelayQuerier),
            Arc::clone(&dht),
            Arc::clone(&cache),
            Vec::new(),
        ));
        let key_resolver =
            colocated_document_vm_key_resolver(resolver, tokio::runtime::Handle::current());

        // Invoke DIRECTLY on the current-thread runtime's thread — the path that
        // panicked under the old `block_in_place` gate. Must resolve, not panic.
        let active_result = key_resolver(&scp_did::DID::from(did), scp_did::SigningKeyId::Active);
        assert_eq!(
            active_result,
            Some(active_public),
            "the co-located KeyResolver must resolve the registered DID's #active \
             key when invoked on a current-thread runtime (proves the BLOCKER fix: \
             the current-thread regime drives the resolve on a dedicated thread \
             instead of panicking in block_in_place)"
        );
    }
}
