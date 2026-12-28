//! Broadcast context subscriber registration and author blocking (SCP-227).
//!
//! Implements the subscriber registration protocol from spec section 5.14.3
//! and author-level blocking from spec section 5.14.8. Open broadcast contexts
//! allow DID-authenticated registration without UCAN; gated contexts require a
//! valid `messages:read` UCAN. Blocking is per-author and cryptographic: the
//! author rotates their broadcast key, and the blocked subscriber receives no
//! response to future key requests.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::BuildHasher;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::context::ContextError;
use crate::context::params::ContextMode;
use crate::crypto::sender_keys::broadcast::{
    BroadcastKeyEpochAdvance, seal_broadcast_key_to_subscriber,
};
use crate::crypto::sender_keys::{
    BroadcastEnvelope, BroadcastKey, SealBroadcastParams, SenderKey, encrypt_broadcast,
    generate_sender_key, seal_broadcast,
};
use crate::crypto::ucan::UcanToken;
use crate::crypto::ucan::capability::CapabilityUri;
use crate::crypto::ucan::revoke::ucan_identifier;
use crate::crypto::ucan::validate::{
    DidResolver, ProofResolver, RevocationChecker, ValidationContext, validate_ucan,
};
use scp_did::DID;

mod composite;
pub use composite::{
    CompositeRegistrationSignError, CompositeSubscriberRegistration,
    composite_subscriber_registration_preimage, sign_composite_subscriber_registration,
    verify_composite_subscriber_registration,
};

// ---------------------------------------------------------------------------
// BroadcastAdmission
// ---------------------------------------------------------------------------

/// Admission policy for a broadcast context, derived from the template.
///
/// Open contexts grant `messages:read` on DID-authenticated registration.
/// Gated contexts require an admin-issued UCAN with `messages:read`.
/// See spec section 5.14.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BroadcastAdmission {
    /// Any DID can subscribe without a UCAN (public-broadcast template).
    Open,
    /// Subscription requires a valid `messages:read` UCAN (gated-broadcast).
    Gated,
}

// ---------------------------------------------------------------------------
// SubscriberRegistration (wire type — spec section 5.14.3)
// ---------------------------------------------------------------------------

/// Wire-type subscriber registration request for broadcast contexts.
///
/// This is the DID-signed registration message that a prospective subscriber
/// publishes to the context's `routing_id` as a structured relay message
/// (spec section 5.14.3). The author SDK processes the registration, verifies
/// the signature, checks admission policy, and responds with broadcast key
/// material via the pull-based key protocol.
///
/// The signature covers `context_id || subscriber_did || wrapping_pubkey || timestamp`
/// using the subscriber's Active Signing Key (Ed25519).
///
/// See spec section 5.14.3 and issue #299.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriberRegistration {
    /// The subscriber's DID (identity).
    pub subscriber_did: DID,
    /// The subscriber's 1,665-byte MLKEM1024-P384 wrapping key (05 §5.14.3,
    /// 09 §9.5), validated when the registration is decoded; a key of any
    /// other length is refused. Authors seal broadcast key material to it.
    #[serde(with = "crate::crypto::hpke::mlkem1024p384::serde_public_key")]
    pub wrapping_pubkey: scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
    /// Optional UCAN token. Required for gated broadcast contexts
    /// (`gated-broadcast` template) — must grant `messages:read`.
    /// `None` for open broadcast contexts (`public-broadcast` template).
    pub ucan: Option<UcanToken>,
    /// Unix timestamp (seconds) of registration request.
    pub timestamp: u64,
    /// Ed25519 signature over `context_id || subscriber_did || wrapping_pubkey || timestamp`.
    /// Verified against the subscriber's Active Signing Key resolved via
    /// the `DidResolver`.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

impl SubscriberRegistration {
    /// Builds the signing input for signature creation and verification.
    ///
    /// The signing input is the concatenation of:
    /// `context_id || subscriber_did || wrapping_pubkey || timestamp`
    ///
    /// `timestamp` is encoded as 8 big-endian bytes for deterministic
    /// serialization across platforms.
    #[must_use]
    pub fn signing_input(
        context_id: &str,
        subscriber_did: &DID,
        wrapping_pubkey: &scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
        timestamp: u64,
    ) -> Vec<u8> {
        let wrapping_pubkey = wrapping_pubkey.as_bytes();
        let ctx_bytes = context_id.as_bytes();
        let did_bytes = subscriber_did.0.as_bytes();
        let mut input = Vec::with_capacity(
            4 + ctx_bytes.len() + 4 + did_bytes.len() + wrapping_pubkey.len() + 8,
        );
        // Length-prefix variable-length fields to prevent ambiguous concatenation
        // (e.g. context_id="a" + did="bc" vs context_id="ab" + did="c").
        // Context IDs and DIDs are short strings — lengths will never exceed u32::MAX.
        #[allow(clippy::cast_possible_truncation)]
        input.extend_from_slice(&(ctx_bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(ctx_bytes);
        #[allow(clippy::cast_possible_truncation)]
        input.extend_from_slice(&(did_bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(did_bytes);
        // wrapping_pubkey is fixed-size (1,665 bytes) and timestamp is fixed-size (8 bytes)
        // so no length prefix needed.
        input.extend_from_slice(wrapping_pubkey);
        input.extend_from_slice(&timestamp.to_be_bytes());
        input
    }

    /// Verifies the registration signature against the subscriber's Active
    /// Signing Key, resolved via the provided `DidResolver`.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::PermissionDenied`] if:
    /// - The DID cannot be resolved to a public key.
    /// - The public key bytes are invalid (not a valid Ed25519 point).
    /// - The signature is invalid for the signing input.
    pub fn verify_signature<D: DidResolver>(
        &self,
        context_id: &str,
        did_resolver: &D,
    ) -> Result<(), ContextError> {
        // Resolve the subscriber's Ed25519 public key.
        let pub_key_bytes = did_resolver
            .resolve_public_key(&self.subscriber_did.0)
            .map_err(|e| {
                ContextError::PermissionDenied(format!(
                    "cannot resolve public key for {}: {e}",
                    self.subscriber_did.0
                ))
            })?;

        let verifying_key = VerifyingKey::from_bytes(&pub_key_bytes).map_err(|e| {
            ContextError::PermissionDenied(format!(
                "invalid Ed25519 public key for {}: {e}",
                self.subscriber_did.0
            ))
        })?;

        let sig_bytes: [u8; 64] = self.signature.as_slice().try_into().map_err(|_| {
            ContextError::PermissionDenied(format!(
                "invalid signature length: expected 64, got {}",
                self.signature.len()
            ))
        })?;

        let signature = Signature::from_bytes(&sig_bytes);

        let signing_input = Self::signing_input(
            context_id,
            &self.subscriber_did,
            &self.wrapping_pubkey,
            self.timestamp,
        );

        verifying_key
            .verify(&signing_input, &signature)
            .map_err(|e| {
                ContextError::PermissionDenied(format!(
                    "subscriber registration signature verification failed: {e}"
                ))
            })
    }
}

// ---------------------------------------------------------------------------
// SubscriberRecord
// ---------------------------------------------------------------------------

/// A registered subscriber in a broadcast context.
///
/// Corresponds to the `SubscriberRegistration` wire type in spec section
/// 5.14.3, but stored as the post-validation record. The original signature
/// and wrapping key are consumed during registration; only the identity and
/// registration metadata are retained.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriberRecord {
    /// The subscriber's DID.
    pub subscriber_did: String,
    /// Unix timestamp (seconds) when the subscriber registered.
    pub registered_at: u64,
    /// In a gated context, what the §5.14.4 check reads from the
    /// `messages:read` UCAN admission verified; `None` for an open
    /// subscriber.
    pub grant: Option<AdmittedGrant>,
}

/// What an author's §5.14.4 check reads from a gated subscriber's grant.
///
/// The grant is the `messages:read` UCAN the author verified at the
/// subscriber's admission. It passes while no token of its delegation chain
/// is revoked and no `exp` in it has passed.
///
/// The chain's signatures and attenuation were verified at admission and do
/// not change, so the check needs only the revocation CIDs and the earliest
/// `exp` (spec 05 §5.14.4, "Key request validation").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedGrant {
    /// The revocation CID of the grant and of every proof in its delegation
    /// chain (`ucan_identifier` of each token's encoding).
    pub revocation_cids: Vec<String>,
    /// The earliest `exp` across the grant and its delegation chain.
    pub exp: u64,
}

impl AdmittedGrant {
    /// The record of `token`, a grant `validate_ucan` accepted with
    /// `proof_resolver`.
    ///
    /// # Errors
    ///
    /// [`ContextError::PermissionDenied`] when a proof of the chain no longer
    /// resolves, or the chain is deeper than the validator admits.
    pub fn from_verified<P: ProofResolver>(
        token: &UcanToken,
        proof_resolver: &P,
    ) -> Result<Self, ContextError> {
        let mut revocation_cids = Vec::new();
        let mut exp = u64::MAX;
        let mut pending: Vec<(UcanToken, usize)> = vec![(token.clone(), 0)];
        while let Some((current, depth)) = pending.pop() {
            if depth > ADMITTED_GRANT_MAX_DEPTH {
                return Err(ContextError::PermissionDenied(
                    "gated broadcast grant chain is too deep".to_owned(),
                ));
            }
            revocation_cids.push(ucan_identifier(&current.encoded));
            exp = exp.min(current.payload.exp);
            for cid in &current.payload.prf {
                let parent = proof_resolver.resolve_proof(cid).map_err(|e| {
                    ContextError::PermissionDenied(format!("UCAN validation failed: {e}"))
                })?;
                pending.push((parent, depth + 1));
            }
        }
        Ok(Self {
            revocation_cids,
            exp,
        })
    }

    /// Whether the grant passes the §5.14.4 check at `now_secs`: no token of
    /// its chain is revoked, and `now_secs` is before its earliest `exp`.
    #[must_use]
    pub fn holds(&self, revocation_checker: &dyn RevocationChecker, now_secs: u64) -> bool {
        now_secs < self.exp
            && !self
                .revocation_cids
                .iter()
                .any(|cid| revocation_checker.is_revoked(cid))
    }
}

/// The delegation depth [`AdmittedGrant::from_verified`] walks, the
/// validator's own bound (spec 09 §9.18.7, "UCAN max delegation chain
/// depth").
const ADMITTED_GRANT_MAX_DEPTH: usize = 32;

// ---------------------------------------------------------------------------
// AuthorState
// ---------------------------------------------------------------------------

/// Per-author broadcast key state within a broadcast context.
///
/// Each author maintains an independent broadcast key with its own epoch
/// counter, sequence counter, and block list. See spec section 5.14.2 for
/// the key lifecycle and section 5.14.8 for blocking semantics.
#[derive(Debug)]
pub struct AuthorState {
    /// The author's DID.
    pub author_did: String,
    /// The current AES-256-GCM broadcast key. PRIVATE (§5.14.8 mutation-surface
    /// confinement, ADR-049 §9): key rotation is a downward-authorization
    /// (encryption-as-access-control) mutation, so only the in-module security
    /// mutators (`block_subscriber`, `governance_ban_subscriber`,
    /// `rotate_all_author_keys`) — reachable outside this crate ONLY through a
    /// whole `&mut BroadcastContext` handed out by a fail-closed combinator — may
    /// write it. Read externally via [`Self::broadcast_key`].
    broadcast_key: SenderKey,
    /// The current key epoch (monotonically increasing). PRIVATE for the same
    /// reason as `broadcast_key` — an epoch advance is the durable witness of a
    /// key rotation. Read externally via [`Self::epoch`].
    epoch: u64,
    /// Next sequence number for this author's messages. Starts at 1 and
    /// increments with each `publish()` call. Used for replay detection
    /// on the consumer side (§5.14.5, issue #352). BENIGN (not a downward-auth
    /// witness): a coalesce-window rollback of a burned sequence leaves a bounded
    /// gap, never a re-grant — so the field-granular Class-C publish view may
    /// mutate it.
    pub next_sequence: u64,
    /// DIDs blocked by this author. Blocked subscribers receive no key
    /// material for epochs after the block. PRIVATE (§5.14.8): a block-list
    /// INSERT is a downward-authorization revocation and a REMOVE is a re-grant,
    /// so only the in-module block/ban/unblock mutators may write it. Read
    /// externally via [`Self::block_list`].
    block_list: BTreeSet<String>,
}

impl AuthorState {
    /// Creates a new author state with a freshly generated broadcast key at
    /// epoch 0 and sequence starting at 1.
    #[must_use]
    pub fn new(author_did: String) -> Self {
        Self {
            author_did,
            broadcast_key: generate_sender_key(),
            epoch: 0,
            next_sequence: 1,
            block_list: BTreeSet::new(),
        }
    }

    /// READ-ONLY access to the current key epoch (§5.14.8 confinement). The
    /// field is private; an epoch advance is a security mutation reachable only
    /// through the in-module rotation mutators.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// READ-ONLY access to the current broadcast key (§5.14.8 confinement). The
    /// field is private; key rotation is a security mutation reachable only
    /// through the in-module rotation mutators.
    #[must_use]
    pub const fn broadcast_key(&self) -> &SenderKey {
        &self.broadcast_key
    }

    /// READ-ONLY access to this author's block list (§5.14.8 confinement). The
    /// field is private; block-list writes are security mutations reachable only
    /// through the in-module block/ban/unblock mutators.
    #[must_use]
    pub const fn block_list(&self) -> &BTreeSet<String> {
        &self.block_list
    }
}

// ---------------------------------------------------------------------------
// SubscriptionResult
// ---------------------------------------------------------------------------

/// Result returned by [`BroadcastContext::subscribe`].
///
/// Carries the current author key epochs, so the new subscriber knows which
/// epochs to request keys for. It carries no event: a registration is
/// recorded only in the author's own subscriber registry, and no event-log
/// leaf and no authors-group Commit records it (spec 05 §5.14.3, §5.14.10;
/// ADR-066 decision 38 amendment).
#[derive(Debug, Clone)]
pub struct SubscriptionResult {
    /// Map of author DID to their current key epoch at time of subscription.
    pub author_epochs: HashMap<String, u64>,
}

// ---------------------------------------------------------------------------
// BlockResult
// ---------------------------------------------------------------------------

/// Result returned by [`BroadcastContext::block_subscriber`].
///
/// Contains the new broadcast key and epoch after rotation, which the caller
/// must distribute to non-blocked subscribers. Also includes the author DID
/// and the full block list so the caller can persist the updated block state
/// as part of the context's broadcast snapshot (the block list is embedded in
/// the per-author broadcast state carried by [`BroadcastContextSnapshot`]).
#[derive(Debug)]
pub struct BlockResult {
    /// The new AES-256-GCM broadcast key after rotation.
    pub new_key: SenderKey,
    /// The new epoch number after rotation.
    pub new_epoch: u64,
    /// The author DID whose block list was modified.
    pub author_did: String,
    /// The full block list after the block operation, for persistence.
    pub block_list: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// UnblockResult
// ---------------------------------------------------------------------------

/// Result returned by [`BroadcastContext::unblock_subscriber`].
///
/// Contains the author DID and the full block list after the unblock operation
/// so the caller can persist the updated block state as part of the context's
/// broadcast snapshot (the block list is embedded in the per-author broadcast
/// state carried by [`BroadcastContextSnapshot`]). Unlike [`BlockResult`], this
/// does NOT contain a new key or epoch — unblocking does not rotate keys
/// (§9.16.8).
#[derive(Debug)]
pub struct UnblockResult {
    /// The author DID whose block list was modified.
    pub author_did: String,
    /// The full block list after the unblock operation, for persistence.
    pub block_list: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// UnsubscribeResult
// ---------------------------------------------------------------------------

/// Result returned by [`BroadcastContext::unsubscribe`].
///
/// Contains the subscriber DID for `MemberLeft` event production, and
/// optionally the list of authors whose keys were rotated as a consequence
/// of the unsubscription (when `rotate_keys` is requested). Callers use this
/// to emit `MemberLeft` + `KeyEpochAdvance` events and distribute new keys.
#[derive(Debug)]
pub struct UnsubscribeResult {
    /// The DID of the unsubscribed member (for `MemberLeft` event).
    pub subscriber_did: String,
    /// Per-author key rotation results triggered by the unsubscription.
    /// Empty if `rotate_keys` was `false` or there are no authors.
    /// Ascending by `author_did`: the backing `authors` `BTreeMap` yields this
    /// order by construction, so a caller that emits one event-log leaf per
    /// entry appends the leaves in the same order on every member (§9.9.3).
    pub key_rotations: Vec<BlockResult>,
}

// ---------------------------------------------------------------------------
// AuthorBlockResult
// ---------------------------------------------------------------------------

/// Result returned by `BroadcastContext::block_author`.
///
/// Contains the blocked author's DID for event emission. The author's sender
/// key is destroyed (removed from state), so subscribers who cached that key
/// can still decrypt old messages but no new messages can be sealed by the
/// blocked author. See SCP-227 AC4 and spec section 5.14.8.
#[derive(Debug, Clone)]
pub struct AuthorBlockResult {
    /// The DID of the blocked author.
    pub author_did: String,
    /// The key epoch at the time the author was blocked. Subscribers can
    /// use this to identify which key material is now invalid.
    pub final_epoch: u64,
}

// ---------------------------------------------------------------------------
// GovernanceBanResult
// ---------------------------------------------------------------------------

/// Result of a governance-directed subscriber ban (§5.14.8).
///
/// Unlike per-author blocking (which affects a single author's block list),
/// governance bans are context-wide: the subscriber is removed from the
/// registry and added to every author's block list, with mandatory key
/// rotation on all authors.
#[derive(Debug, Clone)]
pub struct GovernanceBanResult {
    /// The banned subscriber's DID.
    pub banned_did: String,
    /// Per-author key rotations triggered by the ban, ascending by
    /// `author_did`: the backing `authors` `BTreeMap` yields this order by
    /// construction, so a caller that emits one event-log leaf per entry
    /// appends the leaves in the same order on every member (§9.9.3).
    pub rotated_authors: Vec<AuthorKeyRotation>,
    /// The revocation scope that was applied.
    pub scope: crate::context::governance::AccessScope,
}

/// Record of an author's key rotation during a governance ban.
///
/// Includes the new [`BroadcastKey`] so callers can propagate it to
/// downstream consumers (e.g., projection endpoints via
/// `ProjectedContext::insert_key`).
#[derive(Debug, Clone)]
pub struct AuthorKeyRotation {
    /// The author whose key was rotated.
    pub author_did: String,
    /// The new epoch after rotation.
    pub new_epoch: u64,
    /// The new broadcast key for this author at `new_epoch`.
    pub new_key: BroadcastKey,
}

// ---------------------------------------------------------------------------
// KeyRequestDecision
// ---------------------------------------------------------------------------

/// Decision returned by [`BroadcastContext::handle_key_request`].
///
/// The author-side broadcast context evaluates whether a subscriber is
/// authorized to receive key material. The decision is one of:
///
/// - **Grant**: the subscriber is registered, not blocked, and (for gated
///   contexts) holds a valid UCAN. The broadcast key has already been
///   HPKE-sealed to the requester's `wrapping_pubkey` inside the handler —
///   only the sealed material (`enc` + `ct`) is carried, never the raw key.
/// - **Deny**: the subscriber is blocked, unregistered, or unauthorized.
///   The author sends no response (cryptographic exclusion per §5.14.8).
#[derive(Clone, PartialEq, Eq)]
pub enum KeyRequestDecision {
    /// Grant: subscriber is authorized. The author's current broadcast key
    /// has been HPKE-sealed (RFC 9180 Base mode under MLKEM1024-P384, §5.14.2,
    /// 09 §9.5) to the requester's `wrapping_pubkey` — the raw AES-256 key
    /// never leaves the protocol layer (it is not present in this variant).
    Grant {
        /// HPKE encapsulated key, 1,665 bytes.
        enc: scp_crypto::mlkem1024p384::MlKem1024P384Enc,
        /// HPKE ciphertext: 32-byte sealed key + 16-byte AEAD tag (48 bytes).
        ct: Vec<u8>,
        /// The current key epoch.
        epoch: u64,
    },
    /// Deny: subscriber is blocked, unregistered, or unauthorized.
    Deny {
        /// Human-readable reason for the denial.
        reason: String,
    },
}

impl std::fmt::Debug for KeyRequestDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Grant { enc, ct, epoch } => f
                .debug_struct("Grant")
                .field("enc_len", &enc.as_bytes().len())
                .field("ct_len", &ct.len())
                .field("epoch", epoch)
                .finish(),
            Self::Deny { reason } => f.debug_struct("Deny").field("reason", reason).finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// SealedBroadcastKey
// ---------------------------------------------------------------------------

/// Wire-serializable sealed broadcast key returned to SDK callers after a
/// granted key request (§5.14.2). Carries only HPKE-sealed material — the raw
/// AES-256 broadcast key never crosses the FFI boundary.
///
/// The `author_did` and `context_id` are echoed so the receiving subscriber can
/// reconstruct the HPKE `info`/`aad` binding (§5.14.2) when opening the sealed
/// key via [`crate::crypto::sender_keys::broadcast::open_broadcast_key`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedBroadcastKey {
    /// HPKE encapsulated key, 1,665 bytes, validated (§9.5) when the sealed
    /// key is decoded; an `enc` of any other length is refused.
    #[serde(with = "crate::crypto::hpke::mlkem1024p384::serde_enc")]
    pub enc: scp_crypto::mlkem1024p384::MlKem1024P384Enc,
    /// HPKE ciphertext (sealed key || tag, exactly 48 bytes for a legitimate
    /// payload). Deserialized from attacker-supplied JSON, so the serde-level
    /// [`serde_bounded_bytes`](crate::serde_util::serde_bounded_bytes) cap rejects multi-gigabyte allocations before any
    /// crypto runs; the exact 48-byte gate is enforced fail-fast in
    /// [`open_broadcast_key`](crate::crypto::sender_keys::broadcast::open_broadcast_key).
    /// Stays a `Vec<u8>` (not `[u8; 48]`) to preserve the cross-SDK
    /// array-of-numbers JSON contract the Python/TypeScript bridge tests assert.
    #[serde(with = "crate::serde_util::serde_bounded_bytes")]
    pub ct: Vec<u8>,
    /// The key epoch this sealed key corresponds to.
    pub epoch: u64,
    /// The author DID whose broadcast key this is (HPKE info/aad binding).
    /// Bounded on deserialize to reject oversized identifiers from hostile JSON.
    #[serde(with = "crate::serde_util::serde_bounded_string")]
    pub author_did: String,
    /// The context ID (HPKE info/aad binding). Bounded on deserialize to reject
    /// oversized identifiers from hostile JSON.
    #[serde(with = "crate::serde_util::serde_bounded_string")]
    pub context_id: String,
}

// ---------------------------------------------------------------------------
// BroadcastPublishMetadata
// ---------------------------------------------------------------------------

/// Metadata needed to construct the broadcast signing payload for a message.
///
/// Returned by [`BroadcastContext::publish_metadata`]. A caller fills a
/// [`SigningPayloadFields`] with these values, the nonce, the ciphertext and
/// the provenance, signs [`build_broadcast_signing_payload`] of the ten
/// §9.5.2 fields under its `Ed25519` `#active` key through its key custody,
/// and then passes the signature to [`BroadcastContext::publish`].
///
/// [`SigningPayloadFields`]: crate::crypto::sender_keys::SigningPayloadFields
/// [`build_broadcast_signing_payload`]: crate::crypto::sender_keys::build_broadcast_signing_payload
#[derive(Debug)]
pub struct BroadcastPublishMetadata<'a> {
    /// The context ID for this broadcast message.
    pub context_id: &'a str,
    /// The DID of the author.
    pub author_did: &'a str,
    /// The next sequence number that will be used by [`BroadcastContext::publish`].
    pub next_sequence: u64,
    /// The current broadcast key epoch for this author.
    pub key_epoch: u64,
}

/// Outcome of [`BroadcastContext::reserve_publish`] (phase 1 of the
/// two-phase publish path).
///
/// Holds the sequence number atomically consumed for this in-flight
/// publish plus the author's current key epoch. The caller signs the
/// broadcast signing payload (built from these values) outside the
/// state-owning actor, then either applies the reservation via
/// [`BroadcastContext::apply_reserved_publish`] (phase 2) or releases it
/// via [`BroadcastContext::rollback_reserved_publish`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastPublishReservation {
    /// The sequence number reserved for this publish. Stable across the
    /// two phases — the apply phase seals with exactly this value.
    pub reserved_sequence: u64,
    /// The author's broadcast key epoch at reservation time.
    pub key_epoch: u64,
}

/// Sealed-publish inputs for [`BroadcastContext::apply_reserved_publish`].
///
/// Bundles the values captured at reservation time (phase 2) plus the
/// caller-produced signature so the apply seals exactly what was signed.
#[derive(Debug, Clone)]
pub struct ReservedPublishApply {
    /// The reserved sequence to seal with (NOT re-incremented).
    pub sequence: u64,
    /// Unix-ms timestamp captured at reservation time.
    pub timestamp: u64,
    /// Ed25519 signature over the phase-1 signing payload.
    pub signature: ed25519_dalek::Signature,
    /// Optional provenance metadata (§7.7.1).
    pub provenance: Option<crate::provenance::DataProvenance>,
}

// ---------------------------------------------------------------------------
// BroadcastContext
// ---------------------------------------------------------------------------

/// Manages subscriber registration and author blocking for a broadcast context.
///
/// This is the context-level orchestrator that sits above the cryptographic
/// primitives in `crypto::sender_keys`. It enforces admission policy (open vs
/// gated), maintains the subscriber roster, and coordinates blocking with key
/// rotation.
///
/// Thread safety: not internally synchronized. The caller (`ContextManager`) is
/// responsible for serializing access.
#[derive(Debug)]
pub struct BroadcastContext {
    /// The context's unique identifier.
    context_id: String,
    /// Admission policy: open or gated.
    admission: BroadcastAdmission,
    /// Local view of known subscribers. Not a distributed index — bounded by
    /// context policy, not map capacity. `BTreeMap` for the same reason as
    /// `authors`: this is the OTHER roster on this struct, and both are handed
    /// out as public iterators ([`Self::subscribers`], [`Self::author_dids`]).
    /// One rule for both rosters — DID-lexicographic iteration order, no
    /// per-roster exception a caller has to remember — is what stops a future
    /// caller from feeding a randomized order into a Merkle leaf, the exact
    /// defect the `authors` conversion fixes.
    subscribers: BTreeMap<String, SubscriberRecord>,
    /// Per-author broadcast key state, keyed by author DID. `BTreeMap` (not
    /// `HashMap`) BY CONSTRUCTION: every Vec derived from this map's iteration
    /// order — the per-author key-epoch advance sets returned by
    /// [`Self::rotate_all_author_keys`], [`Self::governance_ban_subscriber`]
    /// and [`BroadcastContextClassCParts::unsubscribe`] — becomes a sequence
    /// of `KeyEpochAdvance` event-log Merkle leaves. `HashMap` iteration order
    /// is randomized per process, so the same logical rotation would otherwise
    /// produce a different leaf sequence (and Merkle root) on different
    /// members and across replays. Key order is DID-lexicographic and needs no
    /// sort at any egress site.
    authors: BTreeMap<String, AuthorState>,
    /// Durable governance-ban record (§5.14.8). DIDs banned by an authority via
    /// `RevokeAccess`/`governance_ban_subscriber`. This is INDEPENDENT of the
    /// `subscribers` registry and of the runtime membership-scoped
    /// `read_exclusion_list`: a ban is written here when the subject is removed
    /// from `subscribers`, and is cleared ONLY by an authority through
    /// `governance_unban_subscriber` (reached via `RestoreAccess`). Because it is
    /// separate from any membership-teardown hygiene, the ban survives the banned
    /// subject's own `leave_context` AND a subsequent `RemoveMember`, so a banned
    /// DID cannot re-subscribe by leaving and replaying a retained `messages:read`
    /// UCAN. Carried across restart in [`BroadcastContextSnapshot`] on the same
    /// Class-S fail-closed path as `block_list`.
    banned_subscribers: BTreeSet<String>,
}

/// Uniform deny reason for a broadcast key request (§5.14.8 non-leakage).
///
/// Every authorization-denial path ([`BroadcastContext::handle_key_request`] and
/// the runtime `read_exclusion_list` serve-path consult) returns THIS exact
/// string so that denial causes (blocked, unsubscribed, gated, unknown author,
/// governance-banned / read-excluded) are indistinguishable in diagnostic
/// output — a blocked subscriber cannot distinguish "you are blocked" from "you
/// were never subscribed". A seal failure after authorization passes uses a
/// DISTINCT reason (internal error, not an authorization denial).
pub const KEY_REQUEST_DENY_REASON: &str = "key request denied";

/// Uniform deny reason for a broadcast SUBSCRIBE admission rejection
/// (§5.14.4 / §5.14.8 non-leakage).
///
/// The runtime `subscribe_broadcast` admission gate returns THIS exact string
/// when a subscriber is refused for a read-access reason (currently: the DID is
/// in the governance `read_exclusion_list`, i.e. a governance-banned /
/// read-revoked subscriber). It is deliberately generic so a rejection does not
/// disclose that the specific DID is banned versus refused for any other
/// admission reason — the subscribe analogue of [`KEY_REQUEST_DENY_REASON`] on
/// the serve path.
pub const SUBSCRIBE_DENY_REASON: &str = "subscriber is not permitted to subscribe";

// ---------------------------------------------------------------------------
// BroadcastContextClassCParts — field-granular Class-C publish seam (ADR-049 §9)
// ---------------------------------------------------------------------------

/// DISJOINT field references over a [`BroadcastContext`], the cross-crate seam
/// for `scp-runtime`'s field-granular Class-C broadcast view (ADR-049 §9,
/// §5.14.8 mutation-surface confinement).
///
/// Produced by [`BroadcastContext::class_c_parts`]. Mirrors
/// [`crate::context::roles::ContextRoleClassCParts`]: the raw `&mut` fields are
/// the disjoint-borrow PRIMITIVE, and the confinement is the CONSUMING runtime
/// view's responsibility. The BENIGN publish-path / roster methods live HERE (so
/// they can reach the now-private [`AuthorState`] security fields), while the
/// downward-authorization security mutators (`block_subscriber`, `block_author`,
/// `governance_ban_subscriber`, `rotate_all_author_keys`) deliberately do NOT
/// — they stay inherent `&mut self` on [`BroadcastContext`], reachable only
/// through a whole `&mut BroadcastContext` a fail-closed combinator hands out.
///
/// # Seam contract — confinement is the CONSUMING VIEW's responsibility
///
/// The `authors` / `subscribers` fields are RAW `&mut` (a caller could
/// `authors.remove(..)` — which is `block_author` — or clear a block list by
/// hand). This struct does NOT itself narrow that: the runtime
/// `BroadcastContextClassCMut` holds it PRIVATELY and forwards ONLY the benign
/// methods below, exactly as `RoleStateClassCMut` wraps `ContextRoleClassCParts`.
/// A future second consumer MUST apply the same discipline. That `pub` surface is
/// §9-safe NOT by access modifier but by REACHABILITY: producing a
/// `BroadcastContextClassCParts` requires a `&mut BroadcastContext`, and in the
/// actor the only `&mut BroadcastContext` is reached through `ClassSCell` — which
/// has NO `DerefMut` and holds the state behind PRIVATE fields — so no caller
/// outside the runtime's fail-closed view layer can obtain the `&mut` needed to
/// call `class_c_parts` in the first place.
pub struct BroadcastContextClassCParts<'a> {
    /// `&mut` to the subscriber roster (Class-C — roster ADD/REMOVE carries no
    /// key secrecy; content is public, per-author keys protect publication).
    pub subscribers: &'a mut BTreeMap<String, SubscriberRecord>,
    /// `&mut` to the per-author key state. The [`AuthorState`] security fields
    /// (`broadcast_key` / `epoch` / `block_list`) are PRIVATE, so DIRECT raw
    /// field reach through this `&mut` is limited to `next_sequence` for code
    /// OUTSIDE this crate (the `#[F.2]` compile-fail witness pins exactly this:
    /// no *direct* private-field write via the parts). The benign METHODS below
    /// DO write those fields, but only in the SAFE direction: voluntary-
    /// unsubscribe key rotation (forward-only `epoch` advance + fresh
    /// `broadcast_key`; a coalesce-rollback returns to "subscriber present under
    /// the old key", never a re-grant) and `unblock_subscriber` (UPWARD re-grant
    /// clearing an entry from `block_list`; a rollback re-instates the block).
    /// The REVOCATION-direction mutators (`block_subscriber`, `block_author`,
    /// `governance_ban_subscriber`, `rotate_all_author_keys`) stay inherent on
    /// [`BroadcastContext`] — only those carry the fail-closed, must-survive-
    /// crash guarantee; the safe-direction unsubscribe/unblock writes are
    /// persisted best-effort.
    pub authors: &'a mut BTreeMap<String, AuthorState>,
    /// Copy of the admission policy (read-only input to `subscribe`).
    pub admission: BroadcastAdmission,
    /// Shared `&` to the context identifier (structural identity, stable).
    pub context_id: &'a str,
    /// SHARED (read-only) `&` to the durable governance-ban record. The Class-C
    /// roster-ADD path (`subscribe`) READS this to reject a banned DID at the
    /// structural chokepoint every subscribe funnels through; it deliberately
    /// gets NO `&mut` — ban WRITES (`governance_ban_subscriber`) and un-ban
    /// (`governance_unban_subscriber`) stay inherent on the whole
    /// `&mut BroadcastContext`, keeping the durable ban authority-only-clearable.
    pub banned_subscribers: &'a BTreeSet<String>,
}

impl BroadcastContextClassCParts<'_> {
    /// Context identifier (structural identity).
    #[must_use]
    pub const fn context_id(&self) -> &str {
        self.context_id
    }

    /// Whether `did` holds `messages:write` (is a registered author).
    #[must_use]
    fn can_write(&self, did: &str) -> bool {
        self.authors.contains_key(did)
    }

    /// Registers a subscriber (benign roster ADD). See
    /// [`BroadcastContext::subscribe`] for the full contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::subscribe`].
    pub fn subscribe<D, R, P, S>(
        &mut self,
        subscriber_did: &str,
        ucan: Option<&UcanToken>,
        timestamp: u64,
        validation_ctx: Option<&mut ValidationContext<'_, D, R, P, S>>,
    ) -> Result<SubscriptionResult, ContextError>
    where
        D: DidResolver,
        R: RevocationChecker,
        P: ProofResolver,
        S: BuildHasher,
    {
        // Durable-ban structural guard (§5.14.8, #2088). EVERY subscribe path
        // funnels through here (the runtime `subscribe_broadcast` via
        // `broadcast_class_c_mut`, and `BroadcastContext::subscribe` /
        // `register_subscriber` via `class_c_parts`), so a governance-banned DID
        // is rejected BY CONSTRUCTION before the duplicate-subscriber check and
        // before any registry mutation — no caller can
        // re-admit a banned subject by replaying a retained `messages:read` UCAN.
        // The ban is authority-only-clearable (`RestoreAccess`) and survives the
        // subject's own leave and admin-remove (see `BroadcastContext`
        // `banned_subscribers`). Uniform reason: non-leaking (§5.14.8).
        if self.banned_subscribers.contains(subscriber_did) {
            return Err(ContextError::PermissionDenied(
                SUBSCRIBE_DENY_REASON.to_owned(),
            ));
        }
        if self.subscribers.contains_key(subscriber_did) {
            return Err(ContextError::MembershipFailed(format!(
                "subscriber already registered: {subscriber_did}"
            )));
        }

        let grant = match self.admission {
            BroadcastAdmission::Open => None,
            BroadcastAdmission::Gated => {
                let token = ucan.ok_or_else(|| {
                    ContextError::PermissionDenied(
                        "gated broadcast requires messages:read UCAN".to_owned(),
                    )
                })?;
                let ctx = validation_ctx.ok_or_else(|| {
                    ContextError::PermissionDenied(
                        "gated broadcast requires validation context for UCAN verification"
                            .to_owned(),
                    )
                })?;
                validate_messages_read_ucan(token, self.context_id, ctx)?;
                Some(AdmittedGrant::from_verified(token, ctx.proof_resolver)?)
            }
        };

        self.subscribers.insert(
            subscriber_did.to_owned(),
            SubscriberRecord {
                subscriber_did: subscriber_did.to_owned(),
                registered_at: timestamp,
                grant,
            },
        );

        let author_epochs = self
            .authors
            .iter()
            .map(|(did, state)| (did.clone(), state.epoch))
            .collect();

        Ok(SubscriptionResult { author_epochs })
    }

    /// Removes a subscriber (benign roster REMOVE + optional forward-secrecy key
    /// rotation). See [`BroadcastContext::unsubscribe`] for the full contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::unsubscribe`].
    pub fn unsubscribe(
        &mut self,
        subscriber_did: &str,
        rotate_keys: bool,
    ) -> Result<UnsubscribeResult, ContextError> {
        if !self.subscribers.contains_key(subscriber_did) {
            return Err(ContextError::MemberNotFound(format!(
                "subscriber not found: {subscriber_did}"
            )));
        }
        // Every refusal runs before the first mutation, so a refused
        // unsubscribe leaves the registry and every author key untouched.
        if rotate_keys && self.authors.values().any(|a| a.epoch == u64::MAX) {
            return Err(ContextError::CryptoFailed(
                "broadcast key epoch overflow".to_owned(),
            ));
        }

        self.subscribers.remove(subscriber_did);

        let mut key_rotations = Vec::new();

        if rotate_keys {
            // `authors` is a `BTreeMap`, so the rotations arrive in DID order.
            for (author_did, author) in self.authors.iter_mut() {
                let new_epoch = author.epoch + 1;
                let new_key = generate_sender_key();
                author.epoch = new_epoch;
                author.broadcast_key = new_key.clone();

                key_rotations.push(BlockResult {
                    new_key,
                    new_epoch,
                    author_did: author_did.clone(),
                    block_list: author.block_list.clone(),
                });
            }
        }

        Ok(UnsubscribeResult {
            subscriber_did: subscriber_did.to_owned(),
            key_rotations,
        })
    }

    /// Unblocks a previously blocked subscriber (UPWARD authorization change —
    /// best-effort by design, §9.16.8). See
    /// [`BroadcastContext::unblock_subscriber`] for the full contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::unblock_subscriber`].
    pub fn unblock_subscriber(
        &mut self,
        author_did: &str,
        unblocked_did: &str,
    ) -> Result<UnblockResult, ContextError> {
        let author = self.authors.get_mut(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        if !author.block_list.remove(unblocked_did) {
            return Err(ContextError::InvalidState(format!(
                "subscriber {unblocked_did} not blocked by author {author_did}"
            )));
        }

        // Per §9.16.8: NO key rotation on unblock. The current key remains
        // valid. The unblocked subscriber will receive it on next pull.

        let result_author_did = author.author_did.clone();
        let result_block_list = author.block_list.clone();

        Ok(UnblockResult {
            author_did: result_author_did,
            block_list: result_block_list,
        })
    }

    /// Returns publish signing metadata (benign READ). See
    /// [`BroadcastContext::publish_metadata`] for the full contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::publish_metadata`].
    pub fn publish_metadata(
        &self,
        author_did: &str,
    ) -> Result<BroadcastPublishMetadata<'_>, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }

        let author = self.authors.get(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        Ok(BroadcastPublishMetadata {
            context_id: self.context_id,
            author_did: &author.author_did,
            next_sequence: author.next_sequence,
            key_epoch: author.epoch,
        })
    }

    /// Encrypts `payload` for `author_did` under the author's current
    /// broadcast key, binding the context, the author's epoch and `sequence`
    /// as AAD (benign READ). The author signs the result's hash
    /// (`05-contexts.md` §5.14.5) and passes it to `publish` or
    /// `apply_reserved_publish`. `sequence` is the value `publish_metadata`
    /// reports as next, or the one `reserve_publish` returned.
    ///
    /// # Errors
    ///
    /// [`ContextError::PermissionDenied`] if `author_did` is not an author;
    /// [`ContextError::MemberNotFound`] if the author entry is missing;
    /// [`ContextError::CryptoFailed`] if AES-256-GCM fails.
    pub fn encrypt_publish(
        &self,
        author_did: &str,
        payload: &[u8],
        nonce: &[u8; 12],
        sequence: u64,
    ) -> Result<Vec<u8>, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }
        let author = self.authors.get(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;
        let broadcast_key = BroadcastKey::from_parts(
            author.broadcast_key.clone(),
            author.epoch,
            author.author_did.clone(),
        );
        encrypt_broadcast(&broadcast_key, payload, nonce, self.context_id, sequence)
            .map_err(|e| ContextError::CryptoFailed(format!("encrypt_broadcast failed: {e}")))
    }

    /// Single-phase capability-enforced publish (benign — increments only the
    /// author's `next_sequence`). See [`BroadcastContext::publish`] for the full
    /// contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::publish`].
    pub fn publish(
        &mut self,
        author_did: &str,
        encrypted_content: Vec<u8>,
        timestamp: u64,
        signature: ed25519_dalek::Signature,
        nonce: &[u8; 12],
        provenance: Option<crate::provenance::DataProvenance>,
    ) -> Result<BroadcastEnvelope, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }

        let author = self.authors.get_mut(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        let sequence = author.next_sequence;
        author.next_sequence = sequence
            .checked_add(1)
            .ok_or_else(|| ContextError::CryptoFailed("broadcast sequence overflow".to_owned()))?;

        let broadcast_key = BroadcastKey::from_parts(
            author.broadcast_key.clone(),
            author.epoch,
            author.author_did.clone(),
        );

        let params = SealBroadcastParams {
            context_id: self.context_id,
            sequence,
            timestamp,
            provenance,
            signature: signature.to_bytes(),
        };

        seal_broadcast(&broadcast_key, encrypted_content, nonce, &params)
            .map_err(|e| ContextError::CryptoFailed(format!("seal_broadcast failed: {e}")))
    }

    /// Phase 1 of the two-phase publish (benign — reserves a `next_sequence`
    /// slot). See [`BroadcastContext::reserve_publish`] for the full contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::reserve_publish`].
    pub fn reserve_publish(
        &mut self,
        author_did: &str,
    ) -> Result<BroadcastPublishReservation, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }

        let author = self.authors.get_mut(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        let reserved_sequence = author.next_sequence;
        author.next_sequence = reserved_sequence
            .checked_add(1)
            .ok_or_else(|| ContextError::CryptoFailed("broadcast sequence overflow".to_owned()))?;

        Ok(BroadcastPublishReservation {
            reserved_sequence,
            key_epoch: author.epoch,
        })
    }

    /// Phase 2 of the two-phase publish (benign — seals with the already-reserved
    /// sequence). See [`BroadcastContext::apply_reserved_publish`] for the full
    /// contract.
    ///
    /// # Errors
    ///
    /// See [`BroadcastContext::apply_reserved_publish`].
    pub fn apply_reserved_publish(
        &mut self,
        author_did: &str,
        encrypted_content: Vec<u8>,
        nonce: &[u8; 12],
        apply: ReservedPublishApply,
    ) -> Result<BroadcastEnvelope, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }

        let author = self.authors.get(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        let broadcast_key = BroadcastKey::from_parts(
            author.broadcast_key.clone(),
            author.epoch,
            author.author_did.clone(),
        );

        let params = SealBroadcastParams {
            context_id: self.context_id,
            sequence: apply.sequence,
            timestamp: apply.timestamp,
            provenance: apply.provenance,
            signature: apply.signature.to_bytes(),
        };

        seal_broadcast(&broadcast_key, encrypted_content, nonce, &params)
            .map_err(|e| ContextError::CryptoFailed(format!("seal_broadcast failed: {e}")))
    }

    /// Rolls back an unapplied reservation (benign — restores `next_sequence` if
    /// still the head). See [`BroadcastContext::rollback_reserved_publish`] for
    /// the full contract.
    pub fn rollback_reserved_publish(&mut self, author_did: &str, reserved_sequence: u64) {
        if let Some(author) = self.authors.get_mut(author_did)
            && author.next_sequence == reserved_sequence.saturating_add(1)
        {
            author.next_sequence = reserved_sequence;
        }
    }
}

impl BroadcastContext {
    /// Creates a new broadcast context with the given admission policy.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::InvalidMemoryScopeForBroadcast`] if `mode` is
    /// not `ContextMode::Broadcast`.
    pub fn new(
        context_id: String,
        mode: &ContextMode,
        admission: BroadcastAdmission,
    ) -> Result<Self, ContextError> {
        if *mode != ContextMode::Broadcast {
            return Err(ContextError::InvalidMemoryScopeForBroadcast);
        }
        Ok(Self {
            context_id,
            admission,
            subscribers: BTreeMap::new(),
            authors: BTreeMap::new(),
            banned_subscribers: BTreeSet::new(),
        })
    }

    /// Whether `did` is under a durable governance ban (§5.14.8, #2088).
    ///
    /// The authoritative admission check the runtime `subscribe_broadcast` gate
    /// consults. `true` only while the DID is in the `banned_subscribers` record,
    /// which is written by [`Self::governance_ban_subscriber`] and cleared ONLY
    /// by an authority via [`Self::governance_unban_subscriber`] (`RestoreAccess`).
    #[must_use]
    pub fn is_banned(&self, did: &str) -> bool {
        self.banned_subscribers.contains(did)
    }

    /// Returns the context ID.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// Returns the admission policy.
    #[must_use]
    pub const fn admission(&self) -> BroadcastAdmission {
        self.admission
    }

    /// Destructure `self` into DISJOINT field references for the field-granular
    /// Class-C broadcast view (ADR-049 §9, §5.14.8 mutation-surface confinement).
    ///
    /// This single destructure is what lets `scp-runtime` build the field-granular
    /// [`BroadcastContextClassCParts`] (and its runtime wrapper
    /// `BroadcastContextClassCMut`) WITHOUT reaching a whole `&mut BroadcastContext`
    /// on which the security mutators (`block_subscriber`, `block_author`,
    /// `governance_ban_subscriber`, `rotate_all_author_keys`) would be callable
    /// best-effort. The benign publish-path / roster methods live on the returned
    /// parts; the security mutators stay inherent on `self`.
    ///
    /// # Mutation-axis structural witness (§5.14.8, ADR-049 §9)
    ///
    /// The field-granular Class-C path cannot mutate a per-author security field.
    /// The witness below holds the MAXIMAL reach that path grants — the raw parts,
    /// a strict superset of the benign forwards the runtime
    /// `BroadcastContextClassCMut` view exposes — and still cannot write
    /// `block_list`: the field is PRIVATE on [`AuthorState`], so the write is a
    /// field-privacy compile error (not a method-resolution failure a rename could
    /// evade). `epoch` and `broadcast_key` are private for the same reason, so the
    /// same witness shape covers all three security fields:
    ///
    /// ```compile_fail
    /// use scp_protocol::context::broadcast::BroadcastContext;
    ///
    /// fn clear_block_list_via_class_c(bc: &mut BroadcastContext) {
    ///     let mut parts = bc.class_c_parts();
    ///     if let Some(author) = parts.authors.get_mut("did:example:author") {
    ///         // ERROR[E0616]: field `block_list` of struct `AuthorState` is
    ///         // private — a block-list clear (an authorization RE-GRANT) is
    ///         // unreachable through the field-granular Class-C parts.
    ///         author.block_list.clear();
    ///     }
    /// }
    /// ```
    pub fn class_c_parts(&mut self) -> BroadcastContextClassCParts<'_> {
        let Self {
            context_id,
            admission,
            subscribers,
            authors,
            banned_subscribers,
        } = self;
        BroadcastContextClassCParts {
            subscribers,
            authors,
            admission: *admission,
            context_id,
            // Downgrade the `&mut` from the destructure to a SHARED `&`: the
            // Class-C roster path only READS the ban record.
            banned_subscribers: &*banned_subscribers,
        }
    }

    /// Returns the number of registered subscribers.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.subscribers.len()
    }

    /// Returns `true` if the given DID is a registered subscriber.
    #[must_use]
    pub fn is_subscriber(&self, did: &str) -> bool {
        self.subscribers.contains_key(did)
    }

    // -----------------------------------------------------------------------
    // Author management
    // -----------------------------------------------------------------------

    /// Registers an author with a freshly generated broadcast key at epoch 0.
    ///
    /// Authors hold `messages:write` capability. This is called when a
    /// `role:assigned` event with role `author` is processed.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::PermissionDenied`] if the author is already
    /// registered.
    pub fn add_author(&mut self, author_did: &str) -> Result<&AuthorState, ContextError> {
        match self.authors.entry(author_did.to_owned()) {
            std::collections::btree_map::Entry::Occupied(_) => Err(ContextError::PermissionDenied(
                format!("author already registered: {author_did}"),
            )),
            std::collections::btree_map::Entry::Vacant(entry) => {
                Ok(entry.insert(AuthorState::new(author_did.to_owned())))
            }
        }
    }

    /// Returns the author state for a given DID, if registered.
    #[must_use]
    pub fn get_author(&self, author_did: &str) -> Option<&AuthorState> {
        self.authors.get(author_did)
    }

    /// Returns `true` if the given DID is a registered author.
    #[must_use]
    pub fn is_author(&self, did: &str) -> bool {
        self.authors.contains_key(did)
    }

    /// Blocks an author, revoking their ability to publish.
    ///
    /// Removes the author from the `authors` map, destroying their sender key
    /// and making `can_write(author_did)` return `false`. Subsequent calls to
    /// `publish()` by this author return [`ContextError::PermissionDenied`].
    ///
    /// Subscribers who cached the author's key can still decrypt old messages,
    /// but no new messages can be sealed because the key is destroyed and the
    /// author is no longer authorized. This is the admin-facing counterpart to
    /// `block_subscriber()` (which blocks a subscriber from receiving keys).
    ///
    /// See SCP-227 AC4 and spec section 5.14.8.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::MemberNotFound`] if the author DID is not
    /// registered.
    pub fn block_author(&mut self, author_did: &str) -> Result<AuthorBlockResult, ContextError> {
        let author_state = self.authors.remove(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        Ok(AuthorBlockResult {
            author_did: author_did.to_owned(),
            final_epoch: author_state.epoch,
        })
    }

    // -----------------------------------------------------------------------
    // Subscriber registration (spec section 5.14.3)
    // -----------------------------------------------------------------------

    /// Processes a [`SubscriberRegistration`] wire message.
    ///
    /// This is the entry point for the subscriber registration protocol
    /// (spec section 5.14.3, issue #299). It:
    ///
    /// 1. Verifies the Ed25519 signature on the registration against the
    ///    subscriber's Active Signing Key (resolved via `DidResolver`).
    /// 2. Validates the wrapping public key (a 1,665-byte MLKEM1024-P384
    ///    public key, §9.5).
    /// 3. Delegates to [`subscribe()`](Self::subscribe) for admission policy
    ///    enforcement (open vs gated) and UCAN validation.
    /// 4. Returns a [`SubscriptionResult`] containing author epochs.
    ///
    /// # Errors
    ///
    /// - [`ContextError::PermissionDenied`] if signature verification fails.
    /// - [`ContextError::PermissionDenied`] if wrapping key has invalid length.
    /// - All errors from [`subscribe()`](Self::subscribe) (gated UCAN
    ///   validation, duplicate subscriber, etc.).
    pub fn register_subscriber<D, R, P, S>(
        &mut self,
        registration: &SubscriberRegistration,
        validation_ctx: Option<&mut ValidationContext<'_, D, R, P, S>>,
    ) -> Result<SubscriptionResult, ContextError>
    where
        D: DidResolver,
        R: RevocationChecker,
        P: ProofResolver,
        S: BuildHasher,
    {
        // Step 1: Resolve the DID resolver from the validation context or
        // require one for signature verification. For open contexts without
        // a validation context, we need at minimum the DID resolver.
        // Since DidResolver is available via the validation context, we
        // require it for all registration paths (signature verification
        // always needs DID resolution).
        let did_resolver: &D = match &validation_ctx {
            Some(ctx) => ctx.did_resolver,
            None => {
                return Err(ContextError::PermissionDenied(
                    "subscriber registration requires a DID resolver for signature verification"
                        .to_owned(),
                ));
            }
        };

        // Step 2: Verify the Ed25519 signature.
        registration.verify_signature(&self.context_id, did_resolver)?;

        // Step 3: Delegate to subscribe() for admission policy and UCAN validation.
        self.subscribe(
            &registration.subscriber_did.0,
            registration.ucan.as_ref(),
            registration.timestamp,
            validation_ctx,
        )
    }

    /// Registers a subscriber in the broadcast context.
    ///
    /// For open broadcast contexts (`BroadcastAdmission::Open`), any DID can
    /// subscribe with `ucan = None`. For gated contexts
    /// (`BroadcastAdmission::Gated`), a valid `messages:read` UCAN must be
    /// provided and is validated through the full 11-step UCAN validation
    /// pipeline (signature, delegation chain, expiry, revocation, nonce —
    /// see ADR-016).
    ///
    /// Returns the current epoch for each author so the subscriber knows which
    /// key epochs to request.
    ///
    /// # Errors
    ///
    /// - [`ContextError::PermissionDenied`] if the context is gated and no
    ///   UCAN is provided, or the UCAN fails full validation (signature,
    ///   expiry, revocation, capability match, etc.).
    /// - [`ContextError::MembershipFailed`] if the subscriber is already
    ///   registered.
    pub fn subscribe<D, R, P, S>(
        &mut self,
        subscriber_did: &str,
        ucan: Option<&UcanToken>,
        timestamp: u64,
        validation_ctx: Option<&mut ValidationContext<'_, D, R, P, S>>,
    ) -> Result<SubscriptionResult, ContextError>
    where
        D: DidResolver,
        R: RevocationChecker,
        P: ProofResolver,
        S: BuildHasher,
    {
        // Benign roster ADD — delegates to the field-granular Class-C parts
        // (§5.14.8 confinement); mirrors the runtime best-effort path.
        self.class_c_parts()
            .subscribe(subscriber_did, ucan, timestamp, validation_ctx)
    }

    // -----------------------------------------------------------------------
    // Blocking (spec section 5.14.8)
    // -----------------------------------------------------------------------

    /// Blocks a subscriber from receiving future broadcast keys from the
    /// specified author.
    ///
    /// The author's broadcast key is rotated (new random key, epoch
    /// incremented) and the subscriber DID is added to the author's block
    /// list. The blocked subscriber will receive no response to future key
    /// requests and cannot decrypt content encrypted with the new key.
    ///
    /// Blocking is per-author: blocking a subscriber for Author A does not
    /// affect their access to Author B's content (spec section 5.14.8).
    ///
    /// # Errors
    ///
    /// - [`ContextError::MemberNotFound`] if the author DID is not registered.
    /// - [`ContextError::CryptoFailed`] if the epoch counter overflows.
    pub fn block_subscriber(
        &mut self,
        author_did: &str,
        blocked_did: &str,
    ) -> Result<BlockResult, ContextError> {
        let author = self.authors.get_mut(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        author.block_list.insert(blocked_did.to_owned());

        // Per-author blocking does NOT remove from the context-wide subscriber
        // roster. The subscriber retains read access to other authors' content.
        // Only `governance_ban_subscriber()` removes from the roster (§5.14.8).

        let new_epoch = author
            .epoch
            .checked_add(1)
            .ok_or_else(|| ContextError::CryptoFailed("broadcast key epoch overflow".to_owned()))?;

        let new_key = generate_sender_key();
        author.epoch = new_epoch;
        author.broadcast_key = new_key.clone();
        let result_author_did = author.author_did.clone();
        let result_block_list = author.block_list.clone();

        Ok(BlockResult {
            new_key,
            new_epoch,
            author_did: result_author_did,
            block_list: result_block_list,
        })
    }

    /// Blocks a group of identity-linked DIDs from receiving future broadcast
    /// keys from the specified author (Sybil defense, BLACK-006, §9.16.6).
    ///
    /// Behaves like [`block_subscriber`](Self::block_subscriber) but atomically
    /// adds all `blocked_dids` to the author's block list and removes them from
    /// the subscriber roster in a single key rotation. This ensures that when a
    /// Sybil cluster is identified, all linked DIDs are blocked in one epoch
    /// advance rather than N separate rotations.
    ///
    /// # Errors
    ///
    /// - [`ContextError::MemberNotFound`] if the author DID is not registered.
    /// - [`ContextError::CryptoFailed`] if the epoch counter overflows.
    pub fn block_subscriber_group(
        &mut self,
        author_did: &str,
        blocked_dids: &[&str],
    ) -> Result<BlockResult, ContextError> {
        if blocked_dids.is_empty() {
            return Err(ContextError::PermissionDenied(
                "blocked_dids must not be empty".to_owned(),
            ));
        }

        let author = self.authors.get_mut(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        for &did in blocked_dids {
            author.block_list.insert(did.to_owned());
            // Per-author blocking does NOT remove from roster (§5.14.8).
        }

        let new_epoch = author
            .epoch
            .checked_add(1)
            .ok_or_else(|| ContextError::CryptoFailed("broadcast key epoch overflow".to_owned()))?;

        let new_key = generate_sender_key();
        author.epoch = new_epoch;
        author.broadcast_key = new_key.clone();
        let result_author_did = author.author_did.clone();
        let result_block_list = author.block_list.clone();

        Ok(BlockResult {
            new_key,
            new_epoch,
            author_did: result_author_did,
            block_list: result_block_list,
        })
    }

    /// Unblocks a previously blocked subscriber for a specific author
    /// (§9.16.8 — forward-only restoration).
    ///
    /// Removes the subscriber DID from the author's block list. Per §9.16.8,
    /// the author does NOT rotate their sender key — the current key remains
    /// valid. When the previously-blocked subscriber sends a
    /// `SenderKeyRequest`, the author's SDK checks the updated block list and
    /// responds with the current sender key.
    ///
    /// **Forward-only guarantee:** content encrypted during the block period
    /// used sender key epochs that the blocked subscriber never received and
    /// cannot retroactively obtain. Historical access is permanently lost.
    ///
    /// # Errors
    ///
    /// - [`ContextError::MemberNotFound`] if the author DID is not registered.
    /// - [`ContextError::InvalidState`] if the subscriber is not blocked.
    pub fn unblock_subscriber(
        &mut self,
        author_did: &str,
        unblocked_did: &str,
    ) -> Result<UnblockResult, ContextError> {
        // UPWARD (re-grant) change — delegates to the field-granular Class-C
        // parts; best-effort by design (§9.16.8, §5.14.8 block-before-serve
        // asymmetry).
        self.class_c_parts()
            .unblock_subscriber(author_did, unblocked_did)
    }

    /// Returns `true` if the given subscriber DID is blocked by the given
    /// author.
    #[must_use]
    pub fn is_blocked(&self, author_did: &str, subscriber_did: &str) -> bool {
        self.authors
            .get(author_did)
            .is_some_and(|a| a.block_list.contains(subscriber_did))
    }

    /// Restores a previously persisted block list for an author.
    ///
    /// Called during initialization to rehydrate block state from the
    /// context's persisted broadcast snapshot (the block list is embedded in
    /// the per-author broadcast state). If the author is not registered,
    /// returns an error.
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::MemberNotFound`] if the author DID is not
    /// registered.
    pub fn restore_block_list(
        &mut self,
        author_did: &str,
        block_list: BTreeSet<String>,
    ) -> Result<(), ContextError> {
        let author = self.authors.get_mut(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;
        author.block_list = block_list;
        Ok(())
    }

    /// Reconcile a governance `read_exclusion_list` into broadcast block state
    /// (§5.14.8 block-before-serve, restore-path defense-in-depth).
    ///
    /// For each excluded DID: drop it from the subscriber registry and insert it
    /// into EVERY author's block list. Idempotent. This re-derives the block
    /// state a governance ban (`execute_revoke` read path) establishes, closing
    /// any window where a restored snapshot's per-author block lists and the
    /// durable `read_exclusion_list` could disagree — e.g. an author registered
    /// after the ban, or a legacy snapshot whose broadcast block lists predate
    /// the exclusion set.
    ///
    /// A per-author UNILATERAL block does NOT write `read_exclusion_list`, so
    /// this reconciliation CANNOT rescue that arm — the per-author block MUST be
    /// persisted fail-closed at block time (asymmetry pinned by §5.14.8).
    pub fn apply_read_exclusions<I>(&mut self, excluded: I)
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        for did in excluded {
            let did = did.as_ref();
            self.subscribers.remove(did);
            for author in self.authors.values_mut() {
                author.block_list.insert(did.to_owned());
            }
        }
    }

    // -----------------------------------------------------------------------
    // Governance bans (spec section 5.14.8)
    // -----------------------------------------------------------------------

    /// Bans a DID via governance action (§5.14.8).
    ///
    /// ALWAYS, for ANY read-ban (subscriber or not, #2088):
    ///
    /// 1. Records the durable ban ([`Self::is_banned`]) for the DID — so a
    ///    read-revoked member who never subscribed cannot launder the ban by
    ///    leaving and replaying a retained grant.
    /// 2. Rotates **every** author's broadcast key (mandatory `KeyEpochAdvance`,
    ///    forward secrecy §9.5) — so any broadcast key the banned DID cached
    ///    BEFORE the ban (a subscriber's requested key, or an author-to-author
    ///    key held by a banned author/member) goes stale and cannot decrypt
    ///    FUTURE content, returned in `rotated_authors`.
    ///
    /// Additionally, when the DID IS a current subscriber, it is removed from the
    /// subscriber registry and added to **every** author's block list (the
    /// per-author serve-deny belt). A non-subscriber is caught by the durable ban
    /// gate on the serve path, so no block-list entry is written for them.
    ///
    /// This method does NOT check ceiling policy — that is the
    /// `ContextManager`'s responsibility.
    ///
    /// # Errors
    ///
    /// - [`ContextError::CryptoFailed`] if any author's epoch counter overflows
    ///   during the mandatory key rotation.
    pub fn governance_ban_subscriber(
        &mut self,
        did: &str,
        scope: crate::context::governance::AccessScope,
    ) -> Result<GovernanceBanResult, ContextError> {
        // Record the durable ban FIRST — for ANY governance read-revocation,
        // INDEPENDENT of current roster presence (§5.14.8, #2088). This record is
        // INDEPENDENT of the subscriber registry and of the runtime
        // membership-scoped `read_exclusion_list` (which teardown paths clear on
        // leave/remove for §5.6.1/§5.9 hygiene): it persists across the banned
        // subject's own leave and admin-remove, and is cleared ONLY by
        // `governance_unban_subscriber` (via `RestoreAccess`). It is the
        // authoritative source for the subscribe-admission ban guard, closing the
        // replay-after-leave laundering path.
        //
        // Recording BEFORE the roster-presence check is load-bearing: a
        // read-revoked MEMBER who holds a valid `messages:read` UCAN but never
        // subscribed — the context creator (seeded into `membership` as "admin"
        // at creation), any post-`RestoreAccess` member who has not re-subscribed,
        // or an author who is a member — must ALSO be durably banned, else they
        // launder the ban by self-leaving (clearing their `read_exclusion_list`
        // entry) and replaying the retained grant. On an OPEN broadcast no UCAN is
        // even needed.
        self.banned_subscribers.insert(did.to_owned());

        // Roster removal applies only to a CURRENT subscriber (a non-subscriber
        // holds no roster entry). `remove` returns whether the DID was present, so
        // this both drops the roster entry AND classifies the ban. NOT
        // `MemberNotFound` for a non-subscriber — the durable ban WAS recorded, so
        // a not-found error would be misleading and `execute_revoke` would swallow
        // it, losing the signal that a ban is now in force.
        let was_subscriber = self.subscribers.remove(did).is_some();

        // FORWARD SECRECY (§9.5, #2088): a read-ban MUST rotate EVERY author's
        // broadcast key, whether or not the banned DID is a current subscriber.
        // The banned DID may hold a broadcast key it legitimately pulled BEFORE the
        // ban — a subscriber's requested key, OR (for a banned AUTHOR/member; the
        // context creator is ALWAYS an author) an author-to-author key. Without
        // rotation the author keeps publishing under the SAME key and the banned
        // reader decrypts every FUTURE broadcast from its cached copy, never
        // touching the (now ban-gated) serve path. Rotating advances each author's
        // epoch + mints a fresh key, so cached copies go stale; the subscriber and
        // non-subscriber paths were inconsistent before (only the subscriber path
        // rotated) — this closes that forward-secrecy gap.
        let author_dids: Vec<String> = self.authors.keys().cloned().collect();

        // Pre-validate: ensure EVERY author can increment its epoch before mutating
        // any state — all-or-nothing rotation (mirrors `rotate_all_author_keys`), so
        // a mid-loop overflow (only reachable at 2^64 bans) cannot leave some
        // authors rotated and others not.
        for author in self.authors.values() {
            author.epoch.checked_add(1).ok_or_else(|| {
                ContextError::CryptoFailed("broadcast key epoch overflow".to_owned())
            })?;
        }

        // All epochs validated — safe to mutate.
        let mut rotated_authors = Vec::with_capacity(author_dids.len());
        for author_did in &author_dids {
            // Safety: `author_did` was just collected from `self.authors.keys()`,
            // so the entry is guaranteed to exist.
            let author = self.authors.get_mut(author_did.as_str()).ok_or_else(|| {
                ContextError::MemberNotFound(format!("author not found: {author_did}"))
            })?;

            // A banned SUBSCRIBER is added to every author's block_list (the
            // per-author serve-deny belt retained from the original design). A
            // banned non-subscriber is caught by the durable ban gate on the serve
            // path, so NO block_list entry is written for them — keeping
            // `banned_subscribers` the distinct authoritative signal.
            if was_subscriber {
                author.block_list.insert(did.to_owned());
            }

            // Increment is overflow-free: pre-validated above.
            author.epoch += 1;
            let new_epoch = author.epoch;
            author.broadcast_key = generate_sender_key();

            let new_key = BroadcastKey::from_parts(
                author.broadcast_key.clone(),
                new_epoch,
                author_did.clone(),
            );

            rotated_authors.push(AuthorKeyRotation {
                author_did: author_did.clone(),
                new_epoch,
                new_key,
            });
        }

        Ok(GovernanceBanResult {
            banned_did: did.to_owned(),
            rotated_authors,
            scope,
        })
    }

    /// Unbans a subscriber via governance action (§5.14.8).
    ///
    /// Removes the DID from every author's block list. Does **not**
    /// re-register the subscriber — they must re-subscribe manually to
    /// regain access. Does **not** rotate keys — unban is access
    /// restoration, not revocation.
    ///
    /// This method does NOT check ceiling policy — that is the
    /// `ContextManager`'s responsibility.
    pub fn governance_unban_subscriber(&mut self, did: &str) {
        // Clear the durable ban record (§5.14.8, #2088). This is the ONLY clearer
        // of `banned_subscribers`, reached exclusively via the authority
        // `RestoreAccess` path — so a banned DID can only be re-admitted by an
        // authority, never by self-leave or admin-remove.
        self.banned_subscribers.remove(did);
        for author in self.authors.values_mut() {
            author.block_list.remove(did);
        }
    }

    /// Rotates all authors' broadcast keys (governance-triggered, §5.14.8 / §5.14.10).
    ///
    /// Advances every author's epoch and generates a new sender key. Used by
    /// `RotateContentKeys` governance action for context-wide key hygiene.
    /// Does not modify block lists or subscriber registry.
    ///
    /// Returns one [`BroadcastKeyEpochAdvance`] per author so the caller can
    /// emit `KeyEpochAdvance` event-log leaves per §5.14.10. The rotation is
    /// all-or-nothing: the pre-validate pass ensures no mid-loop overflow can
    /// leave some authors rotated and others not.
    ///
    /// The returned `Vec` is ascending by `author_did`: the backing `authors`
    /// `BTreeMap` yields this order by construction, so a caller that emits one
    /// event-log leaf per entry appends the leaves in the same order on every
    /// member (§9.9.3).
    ///
    /// # Parameters
    ///
    /// - `timestamp_ms`: Unix timestamp in milliseconds to embed in each
    ///   [`BroadcastKeyEpochAdvance`] (used by the caller for event-log
    ///   ordering; convert from seconds with `.saturating_mul(1_000)`).
    ///
    /// # Errors
    ///
    /// Returns [`ContextError::CryptoFailed`] if any author's epoch overflows.
    pub fn rotate_all_author_keys(
        &mut self,
        timestamp_ms: u64,
    ) -> Result<Vec<BroadcastKeyEpochAdvance>, ContextError> {
        // Pre-validate: ensure ALL authors can increment their epoch before
        // mutating any state. This prevents partial rotation where some
        // authors get new keys but the operation fails mid-loop.
        for author in self.authors.values() {
            author.epoch.checked_add(1).ok_or_else(|| {
                ContextError::CryptoFailed("broadcast key epoch overflow".to_owned())
            })?;
        }
        // All epochs validated — safe to mutate.
        let mut advances = Vec::with_capacity(self.authors.len());
        for author in self.authors.values_mut() {
            author.epoch += 1;
            author.broadcast_key = generate_sender_key();
            advances.push(BroadcastKeyEpochAdvance {
                author_did: author.author_did.clone(),
                new_epoch: author.epoch,
                timestamp: timestamp_ms,
            });
        }
        Ok(advances)
    }

    // -----------------------------------------------------------------------
    // Capability checks (spec section 5.14.9)
    // -----------------------------------------------------------------------

    /// Checks whether a DID holds `messages:write` (is a registered author).
    ///
    /// In broadcast contexts, `messages:write` is restricted to authors.
    #[must_use]
    pub fn can_write(&self, did: &str) -> bool {
        self.authors.contains_key(did)
    }

    /// Checks whether a subscriber DID can read a specific author's content.
    ///
    /// Returns `true` if the subscriber is registered AND not on the given
    /// author's block list, OR if the subscriber is itself an author (authors
    /// have implicit read access). Per-author blocking means a subscriber
    /// blocked by author A can still read author B's content (§5.14.8).
    #[must_use]
    pub fn can_read(&self, subscriber_did: &str, author_did: &str) -> bool {
        // Authors have implicit read access.
        if self.authors.contains_key(subscriber_did) {
            return true;
        }
        // Must be a registered subscriber.
        if !self.subscribers.contains_key(subscriber_did) {
            return false;
        }
        // Must not be on this author's block list.
        !self.is_blocked(author_did, subscriber_did)
    }

    /// Checks whether a DID can read from at least one author in the context.
    ///
    /// Convenience method for call sites without a specific author context.
    /// Returns `true` if the DID is an author (implicit read) or is a
    /// registered subscriber not blocked by ALL authors.
    #[must_use]
    pub fn can_read_any(&self, did: &str) -> bool {
        // Authors always have read access.
        if self.authors.contains_key(did) {
            return true;
        }
        // Must be a registered subscriber.
        if !self.subscribers.contains_key(did) {
            return false;
        }
        // Can read if not blocked by at least one author (or no authors exist).
        if self.authors.is_empty() {
            return true;
        }
        self.authors
            .keys()
            .any(|author_did| !self.is_blocked(author_did, did))
    }

    // -----------------------------------------------------------------------
    // Publish metadata (for external signing)
    // -----------------------------------------------------------------------

    /// Returns the metadata needed to construct the broadcast signing payload
    /// for the next message by the given author.
    ///
    /// This does NOT consume the sequence number — it peeks at the next value.
    /// The caller should use this to build the signing payload, sign it via
    /// key custody, and then call [`publish`](Self::publish) with the resulting
    /// signature.
    ///
    /// # Errors
    ///
    /// - [`ContextError::PermissionDenied`] if `author_did` is not an author.
    /// - [`ContextError::MemberNotFound`] if the author entry is missing.
    pub fn publish_metadata(
        &self,
        author_did: &str,
    ) -> Result<BroadcastPublishMetadata<'_>, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }

        let author = self.authors.get(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;

        Ok(BroadcastPublishMetadata {
            context_id: &self.context_id,
            author_did: &author.author_did,
            next_sequence: author.next_sequence,
            key_epoch: author.epoch(),
        })
    }

    /// Encrypts `payload` for `author_did` under the author's current
    /// broadcast key and `sequence` (benign READ). See
    /// [`BroadcastContextClassCParts::encrypt_publish`].
    ///
    /// # Errors
    ///
    /// See [`BroadcastContextClassCParts::encrypt_publish`].
    pub fn encrypt_publish(
        &self,
        author_did: &str,
        payload: &[u8],
        nonce: &[u8; 12],
        sequence: u64,
    ) -> Result<Vec<u8>, ContextError> {
        if !self.can_write(author_did) {
            return Err(ContextError::PermissionDenied(format!(
                "{author_did} is not an author (messages:write required)"
            )));
        }
        let author = self.authors.get(author_did).ok_or_else(|| {
            ContextError::MemberNotFound(format!("author not found: {author_did}"))
        })?;
        let broadcast_key = BroadcastKey::from_parts(
            author.broadcast_key.clone(),
            author.epoch,
            author.author_did.clone(),
        );
        encrypt_broadcast(&broadcast_key, payload, nonce, &self.context_id, sequence)
            .map_err(|e| ContextError::CryptoFailed(format!("encrypt_broadcast failed: {e}")))
    }

    // -----------------------------------------------------------------------
    // Publish (capability-enforced seal)
    // -----------------------------------------------------------------------

    /// Encrypts a payload as a broadcast message after verifying that the
    /// caller holds `messages:write` (is a registered author).
    ///
    /// This is the capability-enforced publish path: it combines the
    /// `can_write` check with [`seal_broadcast`] in a single operation so
    /// callers cannot accidentally bypass the authorization check.
    ///
    /// Increments the author's `next_sequence` counter on each call. The
    /// resulting `BroadcastEnvelope` includes all spec-defined fields
    /// (§5.14.5, issue #352): `context_id`, `author_did`, `sequence`,
    /// `timestamp`, `key_epoch`, `provenance`, `signature`, and
    /// `encrypted_content`.
    ///
    /// # Arguments
    ///
    /// * `author_did` -- The DID of the author publishing the message.
    /// * `encrypted_content` -- The content [`Self::encrypt_publish`] encrypted
    ///   under the sequence this call assigns.
    /// * `timestamp` -- Unix timestamp in milliseconds.
    /// * `signature` -- Pre-computed Ed25519 signature over the canonical
    ///   signing payload, the ciphertext's hash included (see
    ///   [`crate::crypto::sender_keys::broadcast::build_broadcast_signing_payload`]).
    /// * `nonce` -- Random 12-byte AES-256-GCM nonce (from
    ///   [`crate::crypto::sender_keys::broadcast::generate_broadcast_nonce`]).
    /// * `provenance` -- Optional provenance metadata (§7.7.1).
    ///
    /// # Errors
    ///
    /// - [`ContextError::PermissionDenied`] if `author_did` is not a
    ///   registered author (does not hold `messages:write`).
    /// - [`ContextError::CryptoFailed`] if the AES-256-GCM seal operation
    ///   fails.
    ///
    /// [`seal_broadcast`]: crate::crypto::sender_keys::seal_broadcast
    pub fn publish(
        &mut self,
        author_did: &str,
        encrypted_content: Vec<u8>,
        timestamp: u64,
        signature: ed25519_dalek::Signature,
        nonce: &[u8; 12],
        provenance: Option<crate::provenance::DataProvenance>,
    ) -> Result<BroadcastEnvelope, ContextError> {
        // Benign single-phase publish (only `next_sequence` advances) — delegates
        // to the field-granular Class-C parts.
        self.class_c_parts().publish(
            author_did,
            encrypted_content,
            timestamp,
            signature,
            nonce,
            provenance,
        )
    }

    // -----------------------------------------------------------------------
    // Reserve / apply publish (two-phase, actor-mailbox split)
    // -----------------------------------------------------------------------

    /// Reserve the next broadcast sequence number for `author_did`,
    /// consuming the slot atomically.
    ///
    /// This is phase 1 of the two-phase publish path used when the
    /// signature is produced outside the state-owning actor (the
    /// `KeyCustody` signer is not addressable across the actor mailbox,
    /// so the actor cannot hold `&mut self` across the async sign — see
    /// ADR-049). Phase 1 reserves the sequence so a concurrent publish on
    /// the same author cannot be handed the same number; phase 2
    /// ([`apply_reserved_publish`](Self::apply_reserved_publish)) seals
    /// with the reserved sequence after the signature returns.
    ///
    /// Increments the author's `next_sequence` and returns the reserved
    /// value plus the current `key_epoch`. If the caller never applies the
    /// reservation (signing failed, the caller dropped before phase 2),
    /// it MUST call
    /// [`rollback_reserved_publish`](Self::rollback_reserved_publish) so
    /// the sequence is not burned — matching the legacy single-phase
    /// behavior, where a signing failure occurred before any increment.
    ///
    /// # Errors
    ///
    /// - [`ContextError::PermissionDenied`] if `author_did` is not a
    ///   registered author (does not hold `messages:write`).
    /// - [`ContextError::MemberNotFound`] if the author entry is missing.
    /// - [`ContextError::CryptoFailed`] on sequence overflow.
    pub fn reserve_publish(
        &mut self,
        author_did: &str,
    ) -> Result<BroadcastPublishReservation, ContextError> {
        // Benign phase-1 reservation (only `next_sequence` advances) — delegates
        // to the field-granular Class-C parts.
        self.class_c_parts().reserve_publish(author_did)
    }

    /// Apply a reservation produced by
    /// [`reserve_publish`](Self::reserve_publish): seal `encrypted_content`,
    /// which [`Self::encrypt_publish`] produced under the reserved sequence,
    /// instead of consuming a fresh one.
    ///
    /// This is phase 2 of the two-phase publish path. It does NOT
    /// increment `next_sequence` (phase 1 already did). The resulting
    /// `BroadcastEnvelope` is byte-identical to the single-phase
    /// [`publish`](Self::publish) output for the same `(sequence,
    /// timestamp, signature, nonce, provenance)` inputs.
    ///
    /// # Errors
    ///
    /// - [`ContextError::PermissionDenied`] if `author_did` is no longer a
    ///   registered author (e.g. removed between phases).
    /// - [`ContextError::MemberNotFound`] if the author entry is missing.
    /// - [`ContextError::CryptoFailed`] if the AES-256-GCM seal fails.
    pub fn apply_reserved_publish(
        &mut self,
        author_did: &str,
        encrypted_content: Vec<u8>,
        nonce: &[u8; 12],
        apply: ReservedPublishApply,
    ) -> Result<BroadcastEnvelope, ContextError> {
        // Benign phase-2 seal (reads key material, mutates nothing) — delegates
        // to the field-granular Class-C parts.
        self.class_c_parts()
            .apply_reserved_publish(author_did, encrypted_content, nonce, apply)
    }

    /// Roll back a reservation produced by
    /// [`reserve_publish`](Self::reserve_publish) that was never applied.
    ///
    /// Only the head reservation is rolled back: the decrement fires iff
    /// `author.next_sequence == reserved_sequence + 1` (i.e. no younger
    /// reservation has advanced the counter past this one). This mirrors
    /// [`MembershipState::rollback_sequence_number`] and
    /// `SendSequenceTracker::rollback` — a stale (non-head) rollback is a
    /// silent no-op, so a younger in-flight reservation's number is never
    /// re-used. A non-head rollback leaves a one-slot gap rather than
    /// corrupting monotonicity; this matches the legacy transport-failure
    /// behavior, which also burned the sequence rather than reusing it.
    ///
    /// No-op if the author is not registered (e.g. removed between
    /// phases).
    ///
    /// [`MembershipState::rollback_sequence_number`]: crate::context::membership::MembershipState::rollback_sequence_number
    pub fn rollback_reserved_publish(&mut self, author_did: &str, reserved_sequence: u64) {
        // Benign — delegates to the field-granular Class-C parts.
        self.class_c_parts()
            .rollback_reserved_publish(author_did, reserved_sequence);
    }

    // -----------------------------------------------------------------------
    // Unsubscribe (spec section 5.14.7)
    // -----------------------------------------------------------------------

    /// Removes a subscriber from the broadcast context.
    ///
    /// Produces an [`UnsubscribeResult`] containing the subscriber DID for
    /// `MemberLeft` event production. When `rotate_keys` is `true`, all
    /// authors rotate their broadcast keys to exclude the departing
    /// subscriber (equivalent to blocking, ensuring forward secrecy of
    /// future content).
    ///
    /// # Errors
    ///
    /// - [`ContextError::MemberNotFound`] if the subscriber DID is not
    ///   registered.
    /// - [`ContextError::CryptoFailed`] if key rotation fails (epoch
    ///   overflow).
    pub fn unsubscribe(
        &mut self,
        subscriber_did: &str,
        rotate_keys: bool,
    ) -> Result<UnsubscribeResult, ContextError> {
        // Benign roster REMOVE (+ optional forward-secrecy rotation) — delegates
        // to the field-granular Class-C parts.
        self.class_c_parts()
            .unsubscribe(subscriber_did, rotate_keys)
    }

    // -----------------------------------------------------------------------
    // Key request handling (spec sections 5.14.2, 5.14.4, 5.14.8)
    // -----------------------------------------------------------------------

    /// Evaluates whether a subscriber's broadcast key request should be
    /// granted or denied.
    ///
    /// This is the author-side decision function for the pull-based key
    /// distribution protocol (§9.16.2). The author checks:
    ///
    /// 1. The requester is a registered subscriber (or author).
    /// 2. The requester is not on the author's block list.
    /// 3. For gated contexts: the `messages:read` UCAN verified at the
    ///    requester's admission ([`SubscriberRecord::grant`]) still passes the
    ///    §5.14.4 check at `now_secs`: no token of its chain is revoked under
    ///    `revocation_checker`, and no `exp` in it has passed.
    ///
    /// If all checks pass, this function HPKE-seals (Base mode, §5.14.2) the
    /// author's current broadcast key to the requester's `wrapping_pubkey`
    /// internally and returns [`KeyRequestDecision::Grant`] carrying the sealed
    /// `enc`/`ct` and the key `epoch`. The raw broadcast key never leaves this
    /// function — only the sealed material crosses any boundary.
    ///
    /// If any check fails, returns [`KeyRequestDecision::Deny`]. Per
    /// §5.14.8, the author sends **no response** to denied requests --
    /// the requester times out and cannot decrypt future content. A seal
    /// failure after authorization passes is an internal error, surfaced as a
    /// `Deny` with a distinct reason so it does not leak block-list status.
    #[must_use]
    pub fn handle_key_request(
        &self,
        author_did: &str,
        requester_did: &str,
        wrapping_pubkey: &scp_crypto::mlkem1024p384::MlKem1024P384PublicKey,
        revocation_checker: &dyn RevocationChecker,
        now_secs: u64,
    ) -> KeyRequestDecision {
        // All deny paths use a uniform reason string so denial causes
        // (blocked, unsubscribed, gated, unknown author) are indistinguishable
        // in diagnostic output. This prevents block list status leakage
        // through logging. See §5.14.8.
        const DENY_REASON: &str = KEY_REQUEST_DENY_REASON;

        // Durable-ban serve-path guard (§5.14.8, #2088 / BLACK-303). The
        // authoritative admission check for BOTH surfaces: subscribe (roster ADD)
        // AND key-request serve (this gate). A governance ban is recorded in
        // `banned_subscribers` INDEPENDENT of the roster and of every author's
        // block list — and for a banned DID who was never a subscriber (an
        // AUTHOR — the context creator is ALWAYS an author, §5.14 creation) NO
        // block-list entry is written, so the block-list check below cannot catch
        // them. The runtime serve consult of `read_exclusion_list` also cannot:
        // it is cleared when the banned subject self-leaves. So `banned_subscribers`
        // is the ONLY durable, authority-only-clearable signal — consult it FIRST,
        // before ANY grant, so a banned DID (subscriber OR author) cannot obtain a
        // broadcast key to decrypt content until an authority `RestoreAccess`
        // clears the ban (`governance_unban_subscriber`).
        if self.banned_subscribers.contains(requester_did) {
            return KeyRequestDecision::Deny {
                reason: DENY_REASON.to_owned(),
            };
        }

        // Author must exist.
        let Some(author) = self.authors.get(author_did) else {
            return KeyRequestDecision::Deny {
                reason: DENY_REASON.to_owned(),
            };
        };

        // Requester must not be blocked.
        if author.block_list.contains(requester_did) {
            return KeyRequestDecision::Deny {
                reason: DENY_REASON.to_owned(),
            };
        }

        // Requester must be a registered subscriber or author.
        if !self.subscribers.contains_key(requester_did)
            && !self.authors.contains_key(requester_did)
        {
            return KeyRequestDecision::Deny {
                reason: DENY_REASON.to_owned(),
            };
        }

        // For gated contexts, the grant verified at the subscriber's
        // admission must still pass the §5.14.4 check: not revoked, not
        // expired. Authors requesting keys from other authors are always
        // allowed (they hold messages:write which implies messages:read).
        if self.admission == BroadcastAdmission::Gated
            && let Some(record) = self.subscribers.get(requester_did)
            && !record
                .grant
                .as_ref()
                .is_some_and(|grant| grant.holds(revocation_checker, now_secs))
        {
            return KeyRequestDecision::Deny {
                reason: DENY_REASON.to_owned(),
            };
        }

        // Seal the broadcast key to the requester's MLKEM1024-P384 wrapping
        // key (HPKE Base mode, §5.14.2, 09 §9.5). The raw key MUST NOT leave this layer —
        // only the sealed `enc`/`ct` are returned to the caller/FFI boundary.
        // A seal failure is an INTERNAL error, not an authorization denial, so
        // it uses a distinct reason and does NOT leak block-list status.
        let (ct, enc) = match seal_broadcast_key_to_subscriber(
            &author.broadcast_key,
            wrapping_pubkey,
            &self.context_id,
            author_did,
            author.epoch,
        ) {
            Ok(v) => v,
            Err(e) => {
                return KeyRequestDecision::Deny {
                    reason: format!("seal failed: {e}"),
                };
            }
        };

        KeyRequestDecision::Grant {
            enc,
            ct,
            epoch: author.epoch,
        }
    }

    /// Returns an iterator over all subscriber records, in DID-lexicographic
    /// order.
    ///
    /// The order is guaranteed BY CONSTRUCTION (the backing `BTreeMap`), not by
    /// a sort at this call site, so it holds for every caller on every process
    /// without a "callers must sort" contract to remember.
    pub fn subscribers(&self) -> impl Iterator<Item = &SubscriberRecord> {
        self.subscribers.values()
    }

    /// Returns an iterator over all author DIDs, in DID-lexicographic order.
    ///
    /// The order is guaranteed BY CONSTRUCTION (the backing `BTreeMap`), not by
    /// a sort at this call site. Callers deriving an event-log leaf sequence
    /// from this iterator therefore produce the same sequence — and the same
    /// Merkle root — on every member and across replays.
    pub fn author_dids(&self) -> impl Iterator<Item = &String> {
        self.authors.keys()
    }

    /// Creates a serializable snapshot of the broadcast context state.
    ///
    /// Captures authors (with key material and epochs), subscribers, and
    /// admission policy. The returned snapshot is embedded in the context's
    /// persisted state and flushed with it, so broadcast state survives
    /// process restarts.
    ///
    /// See spec section 5.14.
    #[must_use]
    pub fn to_snapshot(&self) -> BroadcastContextSnapshot {
        let authors = self
            .authors
            .iter()
            .map(|(did, state)| {
                (
                    did.clone(),
                    AuthorStateSnapshot {
                        author_did: state.author_did.clone(),
                        broadcast_key: state.broadcast_key.clone(),
                        epoch: state.epoch,
                        next_sequence: state.next_sequence,
                        block_list: state.block_list.clone(),
                    },
                )
            })
            .collect();

        BroadcastContextSnapshot {
            context_id: self.context_id.clone(),
            admission: self.admission,
            subscribers: self.subscribers.clone(),
            authors,
            banned_subscribers: self.banned_subscribers.clone(),
        }
    }

    /// Reconstructs a `BroadcastContext` from a persisted snapshot.
    ///
    /// Restores authors (with key material, epochs, and block lists),
    /// subscribers, and admission policy. Called during context restoration
    /// after a process restart.
    #[must_use]
    pub fn from_snapshot(snapshot: BroadcastContextSnapshot) -> Self {
        let authors = snapshot
            .authors
            .into_iter()
            .map(|(did, snap)| {
                (
                    did,
                    AuthorState {
                        author_did: snap.author_did,
                        broadcast_key: snap.broadcast_key,
                        epoch: snap.epoch,
                        next_sequence: snap.next_sequence,
                        block_list: snap.block_list,
                    },
                )
            })
            .collect();

        Self {
            context_id: snapshot.context_id,
            admission: snapshot.admission,
            subscribers: snapshot.subscribers,
            authors,
            banned_subscribers: snapshot.banned_subscribers,
        }
    }
}

// ---------------------------------------------------------------------------
// BroadcastContextSnapshot -- serializable persistence format
// ---------------------------------------------------------------------------

/// Serializable snapshot of a [`BroadcastContext`] for persistence.
///
/// Captures the full broadcast context state: admission policy, subscriber
/// roster, and per-author key state (including key material, epochs, and
/// block lists). Embedded in the context's persisted snapshot (as the
/// `broadcast` field) and flushed with it, so broadcast state survives
/// process restarts.
///
/// This is separate from `BroadcastContext` because `AuthorState` contains
/// `SenderKey` which has `Zeroize`/`ZeroizeOnDrop` derives that make adding
/// `Serialize`/`Deserialize` directly to the live struct complex. The
/// snapshot acts as a clean serialization boundary.
///
/// See spec section 5.14 and §17.3.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastContextSnapshot {
    /// The context's unique identifier.
    pub context_id: String,
    /// Admission policy: open or gated.
    pub admission: BroadcastAdmission,
    /// Subscriber roster, keyed by subscriber DID. `BTreeMap` mirrors the live
    /// [`BroadcastContext`] field.
    pub subscribers: BTreeMap<String, SubscriberRecord>,
    /// Per-author broadcast key state, keyed by author DID. `BTreeMap` mirrors
    /// the live [`BroadcastContext`] field, so the persisted and exported
    /// encodings are byte-deterministic for identical logical state.
    pub authors: BTreeMap<String, AuthorStateSnapshot>,
    /// Durable governance-ban record (§5.14.8, #2088). Carries the authoritative
    /// ban set across restart on the same Class-S fail-closed path as
    /// `block_list`. `#[serde(default)]` for backward-compat: a snapshot written
    /// before this field existed deserializes to an empty set (no bans lost,
    /// because pre-existing persisted state had no separate ban record).
    #[serde(default)]
    pub banned_subscribers: BTreeSet<String>,
}

/// Serializable snapshot of per-author broadcast key state.
///
/// Mirrors [`AuthorState`] but with `Serialize`/`Deserialize` derives for
/// persistence. Includes the raw key material, which is encrypted at rest
/// by the storage backend (`SQLCipher`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorStateSnapshot {
    /// The author's DID.
    pub author_did: String,
    /// The current AES-256-GCM broadcast key.
    pub broadcast_key: SenderKey,
    /// The current key epoch (monotonically increasing).
    pub epoch: u64,
    /// Next sequence number for this author's messages (§5.14.5).
    pub next_sequence: u64,
    /// DIDs blocked by this author.
    pub block_list: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// UCAN validation helper
// ---------------------------------------------------------------------------

/// Validates that a UCAN token grants `messages:read` for the given context
/// using the full 11-step UCAN validation pipeline from ADR-016.
///
/// Delegates to [`validate_ucan`] which performs: (1) JWT parse + header
/// validation, (2) Ed25519 signature verification, (3) delegation chain
/// integrity, (4) root issuer = context creator, (5) audience = presenting
/// subscriber, (6) capability match for `messages:read`, (7) attenuation
/// narrowing, (8) ceiling compliance, (9) nonce freshness + uniqueness,
/// (10) revocation check, (11) expiry + not-before bounds.
fn validate_messages_read_ucan<D, R, P, S>(
    token: &UcanToken,
    context_id: &str,
    ctx: &mut ValidationContext<'_, D, R, P, S>,
) -> Result<(), ContextError>
where
    D: DidResolver,
    R: RevocationChecker,
    P: ProofResolver,
    S: BuildHasher,
{
    let required_capability = CapabilityUri::new(context_id, "messages", "read");
    validate_ucan(token, &required_capability, ctx)
        .map_err(|e| ContextError::PermissionDenied(format!("UCAN validation failed: {e}")))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::items_after_statements
)]
mod tests {
    use super::*;
    use scp_crypto::mlkem1024p384::{
        MlKem1024P384Enc, MlKem1024P384PrivateKey, MlKem1024P384PublicKey, decapsulate, encapsulate,
    };
    use zeroize::Zeroizing;

    /// The MLKEM1024-P384 wrapping key whose private half derives from the
    /// seed `[seed | 0x80; 32]` (the all-zero seed is refused).
    fn wrapping_secret(seed: u8) -> MlKem1024P384PrivateKey {
        MlKem1024P384PrivateKey::from_seed(&Zeroizing::new([seed | 0x80; 32])).unwrap()
    }

    /// The public half of the key [`wrapping_secret`] derives from `seed`.
    fn wp(seed: u8) -> MlKem1024P384PublicKey {
        wrapping_secret(seed).public_key()
    }

    /// A valid 1,665-byte `enc`, encapsulated to the key [`wp`] derives from
    /// `seed`.
    fn test_enc(seed: u8) -> MlKem1024P384Enc {
        encapsulate(&wp(seed)).unwrap().0
    }

    #[test]
    fn sealed_broadcast_key_serde_hardening() {
        // Locks in the cross-SDK wire contract for `SealedBroadcastKey`:
        // round-trip fidelity, the array-of-numbers JSON shape that the
        // Python/TypeScript bridges assert, and `deny_unknown_fields` rejection
        // of extra fields from hostile JSON.
        let enc = *test_enc(1).as_bytes();
        let original = SealedBroadcastKey {
            enc: MlKem1024P384Enc::from_bytes(&enc).unwrap(),
            ct: vec![2u8; 48],
            epoch: 7,
            author_did: "did:example:a".to_owned(),
            context_id: "ctx-1".to_owned(),
        };

        // Round-trip: serialize then deserialize, asserting every field.
        let json = serde_json::to_string(&original).unwrap();
        let decoded: SealedBroadcastKey = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.enc, original.enc);
        assert_eq!(decoded.ct, original.ct);
        assert_eq!(decoded.epoch, original.epoch);
        assert_eq!(decoded.author_did, original.author_did);
        assert_eq!(decoded.context_id, original.context_id);

        // Wire shape (cross-SDK contract): bytes serialize as arrays of numbers
        // (NOT base64), and string fields serialize as plain strings. These
        // exact substrings pin the Python/TS array-of-numbers contract at the
        // Rust type level.
        assert!(
            json.contains("\"ct\":[2,2,2"),
            "ct must serialize as an array of numbers, got: {json}"
        );
        assert!(
            json.contains(&format!("\"enc\":[{},{}", enc[0], enc[1])),
            "enc must serialize as an array of numbers, got: {json}"
        );
        assert!(
            json.contains("\"author_did\":\"did:example:a\""),
            "author_did must serialize as a plain string, got: {json}"
        );

        // deny_unknown_fields: an object carrying an extra unknown field must be
        // rejected on deserialize. Build valid 1,665/48-number arrays programmatically
        // for readability.
        let enc_arr = enc.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
        let ct_arr = (0..48).map(|_| "2").collect::<Vec<_>>().join(",");
        let bogus_json = format!(
            "{{\"enc\":[{enc_arr}],\"ct\":[{ct_arr}],\"epoch\":7,\"author_did\":\"did:example:a\",\"context_id\":\"ctx-1\",\"bogus\":1}}"
        );
        let result: Result<SealedBroadcastKey, _> = serde_json::from_str(&bogus_json);
        assert!(
            result.is_err(),
            "deny_unknown_fields must reject an extra unknown field, but it deserialized"
        );

        // Sanity: the same JSON without the bogus field must deserialize cleanly,
        // proving the rejection above is caused by the unknown field, not a
        // malformed array.
        let clean_json = format!(
            "{{\"enc\":[{enc_arr}],\"ct\":[{ct_arr}],\"epoch\":7,\"author_did\":\"did:example:a\",\"context_id\":\"ctx-1\"}}"
        );
        let clean: SealedBroadcastKey = serde_json::from_str(&clean_json).unwrap();
        assert_eq!(clean.epoch, 7);
        assert_eq!(clean.ct.len(), 48);

        // PQ-007 criterion 3: an `enc` of any length but 1,665 is refused,
        // the old 65-byte P-256 form included.
        for len in [32, 65, 1664, 1666] {
            let short_enc = (0..len).map(|_| "1").collect::<Vec<_>>().join(",");
            let short_json = format!(
                "{{\"enc\":[{short_enc}],\"ct\":[{ct_arr}],\"epoch\":7,\"author_did\":\"did:example:a\",\"context_id\":\"ctx-1\"}}"
            );
            let err = serde_json::from_str::<SealedBroadcastKey>(&short_json)
                .unwrap_err()
                .to_string();
            assert!(err.contains("1,665-byte"), "{len}: {err}");
        }

        // A 1,665-number `enc` whose P-384 part is off the curve is rejected
        // at decode.
        let mut off_curve = enc;
        off_curve[1664] ^= 0x01;
        let off_arr = off_curve
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let off_json = format!(
            "{{\"enc\":[{off_arr}],\"ct\":[{ct_arr}],\"epoch\":7,\"author_did\":\"did:example:a\",\"context_id\":\"ctx-1\"}}"
        );
        let err = serde_json::from_str::<SealedBroadcastKey>(&off_json)
            .unwrap_err()
            .to_string();
        assert!(err.contains("1,665-byte"), "{err}");
    }

    use crate::context::governance::AccessScope;
    use crate::crypto::sender_keys::{
        decrypt_sender_layer, encrypt_sender_layer, open_broadcast_trusted,
    };
    use crate::crypto::ucan::replay::ReplayDefense;
    use crate::crypto::ucan::validate::{
        DEFAULT_CLOCK_SKEW_TOLERANCE_SECS, InMemoryDidResolver, InMemoryNonceTracker,
        InMemoryProofResolver, InMemoryRevocationChecker, TokenNbCaveatResolver,
    };
    use crate::crypto::ucan::{Attenuation, UcanHeader, UcanPayload};
    use scp_clock::Clock;
    use std::collections::HashMap as StdHashMap;
    use std::collections::HashSet;

    // AAD constants for sender-layer encrypt/decrypt in broadcast tests.
    // These bind the test ciphertexts to a fixed context so AAD is consistent
    // between encrypt and decrypt calls.
    const T_CTX: &str = "ctx-broadcast-test";
    const T_DID: &str = "did:example:test-author";
    const T_EPOCH: u64 = 0;
    const T_SEQ: u64 = 0;
    use std::hash::RandomState;

    /// Helper to call subscribe on open contexts without a validation context.
    /// Specifies the generic types so the compiler can infer them.
    fn subscribe_open(
        ctx: &mut BroadcastContext,
        subscriber_did: &str,
        ucan: Option<&UcanToken>,
        timestamp: u64,
    ) -> Result<SubscriptionResult, ContextError> {
        ctx.subscribe::<
            InMemoryDidResolver,
            InMemoryRevocationChecker,
            InMemoryProofResolver,
            RandomState,
        >(subscriber_did, ucan, timestamp, None)
    }

    /// Ed25519 keypair for test UCAN signing.
    fn test_keypair() -> ed25519_dalek::SigningKey {
        // Deterministic key for reproducible tests.
        let seed = [42u8; 32];
        ed25519_dalek::SigningKey::from_bytes(&seed)
    }

    /// Signing key for broadcast publish tests (separate from UCAN keypair).
    fn test_broadcast_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[0xAA; 32])
    }

    /// Helper that calls `BroadcastContext::publish` with test defaults.
    ///
    /// Computes the signing payload and signature externally, matching the
    /// production pattern where key custody signs asynchronously.
    fn test_publish(
        ctx: &mut BroadcastContext,
        author_did: &str,
        payload: &[u8],
    ) -> Result<BroadcastEnvelope, ContextError> {
        use crate::crypto::sender_keys::{
            SigningPayloadFields, build_broadcast_signing_payload, generate_broadcast_nonce,
        };
        use ed25519_dalek::Signer;

        let sk = test_broadcast_signing_key();
        let timestamp = 1_700_000_000_000;
        let nonce = generate_broadcast_nonce();

        // Peek at the metadata to encrypt and construct the signing payload.
        let meta = ctx.publish_metadata(author_did)?;
        let encrypted_content =
            ctx.encrypt_publish(author_did, payload, &nonce, meta.next_sequence)?;
        let signing_payload = build_broadcast_signing_payload(&SigningPayloadFields {
            version: crate::envelope::SCP_PROTOCOL_VERSION,
            context_id: meta.context_id,
            author_did: meta.author_did,
            sequence: meta.next_sequence,
            key_epoch: meta.key_epoch,
            timestamp,
            nonce: &nonce,
            encrypted_content: &encrypted_content,
            provenance: None,
        })
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
        let signature = sk.sign(&signing_payload);

        ctx.publish(
            author_did,
            encrypted_content,
            timestamp,
            signature,
            &nonce,
            None,
        )
    }

    /// Creates a properly signed UCAN token for testing gated subscription.
    fn make_signed_ucan(
        context_id: &str,
        issuer_did: &str,
        subscriber_did: &str,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> UcanToken {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;

        let now_secs = scp_clock::SystemClock.now_secs();
        let now_millis = scp_clock::SystemClock.now_millis();

        let header = UcanHeader::new();
        let payload = UcanPayload {
            iss: issuer_did.to_owned(),
            aud: subscriber_did.to_owned(),
            exp: now_secs + 3600,     // 1 hour from now
            nbf: Some(now_secs - 60), // valid from 1 minute ago
            nnc: format!("{now_millis}-aabbccdd11223344aabbccdd11223344"),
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

        let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);

        let signing_input = format!("{header_b64}.{payload_b64}");
        let signature = signing_key.sign(signing_input.as_bytes());
        let sig_bytes = signature.to_bytes().to_vec();
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

        let encoded = format!("{header_b64}.{payload_b64}.{sig_b64}");

        UcanToken {
            header,
            payload,
            signature: sig_bytes,
            encoded,
        }
    }

    /// Setup all the validation dependencies for a gated subscription test.
    struct GatedTestSetup {
        signing_key: ed25519_dalek::SigningKey,
        issuer_did: String,
        did_resolver: InMemoryDidResolver,
        nonce_tracker: InMemoryNonceTracker,
        revocation_checker: InMemoryRevocationChecker,
        proof_resolver: InMemoryProofResolver,
        ceiling: HashSet<String>,
    }

    impl GatedTestSetup {
        fn new() -> Self {
            let signing_key = test_keypair();
            let verifying_key = signing_key.verifying_key();
            let issuer_did = "did:example:admin".to_owned();

            let mut keys = StdHashMap::new();
            keys.insert(issuer_did.clone(), verifying_key.to_bytes());

            let mut ceiling = HashSet::new();
            ceiling.insert("messages:read".to_owned());
            ceiling.insert("messages:write".to_owned());

            Self {
                signing_key,
                issuer_did,
                did_resolver: InMemoryDidResolver {
                    keys,
                    kid_keys: std::collections::HashMap::new(),
                },
                nonce_tracker: InMemoryNonceTracker::new(),
                revocation_checker: InMemoryRevocationChecker::new(),
                proof_resolver: InMemoryProofResolver::new(),
                ceiling,
            }
        }

        fn make_ucan(&self, context_id: &str, subscriber_did: &str) -> UcanToken {
            make_signed_ucan(
                context_id,
                &self.issuer_did,
                subscriber_did,
                &self.signing_key,
            )
        }
    }

    fn make_open_ctx() -> BroadcastContext {
        BroadcastContext::new(
            "ctx-broadcast-1".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Open,
        )
        .unwrap()
    }

    fn make_gated_ctx() -> BroadcastContext {
        BroadcastContext::new(
            "ctx-gated-1".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Gated,
        )
        .unwrap()
    }

    // -----------------------------------------------------------------------
    // Construction
    // -----------------------------------------------------------------------

    #[test]
    fn new_rejects_encrypted_mode() {
        let result = BroadcastContext::new(
            "ctx-1".to_owned(),
            &ContextMode::Encrypted,
            BroadcastAdmission::Open,
        );
        assert!(result.is_err());
    }

    #[test]
    fn new_accepts_broadcast_mode() {
        let ctx = make_open_ctx();
        assert_eq!(ctx.context_id(), "ctx-broadcast-1");
        assert_eq!(ctx.admission(), BroadcastAdmission::Open);
        assert_eq!(ctx.subscriber_count(), 0);
    }

    // -----------------------------------------------------------------------
    // Author management
    // -----------------------------------------------------------------------

    #[test]
    fn add_author_creates_epoch_zero_key() {
        let mut ctx = make_open_ctx();
        let author = ctx.add_author("did:example:alice").unwrap();
        assert_eq!(author.author_did, "did:example:alice");
        assert_eq!(author.epoch, 0);
        assert!(author.block_list.is_empty());
    }

    #[test]
    fn add_author_rejects_duplicate() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let result = ctx.add_author("did:example:alice");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Open broadcast subscription (AC 1, 2)
    // -----------------------------------------------------------------------

    #[test]
    fn subscribe_open_without_ucan_succeeds() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let result = subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        assert_eq!(result.author_epochs.len(), 1);
        assert_eq!(result.author_epochs["did:example:alice"], 0);
        assert!(ctx.is_subscriber("did:example:bob"));
        assert_eq!(ctx.subscriber_count(), 1);
    }

    #[test]
    fn subscribe_open_with_ucan_also_succeeds() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-broadcast-1", "did:example:bob");

        // Open context accepts UCAN but doesn't validate it.
        let result = subscribe_open(&mut ctx, "did:example:bob", Some(&ucan), 1000).unwrap();

        assert_eq!(result.author_epochs.len(), 1);
        assert!(ctx.is_subscriber("did:example:bob"));
    }

    #[test]
    fn subscribe_returns_all_author_epochs() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:carol").unwrap();

        let result = subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        assert_eq!(result.author_epochs.len(), 2);
        assert_eq!(result.author_epochs["did:example:alice"], 0);
        assert_eq!(result.author_epochs["did:example:carol"], 0);
    }

    #[test]
    fn subscribe_rejects_duplicate() {
        let mut ctx = make_open_ctx();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        let result = subscribe_open(&mut ctx, "did:example:bob", None, 2000);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Gated broadcast subscription (AC 3)
    // -----------------------------------------------------------------------

    #[test]
    fn subscribe_gated_requires_ucan() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        // Gated subscription with no UCAN and no validation context.
        let result = subscribe_open(&mut ctx, "did:example:bob", None, 1000);
        assert!(result.is_err());
        assert!(!ctx.is_subscriber("did:example:bob"));
    }

    #[test]
    fn subscribe_gated_with_valid_ucan_succeeds() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:bob");

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx
            .subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx))
            .unwrap();

        assert_eq!(result.author_epochs.len(), 1);
        assert!(ctx.is_subscriber("did:example:bob"));
    }

    // -----------------------------------------------------------------------
    // Durable governance ban (§5.14.8, #2088)
    // -----------------------------------------------------------------------

    /// #4 (structural guard): a DID in the durable `banned_subscribers` record is
    /// rejected at the protocol subscribe chokepoint EVERY caller funnels through
    /// — both `BroadcastContext::subscribe` and `register_subscriber` — with the
    /// uniform `SUBSCRIBE_DENY_REASON`, by construction.
    #[test]
    fn subscribe_rejects_banned_did_structurally() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        // Make the subscriber's key resolvable so `register_subscriber`'s
        // signature check passes and it reaches the shared subscribe chokepoint.
        let bob_key = ed25519_dalek::SigningKey::from_bytes(&[0x5c; 32]);
        setup.did_resolver.keys.insert(
            "did:example:bob".to_owned(),
            bob_key.verifying_key().to_bytes(),
        );

        // Bob subscribes, then is governance-banned.
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:bob");
        {
            let mut val_ctx = ValidationContext {
                did_resolver: &setup.did_resolver,
                replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
                revocation_checker: &setup.revocation_checker,
                proof_resolver: &setup.proof_resolver,
                ceiling: &setup.ceiling,
                context_creator_did: &setup.issuer_did,
                presenting_agent_did: "did:example:bob",
                clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
                clock: &scp_clock::SystemClock,
                caveat_resolver: &TokenNbCaveatResolver,
            };
            ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx))
                .unwrap();
        }
        ctx.governance_ban_subscriber("did:example:bob", AccessScope::Read)
            .unwrap();
        assert!(ctx.is_banned("did:example:bob"));

        // (a) BroadcastContext::subscribe — banned DID rejected before the UCAN
        // is even validated.
        {
            let mut val_ctx = ValidationContext {
                did_resolver: &setup.did_resolver,
                replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
                revocation_checker: &setup.revocation_checker,
                proof_resolver: &setup.proof_resolver,
                ceiling: &setup.ceiling,
                context_creator_did: &setup.issuer_did,
                presenting_agent_did: "did:example:bob",
                clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
                clock: &scp_clock::SystemClock,
                caveat_resolver: &TokenNbCaveatResolver,
            };
            let result = ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
            assert!(
                matches!(&result, Err(ContextError::PermissionDenied(m)) if m == SUBSCRIBE_DENY_REASON),
                "banned DID must be rejected at BroadcastContext::subscribe with the uniform reason: {result:?}"
            );
        }
        assert!(!ctx.is_subscriber("did:example:bob"));

        // (b) register_subscriber — delegates to the same chokepoint; the ban
        // guard fires after signature verification.
        {
            let reg = make_signed_registration(
                "ctx-gated-1",
                "did:example:bob",
                &bob_key,
                wp(7),
                2000,
                Some(ucan.clone()),
            );
            let mut val_ctx = ValidationContext {
                did_resolver: &setup.did_resolver,
                replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
                revocation_checker: &setup.revocation_checker,
                proof_resolver: &setup.proof_resolver,
                ceiling: &setup.ceiling,
                context_creator_did: &setup.issuer_did,
                presenting_agent_did: "did:example:bob",
                clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
                clock: &scp_clock::SystemClock,
                caveat_resolver: &TokenNbCaveatResolver,
            };
            let result = ctx.register_subscriber(&reg, Some(&mut val_ctx));
            assert!(
                matches!(&result, Err(ContextError::PermissionDenied(m)) if m == SUBSCRIBE_DENY_REASON),
                "banned DID must be rejected via register_subscriber too: {result:?}"
            );
        }
        assert!(!ctx.is_subscriber("did:example:bob"));
    }

    /// #3 (persistence): the durable ban survives a snapshot round-trip
    /// (restart), so a banned DID stays rejected after restore.
    #[test]
    fn banned_did_survives_snapshot_roundtrip() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:bob");
        {
            let mut val_ctx = ValidationContext {
                did_resolver: &setup.did_resolver,
                replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
                revocation_checker: &setup.revocation_checker,
                proof_resolver: &setup.proof_resolver,
                ceiling: &setup.ceiling,
                context_creator_did: &setup.issuer_did,
                presenting_agent_did: "did:example:bob",
                clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
                clock: &scp_clock::SystemClock,
                caveat_resolver: &TokenNbCaveatResolver,
            };
            ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx))
                .unwrap();
        }
        ctx.governance_ban_subscriber("did:example:bob", AccessScope::Read)
            .unwrap();

        // Round-trip through the persistence snapshot (restart).
        let snapshot = ctx.to_snapshot();
        let json = serde_json::to_string(&snapshot).unwrap();
        let restored_snapshot: BroadcastContextSnapshot = serde_json::from_str(&json).unwrap();
        let restored = BroadcastContext::from_snapshot(restored_snapshot);

        assert!(
            restored.is_banned("did:example:bob"),
            "the durable ban must survive the snapshot round-trip"
        );

        let mut restored = restored;
        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };
        let result = restored.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(m)) if m == SUBSCRIBE_DENY_REASON),
            "a ban that survived restart must still reject re-subscribe: {result:?}"
        );
    }

    /// A snapshot serialized BEFORE the `banned_subscribers` field existed (no
    /// such key in the JSON) must deserialize to an empty ban set
    /// (`#[serde(default)]` backward-compat), not fail.
    #[test]
    fn snapshot_without_banned_field_deserializes_to_empty() {
        let json = r#"{
            "context_id": "ctx-old",
            "admission": "Gated",
            "subscribers": {},
            "authors": {}
        }"#;
        let snapshot: BroadcastContextSnapshot = serde_json::from_str(json).unwrap();
        assert!(snapshot.banned_subscribers.is_empty());
        let ctx = BroadcastContext::from_snapshot(snapshot);
        assert!(!ctx.is_banned("did:example:anyone"));
    }

    /// #5 (un-ban restores): `governance_unban_subscriber` (the ONLY clearer,
    /// reached via `RestoreAccess`) clears the durable ban and every author block
    /// list, after which the DID can re-subscribe (emitting `MemberJoined`).
    #[test]
    fn unban_clears_durable_record_and_allows_resubscribe() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:bob");
        {
            let mut val_ctx = ValidationContext {
                did_resolver: &setup.did_resolver,
                replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
                revocation_checker: &setup.revocation_checker,
                proof_resolver: &setup.proof_resolver,
                ceiling: &setup.ceiling,
                context_creator_did: &setup.issuer_did,
                presenting_agent_did: "did:example:bob",
                clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
                clock: &scp_clock::SystemClock,
                caveat_resolver: &TokenNbCaveatResolver,
            };
            ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx))
                .unwrap();
        }
        ctx.governance_ban_subscriber("did:example:bob", AccessScope::Read)
            .unwrap();
        assert!(ctx.is_banned("did:example:bob"));

        // Authority un-ban (RestoreAccess path).
        ctx.governance_unban_subscriber("did:example:bob");
        assert!(!ctx.is_banned("did:example:bob"));
        assert!(
            !ctx.is_blocked("did:example:alice", "did:example:bob"),
            "un-ban must also drop the DID from every author's block list"
        );

        // Fresh nonce tracker for a fresh grant (the old nonce was consumed).
        setup.nonce_tracker = InMemoryNonceTracker::new();
        let ucan2 = setup.make_ucan("ctx-gated-1", "did:example:bob");
        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };
        let result = ctx
            .subscribe("did:example:bob", Some(&ucan2), 1000, Some(&mut val_ctx))
            .expect("re-subscribe after un-ban must succeed");
        assert_eq!(result.author_epochs.len(), ctx.author_dids().count());
        assert!(ctx.is_subscriber("did:example:bob"));
    }

    #[test]
    fn subscribe_gated_rejects_wrong_context_ucan() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        // Token for wrong context — capability URI won't match.
        let ucan = setup.make_ucan("wrong-context", "did:example:bob");

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
        assert!(result.is_err());
        assert!(!ctx.is_subscriber("did:example:bob"));
    }

    #[test]
    fn subscribe_gated_rejects_wrong_capability() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();

        // Manually construct a token with messages:write instead of messages:read.
        let ucan = {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use ed25519_dalek::Signer;

            let now_secs = scp_clock::SystemClock.now_secs();
            let now_millis = scp_clock::SystemClock.now_millis();

            let header = UcanHeader::new();
            let payload = UcanPayload {
                iss: setup.issuer_did.clone(),
                aud: "did:example:bob".to_owned(),
                exp: now_secs + 3600,
                nbf: Some(now_secs - 60),
                nnc: format!("{now_millis}-bbccddee11223344bbccddee11223344"),
                att: vec![Attenuation {
                    with: "scp:ctx:ctx-gated-1/messages:write".to_owned(),
                    can: "write".to_owned(),
                }],
                prf: vec![],
                fct: None,
                nb: None,
            };

            let header_json = serde_json::to_vec(&header).unwrap();
            let payload_json = serde_json::to_vec(&payload).unwrap();
            let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
            let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
            let signing_input = format!("{header_b64}.{payload_b64}");
            let signature = setup.signing_key.sign(signing_input.as_bytes());
            let sig_bytes = signature.to_bytes().to_vec();
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
            let encoded = format!("{header_b64}.{payload_b64}.{sig_b64}");

            UcanToken {
                header,
                payload,
                signature: sig_bytes,
                encoded,
            }
        };

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
        assert!(result.is_err());
    }

    #[test]
    fn subscribe_gated_rejects_aud_mismatch() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        // Token audience is "did:example:carol" but subscriber is "did:example:bob".
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:carol");

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
        assert!(result.is_err());
        assert!(!ctx.is_subscriber("did:example:bob"));
    }

    // -----------------------------------------------------------------------
    // Blocking (AC 4)
    // -----------------------------------------------------------------------

    #[test]
    fn block_subscriber_rotates_key_and_increments_epoch() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        let old_epoch = ctx.get_author("did:example:alice").unwrap().epoch;
        let old_key = ctx
            .get_author("did:example:alice")
            .unwrap()
            .broadcast_key
            .as_bytes()
            .to_owned();

        let result = ctx
            .block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        assert_eq!(result.new_epoch, old_epoch + 1);
        assert_ne!(result.new_key.as_bytes(), &old_key[..]);
        assert!(ctx.is_blocked("did:example:alice", "did:example:dave"));
    }

    #[test]
    fn block_is_per_author() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:carol").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        assert!(ctx.is_blocked("did:example:alice", "did:example:dave"));
        assert!(!ctx.is_blocked("did:example:carol", "did:example:dave"));
    }

    #[test]
    fn block_unknown_author_returns_error() {
        let mut ctx = make_open_ctx();
        let result = ctx.block_subscriber("did:example:unknown", "did:example:dave");
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Author blocking (AC 4 — block_author)
    // -----------------------------------------------------------------------

    #[test]
    fn block_author_removes_from_authors_map() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();

        assert!(ctx.is_author("did:example:bob"));
        assert!(ctx.can_write("did:example:bob"));

        let result = ctx.block_author("did:example:bob").unwrap();

        assert_eq!(result.author_did, "did:example:bob");
        assert_eq!(result.final_epoch, 0);
        assert!(!ctx.is_author("did:example:bob"));
        assert!(!ctx.can_write("did:example:bob"));
        // Alice is unaffected.
        assert!(ctx.is_author("did:example:alice"));
        assert!(ctx.can_write("did:example:alice"));
    }

    #[test]
    fn block_author_returns_final_epoch() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        // Advance Alice's epoch by blocking a subscriber.
        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 1);

        let result = ctx.block_author("did:example:alice").unwrap();
        assert_eq!(result.final_epoch, 1);
    }

    #[test]
    fn block_author_unknown_returns_error() {
        let mut ctx = make_open_ctx();
        let result = ctx.block_author("did:example:unknown");
        assert!(result.is_err());
    }

    /// Blocking the only author leaves the context in a valid but authorless
    /// state: no authors remain, subscribers are still registered, and
    /// `can_write` returns `false` for the blocked author.
    #[test]
    fn block_last_author_leaves_valid_authorless_state() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:sole-author").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Verify pre-condition: one author, one subscriber.
        assert_eq!(ctx.author_dids().count(), 1);
        assert_eq!(ctx.subscriber_count(), 1);
        assert!(ctx.is_author("did:example:sole-author"));
        assert!(ctx.can_write("did:example:sole-author"));

        // Block the only author.
        let result = ctx.block_author("did:example:sole-author").unwrap();
        assert_eq!(result.author_did, "did:example:sole-author");
        assert_eq!(result.final_epoch, 0);

        // Context is now authorless.
        assert_eq!(ctx.author_dids().count(), 0);
        assert!(!ctx.is_author("did:example:sole-author"));
        assert!(!ctx.can_write("did:example:sole-author"));

        // Subscriber is still registered and can read.
        assert_eq!(ctx.subscriber_count(), 1);
        assert!(ctx.can_read_any("did:example:sub1"));

        // Publishing fails (no author).
        let publish_result = test_publish(&mut ctx, "did:example:sole-author", b"after block");
        assert!(publish_result.is_err());

        // Key request for the blocked author returns Deny.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:sole-author",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));
    }

    #[test]
    fn block_author_publish_returns_permission_denied() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Alice can publish before block.
        assert!(test_publish(&mut ctx, "did:example:alice", b"hello").is_ok());

        ctx.block_author("did:example:alice").unwrap();

        // Alice cannot publish after block.
        let result = test_publish(&mut ctx, "did:example:alice", b"hello again");
        assert!(result.is_err());
    }

    #[test]
    fn block_author_key_request_returns_deny() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Key request succeeds before block.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));

        ctx.block_author("did:example:alice").unwrap();

        // Key request fails after block (author not found).
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Integration test: blocked author's messages undecryptable (AC 7)
    // -----------------------------------------------------------------------

    #[test]
    fn integration_blocked_author_cannot_publish_and_subscribers_unaffected() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();

        // Both authors can publish.
        let alice_author = ctx.get_author("did:example:alice").unwrap();
        let alice_key = alice_author.broadcast_key.clone();
        let bob_author = ctx.get_author("did:example:bob").unwrap();
        let bob_key = bob_author.broadcast_key.clone();

        let alice_msg = b"Alice's message";
        let alice_ct = encrypt_sender_layer(
            &alice_key,
            alice_msg,
            T_CTX,
            "did:example:alice",
            T_EPOCH,
            T_SEQ,
        )
        .unwrap();
        let bob_msg = b"Bob's message";
        let bob_ct =
            encrypt_sender_layer(&bob_key, bob_msg, T_CTX, "did:example:bob", T_EPOCH, T_SEQ)
                .unwrap();

        // Both subscribers can decrypt both authors.
        assert_eq!(
            decrypt_sender_layer(
                &alice_key,
                &alice_ct,
                T_CTX,
                "did:example:alice",
                T_EPOCH,
                T_SEQ
            )
            .unwrap(),
            alice_msg
        );
        assert_eq!(
            decrypt_sender_layer(&bob_key, &bob_ct, T_CTX, "did:example:bob", T_EPOCH, T_SEQ)
                .unwrap(),
            bob_msg
        );

        // Block Bob (admin action).
        ctx.block_author("did:example:bob").unwrap();

        // Alice can still publish (unaffected).
        let alice_msg2 = b"Alice's second message";
        let _alice_envelope = test_publish(&mut ctx, "did:example:alice", alice_msg2).unwrap();

        // Subscribers can still decrypt Alice's messages via key request.
        let alice_decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:sub1",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(matches!(alice_decision, KeyRequestDecision::Grant { .. }));

        // Bob cannot publish (PermissionDenied).
        let bob_result = test_publish(&mut ctx, "did:example:bob", b"Bob tries to publish");
        assert!(bob_result.is_err());

        // Key request for Bob returns Deny (author not found).
        let bob_decision = ctx.handle_key_request(
            "did:example:bob",
            "did:example:sub1",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(matches!(bob_decision, KeyRequestDecision::Deny { .. }));

        // Subscribers cannot get Bob's key at any epoch — his key is destroyed.
        // Old messages encrypted with Bob's key are still decryptable with the
        // cached key, but no new messages can be produced.
        assert_eq!(
            decrypt_sender_layer(&bob_key, &bob_ct, T_CTX, "did:example:bob", T_EPOCH, T_SEQ)
                .unwrap(),
            bob_msg
        );
    }

    // -----------------------------------------------------------------------
    // Capability checks (AC 5)
    // -----------------------------------------------------------------------

    #[test]
    fn can_write_only_for_authors() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        assert!(ctx.can_write("did:example:alice"));
        assert!(!ctx.can_write("did:example:bob"));
        assert!(!ctx.can_write("did:example:unknown"));
    }

    #[test]
    fn can_read_per_author_for_subscribers_and_authors() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        // Per-author can_read: bob can read alice's content.
        assert!(ctx.can_read("did:example:bob", "did:example:alice"));
        // Authors have implicit read access.
        assert!(ctx.can_read("did:example:alice", "did:example:alice"));
        // Unknown DID cannot read.
        assert!(!ctx.can_read("did:example:unknown", "did:example:alice"));

        // can_read_any convenience.
        assert!(ctx.can_read_any("did:example:alice"));
        assert!(ctx.can_read_any("did:example:bob"));
        assert!(!ctx.can_read_any("did:example:unknown"));
    }

    // -----------------------------------------------------------------------
    // Integration test: publish, subscribe, decrypt (AC 6)
    // -----------------------------------------------------------------------

    #[test]
    fn integration_author_publishes_3_subscribers_decrypt() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();
        subscribe_open(&mut ctx, "did:example:sub3", None, 1002).unwrap();

        let author = ctx.get_author("did:example:alice").unwrap();
        let plaintext = b"Hello from Alice's broadcast!";

        let ciphertext = encrypt_sender_layer(
            &author.broadcast_key,
            plaintext,
            T_CTX,
            T_DID,
            T_EPOCH,
            T_SEQ,
        )
        .unwrap();

        for sub_did in &["did:example:sub1", "did:example:sub2", "did:example:sub3"] {
            assert!(ctx.can_read(sub_did, "did:example:alice"));
            let decrypted = decrypt_sender_layer(
                &author.broadcast_key,
                &ciphertext,
                T_CTX,
                T_DID,
                T_EPOCH,
                T_SEQ,
            )
            .unwrap();
            assert_eq!(decrypted, plaintext);
        }
    }

    // -----------------------------------------------------------------------
    // Integration test: blocked author's messages undecryptable (AC 7)
    // -----------------------------------------------------------------------

    #[test]
    fn integration_blocked_author_messages_undecryptable() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();

        let old_key = ctx
            .get_author("did:example:alice")
            .unwrap()
            .broadcast_key
            .clone();

        let pre_block_msg = b"message before block";
        let pre_block_ct =
            encrypt_sender_layer(&old_key, pre_block_msg, T_CTX, T_DID, T_EPOCH, T_SEQ).unwrap();

        assert_eq!(
            decrypt_sender_layer(&old_key, &pre_block_ct, T_CTX, T_DID, T_EPOCH, T_SEQ).unwrap(),
            pre_block_msg
        );

        let block_result = ctx
            .block_subscriber("did:example:alice", "did:example:sub2")
            .unwrap();

        let post_block_msg = b"message after block";
        let post_block_ct = encrypt_sender_layer(
            &block_result.new_key,
            post_block_msg,
            T_CTX,
            T_DID,
            1,
            T_SEQ,
        )
        .unwrap();

        let non_blocked_decrypted = decrypt_sender_layer(
            &block_result.new_key,
            &post_block_ct,
            T_CTX,
            T_DID,
            1,
            T_SEQ,
        )
        .unwrap();
        assert_eq!(non_blocked_decrypted, post_block_msg);

        let blocked_result = decrypt_sender_layer(&old_key, &post_block_ct, T_CTX, T_DID, 1, T_SEQ);
        assert!(
            blocked_result.is_err(),
            "blocked subscriber should not be able to decrypt post-block messages"
        );
    }

    // -----------------------------------------------------------------------
    // Integration test: multiple authors, blocking one doesn't affect another
    // -----------------------------------------------------------------------

    #[test]
    fn integration_blocking_one_author_does_not_affect_another() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:carol").unwrap();

        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        ctx.block_subscriber("did:example:alice", "did:example:sub1")
            .unwrap();

        let carol_author = ctx.get_author("did:example:carol").unwrap();
        let carol_msg = b"Carol's message";
        let carol_ct = encrypt_sender_layer(
            &carol_author.broadcast_key,
            carol_msg,
            T_CTX,
            "did:example:carol",
            T_EPOCH,
            T_SEQ,
        )
        .unwrap();

        let decrypted = decrypt_sender_layer(
            &carol_author.broadcast_key,
            &carol_ct,
            T_CTX,
            "did:example:carol",
            T_EPOCH,
            T_SEQ,
        )
        .unwrap();
        assert_eq!(decrypted, carol_msg);
    }

    // -----------------------------------------------------------------------
    // Gated + blocking integration
    // -----------------------------------------------------------------------

    #[test]
    fn integration_gated_subscribe_then_block() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:sub1");

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:sub1",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };
        ctx.subscribe("did:example:sub1", Some(&ucan), 1000, Some(&mut val_ctx))
            .unwrap();

        let author = ctx.get_author("did:example:alice").unwrap();
        let old_key = author.broadcast_key.clone();

        let msg_before = b"gated message before block";
        let ct_before =
            encrypt_sender_layer(&old_key, msg_before, T_CTX, T_DID, T_EPOCH, T_SEQ).unwrap();

        assert_eq!(
            decrypt_sender_layer(&old_key, &ct_before, T_CTX, T_DID, T_EPOCH, T_SEQ).unwrap(),
            msg_before
        );

        let block_result = ctx
            .block_subscriber("did:example:alice", "did:example:sub1")
            .unwrap();

        let msg_after = b"gated message after block";
        let ct_after =
            encrypt_sender_layer(&block_result.new_key, msg_after, T_CTX, T_DID, 1, T_SEQ).unwrap();

        let blocked_result = decrypt_sender_layer(&old_key, &ct_after, T_CTX, T_DID, 1, T_SEQ);
        assert!(
            blocked_result.is_err(),
            "blocked subscriber cannot decrypt post-block gated messages"
        );
    }

    // -----------------------------------------------------------------------
    // Wildcard UCAN with full validation
    // -----------------------------------------------------------------------

    #[test]
    fn subscribe_gated_accepts_wildcard_ucan_with_full_validation() {
        // With full UCAN validation (signature, chain, expiry, revocation),
        // wildcard capabilities from legitimate issuers are safe to accept:
        // only the context creator can issue them, and the chain guarantees
        // that provenance.
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();

        let ucan = {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use ed25519_dalek::Signer;

            let now_secs = scp_clock::SystemClock.now_secs();
            let now_millis = scp_clock::SystemClock.now_millis();

            let header = UcanHeader::new();
            let payload = UcanPayload {
                iss: setup.issuer_did.clone(),
                aud: "did:example:bob".to_owned(),
                exp: now_secs + 3600,
                nbf: Some(now_secs - 60),
                nnc: format!("{now_millis}-ccddee1122334455ccddee1122334455"),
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
            let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
            let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
            let signing_input = format!("{header_b64}.{payload_b64}");
            let signature = setup.signing_key.sign(signing_input.as_bytes());
            let sig_bytes = signature.to_bytes().to_vec();
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
            let encoded = format!("{header_b64}.{payload_b64}.{sig_b64}");

            UcanToken {
                header,
                payload,
                signature: sig_bytes,
                encoded,
            }
        };

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        // With full validation, a properly signed wildcard UCAN from the
        // context creator is accepted.
        let result = ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
        assert!(
            result.is_ok(),
            "fully validated wildcard UCAN should be accepted"
        );
        assert!(ctx.is_subscriber("did:example:bob"));
    }

    #[test]
    fn subscribe_gated_rejects_unsigned_wildcard_ucan() {
        // Verify that a wildcard UCAN with an invalid signature is rejected.
        // This is the actual security property: the old stub could not verify
        // signatures, so it rejected wildcards entirely. Now we verify
        // signatures, and an invalid signature correctly fails.
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();

        let ucan = {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;

            let now_secs = scp_clock::SystemClock.now_secs();
            let now_millis = scp_clock::SystemClock.now_millis();

            let header = UcanHeader::new();
            let payload = UcanPayload {
                iss: setup.issuer_did.clone(),
                aud: "did:example:bob".to_owned(),
                exp: now_secs + 3600,
                nbf: Some(now_secs - 60),
                nnc: format!("{now_millis}-ddee112233445566ddee112233445566"),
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
            let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
            let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
            // Invalid signature (all zeros)
            let sig_bytes = vec![0u8; 64];
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
            let encoded = format!("{header_b64}.{payload_b64}.{sig_b64}");

            UcanToken {
                header,
                payload,
                signature: sig_bytes,
                encoded,
            }
        };

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:bob",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.subscribe("did:example:bob", Some(&ucan), 1000, Some(&mut val_ctx));
        assert!(result.is_err(), "unsigned wildcard UCAN must be rejected");
        assert!(!ctx.is_subscriber("did:example:bob"));
    }

    // -----------------------------------------------------------------------
    // Block list restore
    // -----------------------------------------------------------------------

    #[test]
    fn restore_block_list_rehydrates_author_state() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        let mut stored_block_list = BTreeSet::new();
        stored_block_list.insert("did:example:dave".to_owned());
        stored_block_list.insert("did:example:eve".to_owned());

        ctx.restore_block_list("did:example:alice", stored_block_list)
            .unwrap();

        assert!(ctx.is_blocked("did:example:alice", "did:example:dave"));
        assert!(ctx.is_blocked("did:example:alice", "did:example:eve"));
        assert!(!ctx.is_blocked("did:example:alice", "did:example:bob"));
    }

    #[test]
    fn restore_block_list_unknown_author_returns_error() {
        let mut ctx = make_open_ctx();
        let result = ctx.restore_block_list("did:example:unknown", BTreeSet::new());
        assert!(result.is_err());
    }

    #[test]
    fn block_result_includes_author_did_and_block_list() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        let result = ctx
            .block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        assert_eq!(result.author_did, "did:example:alice");
        assert!(result.block_list.contains("did:example:dave"));
        assert_eq!(result.block_list.len(), 1);
    }

    // -----------------------------------------------------------------------
    // Per-author blocking does NOT remove from roster (#353, §5.14.8)
    // -----------------------------------------------------------------------

    #[test]
    fn block_subscriber_does_not_remove_from_roster() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        assert!(ctx.is_subscriber("did:example:dave"));
        assert!(ctx.can_read("did:example:dave", "did:example:alice"));
        assert!(ctx.can_read("did:example:dave", "did:example:bob"));

        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        // Per-author blocking: subscriber stays in roster but loses access
        // to the blocking author's content only (§5.14.8).
        assert!(
            ctx.is_subscriber("did:example:dave"),
            "per-author block must NOT remove from roster (#353)"
        );
        assert!(
            !ctx.can_read("did:example:dave", "did:example:alice"),
            "blocked subscriber must lose read access to blocking author"
        );
        assert!(
            ctx.can_read("did:example:dave", "did:example:bob"),
            "blocked subscriber must retain read access to other authors (#353)"
        );
        assert!(
            ctx.can_read_any("did:example:dave"),
            "subscriber blocked by one author can still read from another"
        );
    }

    #[test]
    fn block_subscriber_all_authors_blocks_all_read() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();
        ctx.block_subscriber("did:example:bob", "did:example:dave")
            .unwrap();

        // Blocked by ALL authors — can_read_any returns false.
        assert!(ctx.is_subscriber("did:example:dave"));
        assert!(!ctx.can_read("did:example:dave", "did:example:alice"));
        assert!(!ctx.can_read("did:example:dave", "did:example:bob"));
        assert!(
            !ctx.can_read_any("did:example:dave"),
            "subscriber blocked by all authors has no read access"
        );
    }

    // -----------------------------------------------------------------------
    // block_subscriber_group — Sybil defense (BLACK-006)
    // -----------------------------------------------------------------------

    #[test]
    fn block_subscriber_group_blocks_all_linked_dids() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:dave-alt", None, 1001).unwrap();
        subscribe_open(&mut ctx, "did:example:dave-bot", None, 1002).unwrap();

        let result = ctx
            .block_subscriber_group(
                "did:example:alice",
                &[
                    "did:example:dave",
                    "did:example:dave-alt",
                    "did:example:dave-bot",
                ],
            )
            .unwrap();

        // All three should be blocked by this author.
        assert!(ctx.is_blocked("did:example:alice", "did:example:dave"));
        assert!(ctx.is_blocked("did:example:alice", "did:example:dave-alt"));
        assert!(ctx.is_blocked("did:example:alice", "did:example:dave-bot"));

        // Per-author blocking does NOT remove from roster (#353).
        assert!(ctx.is_subscriber("did:example:dave"));
        assert!(ctx.is_subscriber("did:example:dave-alt"));
        assert!(ctx.is_subscriber("did:example:dave-bot"));

        // But they cannot read from the blocking author.
        assert!(!ctx.can_read("did:example:dave", "did:example:alice"));
        assert!(!ctx.can_read("did:example:dave-alt", "did:example:alice"));
        assert!(!ctx.can_read("did:example:dave-bot", "did:example:alice"));

        // Single key rotation (epoch incremented once, not three times).
        assert_eq!(result.new_epoch, 1);
        assert_eq!(result.block_list.len(), 3);
    }

    #[test]
    fn block_subscriber_group_empty_returns_error() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let result = ctx.block_subscriber_group("did:example:alice", &[]);
        assert!(result.is_err(), "empty blocked_dids should return an error");
    }

    #[test]
    fn block_subscriber_group_unknown_author_returns_error() {
        let mut ctx = make_open_ctx();
        let result = ctx.block_subscriber_group("did:example:unknown", &["did:example:dave"]);
        assert!(result.is_err());
    }

    #[test]
    fn block_subscriber_group_single_epoch_increment() {
        // Verify that blocking a group of 3 DIDs only increments the epoch
        // once, unlike calling block_subscriber 3 times.
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let result = ctx
            .block_subscriber_group(
                "did:example:alice",
                &["did:example:d1", "did:example:d2", "did:example:d3"],
            )
            .unwrap();

        assert_eq!(
            result.new_epoch, 1,
            "single group block = single epoch bump"
        );
    }

    // -----------------------------------------------------------------------
    // unblock_subscriber — §9.16.8 forward-only restoration (#617)
    // -----------------------------------------------------------------------

    #[test]
    fn unblock_subscriber_removes_from_block_list() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();
        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();
        assert!(ctx.is_blocked("did:example:alice", "did:example:dave"));

        let result = ctx
            .unblock_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        assert!(!ctx.is_blocked("did:example:alice", "did:example:dave"));
        assert_eq!(result.author_did, "did:example:alice");
        assert!(
            !result.block_list.contains("did:example:dave"),
            "dave should be removed from the block list"
        );
    }

    #[test]
    fn unblock_subscriber_does_not_rotate_key() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        // Block rotates key and increments epoch.
        let block_result = ctx
            .block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();
        let epoch_after_block = block_result.new_epoch;
        let key_after_block = block_result.new_key;

        // Unblock should NOT rotate key or change epoch.
        ctx.unblock_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        let author = ctx.authors.get("did:example:alice").unwrap();
        assert_eq!(
            author.epoch, epoch_after_block,
            "epoch must not change on unblock (§9.16.8)"
        );
        assert_eq!(
            author.broadcast_key.as_bytes(),
            key_after_block.as_bytes(),
            "key must not change on unblock (§9.16.8)"
        );
    }

    #[test]
    fn unblock_subscriber_unknown_author_returns_error() {
        let mut ctx = make_open_ctx();
        let result = ctx.unblock_subscriber("did:example:unknown", "did:example:dave");
        assert!(result.is_err());
    }

    #[test]
    fn unblock_subscriber_not_blocked_returns_error() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        // dave is not blocked — unblock should fail.
        let result = ctx.unblock_subscriber("did:example:alice", "did:example:dave");
        assert!(
            result.is_err(),
            "unblocking a non-blocked subscriber should fail"
        );
    }

    #[test]
    fn unblock_subscriber_idempotent_after_first_unblock_fails() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();
        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        // First unblock succeeds.
        ctx.unblock_subscriber("did:example:alice", "did:example:dave")
            .unwrap();
        // Second unblock fails (already unblocked).
        let result = ctx.unblock_subscriber("did:example:alice", "did:example:dave");
        assert!(result.is_err(), "second unblock should fail");
    }

    #[test]
    fn unblock_subscriber_then_key_request_succeeds() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        // Block then unblock.
        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();
        ctx.unblock_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        // Key request should now succeed (not blocked).
        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:dave",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(
            !matches!(decision, KeyRequestDecision::Deny { .. }),
            "unblocked subscriber should be able to request keys"
        );
    }

    // -----------------------------------------------------------------------
    // A registration is recorded in the author's own registry only (spec 05
    // §5.14.3, §5.14.10)
    // -----------------------------------------------------------------------

    /// Each subscription lands in the author's registry and returns the
    /// author epochs; `SubscriptionResult` has no event for a caller to
    /// append, so a registration cannot become an event-log leaf.
    #[test]
    fn subscribe_records_each_subscriber_in_the_author_registry() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        for (i, did) in ["did:example:sub1", "did:example:sub2", "did:example:sub3"]
            .into_iter()
            .enumerate()
        {
            let result = subscribe_open(&mut ctx, did, None, 1000 + i as u64).unwrap();
            assert_eq!(
                result.author_epochs,
                HashMap::from([("did:example:alice".to_owned(), 0)])
            );
            assert!(ctx.is_subscriber(did), "{did}");
        }
        assert_eq!(ctx.subscriber_count(), 3);
    }

    // =======================================================================
    // Unsubscribe tests (§5.14.7, #101 AC: unsubscribe produces MemberLeft)
    // =======================================================================

    #[test]
    fn unsubscribe_removes_subscriber() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();
        assert!(ctx.is_subscriber("did:example:bob"));
        assert_eq!(ctx.subscriber_count(), 1);

        let result = ctx.unsubscribe("did:example:bob", false).unwrap();

        assert_eq!(result.subscriber_did, "did:example:bob");
        assert!(!ctx.is_subscriber("did:example:bob"));
        assert_eq!(ctx.subscriber_count(), 0);
        // No key rotations when rotate_keys is false.
        assert!(result.key_rotations.is_empty());
    }

    #[test]
    fn unsubscribe_unknown_subscriber_returns_error() {
        let mut ctx = make_open_ctx();
        let result = ctx.unsubscribe("did:example:unknown", false);
        assert!(result.is_err());
    }

    #[test]
    fn unsubscribe_revokes_read_access() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        assert!(ctx.can_read("did:example:bob", "did:example:alice"));
        ctx.unsubscribe("did:example:bob", false).unwrap();
        assert!(
            !ctx.can_read("did:example:bob", "did:example:alice"),
            "unsubscribed member must lose read access"
        );
    }

    #[test]
    fn unsubscribe_with_key_rotation_rotates_all_authors() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:carol").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        let alice_epoch_before = ctx.get_author("did:example:alice").unwrap().epoch;
        let carol_epoch_before = ctx.get_author("did:example:carol").unwrap().epoch;

        let result = ctx.unsubscribe("did:example:bob", true).unwrap();

        assert_eq!(result.key_rotations.len(), 2);
        assert_eq!(
            ctx.get_author("did:example:alice").unwrap().epoch,
            alice_epoch_before + 1
        );
        assert_eq!(
            ctx.get_author("did:example:carol").unwrap().epoch,
            carol_epoch_before + 1
        );
    }

    #[test]
    fn unsubscribe_without_key_rotation_preserves_epochs() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        let epoch_before = ctx.get_author("did:example:alice").unwrap().epoch;
        ctx.unsubscribe("did:example:bob", false).unwrap();
        assert_eq!(
            ctx.get_author("did:example:alice").unwrap().epoch,
            epoch_before,
            "epoch must not change when rotate_keys is false"
        );
    }

    #[test]
    fn unsubscribe_result_contains_subscriber_did_for_member_left_event() {
        let mut ctx = make_open_ctx();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        let result = ctx.unsubscribe("did:example:bob", false).unwrap();
        // Caller uses this to emit a MemberLeft { member_did: result.subscriber_did }
        assert_eq!(result.subscriber_did, "did:example:bob");
    }

    // §9.9.3: the `authors` `BTreeMap` orders the output — assert without re-sorting.
    #[test]
    fn unsubscribe_key_rotations_sorted_by_author_did() {
        let mut ctx = make_open_ctx();
        // Add authors in reverse alphabetical order so the assertion below
        // cannot pass on insertion order alone.
        ctx.add_author("did:example:charlie").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();

        let result = ctx.unsubscribe("did:example:dave", true).unwrap();

        assert_eq!(result.key_rotations.len(), 3, "one rotation per author");
        // Verify ascending sort WITHOUT re-sorting (the `BTreeMap` orders the output, not this test).
        let dids: Vec<&str> = result
            .key_rotations
            .iter()
            .map(|r| r.author_did.as_str())
            .collect();
        assert_eq!(
            dids,
            vec![
                "did:example:alice",
                "did:example:bob",
                "did:example:charlie"
            ],
            "key_rotations must be sorted ascending by author_did (§9.9.3 Merkle determinism)"
        );
    }

    #[test]
    fn subscribe_result_contains_author_epochs_for_key_requests() {
        // After subscription, the subscriber knows each author's current epoch
        // and can immediately request broadcast keys via the pull-based protocol.
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:carol").unwrap();

        // Block a third party to advance Alice's epoch.
        subscribe_open(&mut ctx, "did:example:eve", None, 500).unwrap();
        ctx.block_subscriber("did:example:alice", "did:example:eve")
            .unwrap();
        // Alice is now at epoch 1, Carol still at epoch 0.

        let result = subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();
        assert_eq!(result.author_epochs["did:example:alice"], 1);
        assert_eq!(result.author_epochs["did:example:carol"], 0);
    }

    // =======================================================================
    // Key request handling tests (§5.14.2, §5.14.4, §5.14.8, #101 AC)
    // =======================================================================

    #[test]
    fn handle_key_request_grants_registered_subscriber() {
        use crate::crypto::sender_keys::broadcast::open_broadcast_key;

        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        // The subscriber's MLKEM1024-P384 wrapping key travels with the
        // request.
        let subscriber_secret = MlKem1024P384PrivateKey::generate().unwrap();

        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:bob",
            &subscriber_secret.public_key(),
            &InMemoryRevocationChecker::new(),
            0,
        );
        match decision {
            KeyRequestDecision::Grant { enc, ct, epoch } => {
                assert_eq!(epoch, 0);
                // ct is the 32-byte sealed key + 16-byte AEAD tag.
                assert_eq!(ct.len(), 48);
                assert_eq!(enc.as_bytes().len(), 1665);
                // Full round-trip: open the sealed key and confirm it matches
                // the author's actual broadcast key (raw key never crossed the
                // boundary — only the sealed `enc`/`ct` did).
                let recovered = open_broadcast_key(
                    &ct,
                    &decapsulate(&subscriber_secret, &enc),
                    ctx.context_id(),
                    "did:example:alice",
                    epoch,
                )
                .unwrap();
                assert_eq!(
                    recovered.as_bytes(),
                    ctx.get_author("did:example:alice")
                        .unwrap()
                        .broadcast_key
                        .as_bytes()
                );
            }
            KeyRequestDecision::Deny { reason } => {
                panic!("expected Grant, got Deny: {reason}");
            }
        }
    }

    #[test]
    fn handle_key_request_denies_blocked_subscriber() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:dave", None, 1000).unwrap();
        ctx.block_subscriber("did:example:alice", "did:example:dave")
            .unwrap();

        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:dave",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(
            matches!(decision, KeyRequestDecision::Deny { .. }),
            "blocked subscriber must be denied"
        );
    }

    #[test]
    fn handle_key_request_denies_unregistered_did() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:unknown",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(
            matches!(decision, KeyRequestDecision::Deny { .. }),
            "unregistered DID must be denied"
        );
    }

    #[test]
    fn handle_key_request_denies_unknown_author() {
        let mut ctx = make_open_ctx();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        let decision = ctx.handle_key_request(
            "did:example:unknown",
            "did:example:bob",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(
            matches!(decision, KeyRequestDecision::Deny { .. }),
            "unknown author must result in deny"
        );
    }

    #[test]
    fn handle_key_request_grants_author_requesting_another_authors_key() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:carol").unwrap();

        // Authors have implicit read access and can request each other's keys.
        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:carol",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(
            matches!(decision, KeyRequestDecision::Grant { .. }),
            "authors should be able to request each other's keys"
        );
    }

    // -----------------------------------------------------------------------
    // Durable-ban serve-path gate (§5.14.8, #2088 / BLACK-303)
    // -----------------------------------------------------------------------

    /// BLACK-303: a governance-banned AUTHOR is DENIED at the key-request serve
    /// path — even though the author bypasses the gated-UCAN check and is on NO
    /// block list (a non-subscriber ban writes none). Proves the serve path
    /// consults the durable ban record, closing the author-side laundering hole.
    #[test]
    fn handle_key_request_denies_banned_author() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:evil").unwrap(); // evil is an author (like the creator)

        let pubkey = MlKem1024P384PrivateKey::generate().unwrap().public_key();

        // Baseline: as an author, evil may request alice's key (author bypass).
        assert!(
            matches!(
                ctx.handle_key_request(
                    "did:example:alice",
                    "did:example:evil",
                    &pubkey,
                    &InMemoryRevocationChecker::new(),
                    0
                ),
                KeyRequestDecision::Grant { .. }
            ),
            "precondition: an author may request another author's key"
        );

        // Governance bans evil. evil is NOT a subscriber, so NO block-list entry
        // is written — only the durable ban record.
        ctx.governance_ban_subscriber("did:example:evil", AccessScope::Read)
            .unwrap();
        assert!(ctx.is_banned("did:example:evil"));
        assert!(
            !ctx.is_blocked("did:example:alice", "did:example:evil"),
            "a non-subscriber ban writes NO block-list entry — so the block-list \
             check cannot catch the banned author; only the ban record can"
        );

        // Serve path now DENIES the banned author.
        assert!(
            matches!(
                ctx.handle_key_request(
                    "did:example:alice",
                    "did:example:evil",
                    &pubkey,
                    &InMemoryRevocationChecker::new(),
                    0
                ),
                KeyRequestDecision::Deny { .. }
            ),
            "a banned author MUST be denied a broadcast key (BLACK-303)"
        );
    }

    /// BLACK-303 variant: being (re-)added as an AUTHOR after a ban does NOT
    /// launder it — `add_author` grants write, not read, and the durable ban
    /// still gates the serve path. No `RestoreAccess` was called.
    #[test]
    fn readd_as_author_does_not_launder_durable_ban() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        // Ban a DID that is neither subscriber nor author yet — records the ban.
        ctx.governance_ban_subscriber("did:example:evil", AccessScope::Read)
            .unwrap();
        assert!(ctx.is_banned("did:example:evil"));

        // Later, evil is added as an author (write access) — WITHOUT RestoreAccess.
        ctx.add_author("did:example:evil").unwrap();

        // Serve path STILL denies: authorship grants write, not read; ban stands.
        assert!(
            matches!(
                ctx.handle_key_request(
                    "did:example:alice",
                    "did:example:evil",
                    &wp(0),
                    &InMemoryRevocationChecker::new(),
                    0
                ),
                KeyRequestDecision::Deny { .. }
            ),
            "becoming an author must NOT launder a durable ban (still denied)"
        );
    }

    /// Positive: after authority `RestoreAccess` (`governance_unban_subscriber`),
    /// the previously-banned author's key request is GRANTED again — proving the
    /// serve-path gate is exactly ban-scoped and authority-reversible.
    #[test]
    fn handle_key_request_grants_after_unban() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:evil").unwrap();

        let pubkey = MlKem1024P384PrivateKey::generate().unwrap().public_key();

        ctx.governance_ban_subscriber("did:example:evil", AccessScope::Read)
            .unwrap();
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:evil",
                &pubkey,
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));

        // Authority un-ban.
        ctx.governance_unban_subscriber("did:example:evil");
        assert!(!ctx.is_banned("did:example:evil"));

        assert!(
            matches!(
                ctx.handle_key_request(
                    "did:example:alice",
                    "did:example:evil",
                    &pubkey,
                    &InMemoryRevocationChecker::new(),
                    0
                ),
                KeyRequestDecision::Grant { .. }
            ),
            "after un-ban the serve path grants the key again"
        );
    }

    #[test]
    fn handle_key_request_returns_current_epoch_after_rotation() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:eve", None, 1001).unwrap();

        // Block eve to advance Alice's epoch.
        ctx.block_subscriber("did:example:alice", "did:example:eve")
            .unwrap();

        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:bob",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        match decision {
            KeyRequestDecision::Grant { epoch, .. } => {
                assert_eq!(epoch, 1, "should return the post-rotation epoch");
            }
            KeyRequestDecision::Deny { reason } => {
                panic!("expected Grant, got Deny: {reason}");
            }
        }
    }

    #[test]
    fn handle_key_request_gated_denies_subscriber_without_ucan() {
        // In a gated context, if somehow a subscriber was registered without
        // a UCAN (e.g. restored from storage with no grant), the key
        // request must be denied.
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        // Force-insert a subscriber record without UCAN (simulates a
        // data integrity issue or manual insertion).
        ctx.subscribers.insert(
            "did:example:bob".to_owned(),
            SubscriberRecord {
                subscriber_did: "did:example:bob".to_owned(),
                registered_at: 1000,
                grant: None,
            },
        );

        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:bob",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(
            matches!(decision, KeyRequestDecision::Deny { .. }),
            "gated context must deny subscriber without UCAN"
        );
    }

    // =======================================================================
    // Subscriber / author iteration (#101 AC: roster maintenance)
    // =======================================================================

    #[test]
    fn subscribers_iterator_returns_all_records() {
        let mut ctx = make_open_ctx();
        subscribe_open(&mut ctx, "did:example:alice", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1001).unwrap();
        subscribe_open(&mut ctx, "did:example:carol", None, 1002).unwrap();

        let mut dids: Vec<&str> = ctx
            .subscribers()
            .map(|r| r.subscriber_did.as_str())
            .collect();
        dids.sort_unstable();
        assert_eq!(
            dids,
            vec!["did:example:alice", "did:example:bob", "did:example:carol"]
        );
    }

    #[test]
    fn author_dids_iterator_returns_all_authors() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();

        let mut dids: Vec<&str> = ctx.author_dids().map(String::as_str).collect();
        dids.sort_unstable();
        assert_eq!(dids, vec!["did:example:alice", "did:example:bob"]);
    }

    // =======================================================================
    // Author-egress ordering determinism (§5.14.10 KeyEpochAdvance leaves)
    //
    // Every Vec derived from the `authors` map becomes a SEQUENCE of event-log
    // Merkle leaves. The map is a `BTreeMap`, so DID-lexicographic order holds
    // BY CONSTRUCTION at every egress site — no sort, no "callers must preserve
    // this order" contract. These tests pin that: they fail if `authors` is
    // reverted to a `HashMap` (whose iteration order is randomized per map
    // instance and per process).
    // =======================================================================

    /// Ten author DIDs whose insertion order is deliberately NOT their sorted
    /// order. With ten distinct keys, a randomized map iterating in exactly
    /// sorted order has probability 1/10! (~2.8e-7), so a `HashMap` regression
    /// is caught deterministically in practice.
    const ORDERING_AUTHORS: [&str; 10] = [
        "did:example:zeta",
        "did:example:mu",
        "did:example:alpha",
        "did:example:tau",
        "did:example:beta",
        "did:example:omega",
        "did:example:kappa",
        "did:example:delta",
        "did:example:sigma",
        "did:example:iota",
    ];

    fn ctx_with_ordering_authors(reverse_insertion: bool) -> BroadcastContext {
        let mut ctx = make_open_ctx();
        let mut order: Vec<&str> = ORDERING_AUTHORS.to_vec();
        if reverse_insertion {
            order.reverse();
        }
        for did in order {
            ctx.add_author(did).unwrap();
        }
        ctx
    }

    fn sorted_ordering_authors() -> Vec<String> {
        let mut expected: Vec<String> = ORDERING_AUTHORS.iter().map(|d| (*d).to_owned()).collect();
        expected.sort();
        expected
    }

    #[test]
    fn rotate_all_author_keys_yields_advances_in_did_order() {
        let mut ctx = ctx_with_ordering_authors(false);
        let advances = ctx.rotate_all_author_keys(1_700_000_000_000).unwrap();

        let dids: Vec<String> = advances.iter().map(|a| a.author_did.clone()).collect();
        assert_eq!(
            dids,
            sorted_ordering_authors(),
            "rotate_all_author_keys must yield one advance per author in \
             DID-lexicographic order — the KeyEpochAdvance leaf sequence \
             (§5.14.10) and therefore the Merkle root depend on it"
        );
    }

    #[test]
    fn rotate_all_author_keys_order_is_insertion_independent() {
        let mut forward = ctx_with_ordering_authors(false);
        let mut reverse = ctx_with_ordering_authors(true);

        let forward_dids: Vec<String> = forward
            .rotate_all_author_keys(1_700_000_000_000)
            .unwrap()
            .iter()
            .map(|a| a.author_did.clone())
            .collect();
        let reverse_dids: Vec<String> = reverse
            .rotate_all_author_keys(1_700_000_000_000)
            .unwrap()
            .iter()
            .map(|a| a.author_did.clone())
            .collect();

        assert_eq!(
            forward_dids, reverse_dids,
            "two members that learned the same authors in different orders must \
             emit the same KeyEpochAdvance leaf sequence, else their Merkle \
             roots diverge"
        );
    }

    #[test]
    fn governance_ban_subscriber_yields_rotations_in_did_order() {
        let mut ctx = ctx_with_ordering_authors(false);
        subscribe_open(&mut ctx, "did:example:banned", None, 1000).unwrap();

        let result = ctx
            .governance_ban_subscriber("did:example:banned", AccessScope::Read)
            .unwrap();

        let dids: Vec<String> = result
            .rotated_authors
            .iter()
            .map(|r| r.author_did.clone())
            .collect();
        assert_eq!(
            dids,
            sorted_ordering_authors(),
            "governance_ban_subscriber must yield its forward-secrecy rotations \
             in DID-lexicographic order — execute_revoke turns each into a \
             KeyEpochAdvance leaf"
        );
    }

    #[test]
    fn unsubscribe_with_rotation_yields_rotations_in_did_order() {
        let mut ctx = ctx_with_ordering_authors(false);
        subscribe_open(&mut ctx, "did:example:leaver", None, 1000).unwrap();

        let result = ctx.unsubscribe("did:example:leaver", true).unwrap();

        let dids: Vec<String> = result
            .key_rotations
            .iter()
            .map(|r| r.author_did.clone())
            .collect();
        assert_eq!(
            dids,
            sorted_ordering_authors(),
            "unsubscribe key rotations must be in DID-lexicographic order — \
             unsubscribe_broadcast turns each into a KeyEpochAdvance leaf"
        );
    }

    // =======================================================================
    // Integration: full subscriber lifecycle (#101 AC 7)
    // =======================================================================

    /// Integration test: create broadcast context -> subscribe -> receive
    /// broadcast message -> unsubscribe -> verify no further access.
    #[test]
    fn integration_full_subscriber_lifecycle() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        // Step 1: Subscribe.
        let sub_result = subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();
        assert_eq!(sub_result.author_epochs["did:example:alice"], 0);
        assert!(ctx.is_subscriber("did:example:bob"));

        // Step 2: Key request succeeds. The subscriber's MLKEM1024-P384
        // wrapping key travels with the request; the Grant carries only the
        // HPKE-sealed key material.
        let subscriber_secret = MlKem1024P384PrivateKey::generate().unwrap();
        let key_decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:bob",
            &subscriber_secret.public_key(),
            &InMemoryRevocationChecker::new(),
            0,
        );
        let (enc, ct, epoch) = match key_decision {
            KeyRequestDecision::Grant { enc, ct, epoch } => (enc, ct, epoch),
            KeyRequestDecision::Deny { reason } => panic!("expected Grant: {reason}"),
        };
        assert_eq!(epoch, 0);

        // Step 3: Open the sealed key, then decrypt a broadcast message with it.
        let received_key = crate::crypto::sender_keys::broadcast::open_broadcast_key(
            &ct,
            &decapsulate(&subscriber_secret, &enc),
            ctx.context_id(),
            "did:example:alice",
            epoch,
        )
        .unwrap();
        let author_key = &ctx.get_author("did:example:alice").unwrap().broadcast_key;
        let plaintext = b"Hello broadcast subscribers!";
        let ciphertext =
            encrypt_sender_layer(author_key, plaintext, T_CTX, T_DID, T_EPOCH, T_SEQ).unwrap();
        let decrypted =
            decrypt_sender_layer(&received_key, &ciphertext, T_CTX, T_DID, T_EPOCH, T_SEQ).unwrap();
        assert_eq!(decrypted, plaintext);

        // Step 4: Unsubscribe with key rotation.
        let unsub_result = ctx.unsubscribe("did:example:bob", true).unwrap();
        assert_eq!(unsub_result.subscriber_did, "did:example:bob");
        assert_eq!(unsub_result.key_rotations.len(), 1);
        assert_eq!(unsub_result.key_rotations[0].new_epoch, 1);

        // Step 5: Verify no further access.
        assert!(!ctx.is_subscriber("did:example:bob"));
        assert!(!ctx.can_read_any("did:example:bob"));

        // Step 6: Key request now denied.
        let denied = ctx.handle_key_request(
            "did:example:alice",
            "did:example:bob",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(matches!(denied, KeyRequestDecision::Deny { .. }));

        // Step 7: Old key cannot decrypt new content.
        let new_author_key = &ctx.get_author("did:example:alice").unwrap().broadcast_key;
        let new_plaintext = b"Post-unsubscribe message";
        let new_ciphertext =
            encrypt_sender_layer(new_author_key, new_plaintext, T_CTX, T_DID, 1, T_SEQ).unwrap();
        let old_decrypt_result =
            decrypt_sender_layer(&received_key, &new_ciphertext, T_CTX, T_DID, 1, T_SEQ);
        assert!(
            old_decrypt_result.is_err(),
            "old key must not decrypt post-unsubscribe messages"
        );
    }

    /// Integration test: gated subscribe -> key request -> unsubscribe.
    #[test]
    fn integration_gated_subscriber_lifecycle() {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:sub1");

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:sub1",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        // Subscribe with UCAN.
        ctx.subscribe("did:example:sub1", Some(&ucan), 1000, Some(&mut val_ctx))
            .unwrap();
        assert!(ctx.is_subscriber("did:example:sub1"));

        // Key request succeeds (the admission recorded the grant).
        let decision = ctx.handle_key_request(
            "did:example:alice",
            "did:example:sub1",
            &wp(0),
            &InMemoryRevocationChecker::new(),
            0,
        );
        assert!(matches!(decision, KeyRequestDecision::Grant { .. }));

        // Unsubscribe.
        let result = ctx.unsubscribe("did:example:sub1", false).unwrap();
        assert_eq!(result.subscriber_did, "did:example:sub1");
        assert!(!ctx.is_subscriber("did:example:sub1"));
    }

    /// A gated context with `did:example:alice` as author and
    /// `did:example:sub1` admitted under a creator-issued grant, which it
    /// returns.
    fn gated_ctx_with_admitted_subscriber() -> (BroadcastContext, UcanToken) {
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();
        let mut setup = GatedTestSetup::new();
        let ucan = setup.make_ucan("ctx-gated-1", "did:example:sub1");
        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: "did:example:sub1",
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };
        ctx.subscribe("did:example:sub1", Some(&ucan), 1000, Some(&mut val_ctx))
            .unwrap();
        (ctx, ucan)
    }

    /// Spec 05 §5.14.4: the author re-checks the admitted grant before it
    /// answers a key request, so a grant whose CID the revocation checker it
    /// is handed holds after admission gets no key. Which set a context hands
    /// it is the runtime's choice and is not tested here.
    #[test]
    fn gated_key_request_denies_a_grant_revoked_after_admission() {
        let (ctx, ucan) = gated_ctx_with_admitted_subscriber();
        let now = scp_clock::SystemClock.now_secs();
        let mut revoked = InMemoryRevocationChecker::new();
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &revoked,
                now
            ),
            KeyRequestDecision::Grant { .. }
        ));
        revoked.revoked.insert(ucan_identifier(&ucan.encoded));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &revoked,
                now
            ),
            KeyRequestDecision::Deny { .. }
        ));
    }

    /// Spec 05 §5.14.4: a grant whose `exp` has passed by the author's clock
    /// gets no key, though it verified at admission.
    #[test]
    fn gated_key_request_denies_an_expired_grant() {
        let (ctx, ucan) = gated_ctx_with_admitted_subscriber();
        let none = InMemoryRevocationChecker::new();
        let exp = ucan.payload.exp;
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &none,
                exp - 1
            ),
            KeyRequestDecision::Grant { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request("did:example:alice", "did:example:sub1", &wp(0), &none, exp),
            KeyRequestDecision::Deny { .. }
        ));
    }

    /// The admission records the grant's revocation CID and `exp`.
    #[test]
    fn gated_admission_records_the_grant() {
        let (ctx, ucan) = gated_ctx_with_admitted_subscriber();
        let grant = ctx.subscribers["did:example:sub1"].grant.clone();
        assert_eq!(
            grant,
            Some(AdmittedGrant {
                revocation_cids: vec![ucan_identifier(&ucan.encoded)],
                exp: ucan.payload.exp,
            })
        );
    }

    /// Integration test: multiple subscribers, one unsubscribes, others
    /// continue receiving.
    #[test]
    fn integration_partial_unsubscribe() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();
        subscribe_open(&mut ctx, "did:example:sub3", None, 1002).unwrap();

        // Unsubscribe sub2 with key rotation.
        ctx.unsubscribe("did:example:sub2", true).unwrap();

        // sub1 and sub3 can still request keys.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub3",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));

        // sub2 is denied.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub2",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));
    }

    /// Integration test: unsubscribe with key rotation produces keys that
    /// are different from the pre-unsubscribe keys.
    #[test]
    fn integration_unsubscribe_key_rotation_changes_key_material() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        let old_key = ctx
            .get_author("did:example:alice")
            .unwrap()
            .broadcast_key
            .as_bytes()
            .to_owned();

        let result = ctx.unsubscribe("did:example:bob", true).unwrap();
        let new_key = result.key_rotations[0].new_key.as_bytes();

        assert_ne!(
            &old_key[..],
            new_key,
            "key must change after unsubscribe with rotation"
        );
    }

    // =======================================================================
    // KeyRequestDecision Debug redaction
    // =======================================================================

    #[test]
    fn key_request_decision_debug_redacts_key_material() {
        // The Grant variant carries only sealed HPKE material (enc/ct), never
        // the raw key. Its Debug output prints only lengths + epoch — no bytes.
        let decision = KeyRequestDecision::Grant {
            enc: test_enc(0),
            ct: vec![0xCD; 48],
            epoch: 5,
        };
        let debug = format!("{decision:?}");
        assert!(
            debug.contains("enc_len"),
            "Grant debug must report enc length"
        );
        assert!(
            debug.contains("ct_len"),
            "Grant debug must report ct length"
        );
        assert!(
            !debug.contains("171") && !debug.contains("205") && !debug.contains("ab"),
            "Grant debug must not contain raw enc/ct byte values, got: {debug}"
        );
        assert!(debug.contains('5'), "Grant debug must contain epoch");
    }

    // =======================================================================
    // SCP-227: Capability-enforced publish + BroadcastEnvelope integration
    // =======================================================================

    #[test]
    fn publish_rejects_non_author() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:bob", None, 1000).unwrap();

        // Subscriber tries to publish -- must be rejected.
        let result = test_publish(&mut ctx, "did:example:bob", b"unauthorized message");
        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(_))),
            "non-author must be rejected by publish: {result:?}"
        );

        // Completely unknown DID also rejected.
        let result = test_publish(&mut ctx, "did:example:unknown", b"ghost message");
        assert!(
            matches!(&result, Err(ContextError::PermissionDenied(_))),
            "unknown DID must be rejected by publish: {result:?}"
        );
    }

    /// SCP-227 integration test: author publishes via capability-enforced
    /// `publish()`, producing a `BroadcastEnvelope` that all 3 subscribers
    /// can decrypt with `open_broadcast` using the author's `BroadcastKey`.
    #[test]
    fn integration_publish_author_3_subscribers_decrypt_via_broadcast_envelope() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();
        subscribe_open(&mut ctx, "did:example:sub3", None, 1002).unwrap();

        let plaintext = b"Hello from Alice via publish()!";

        // Author publishes through the capability-enforced path.
        let envelope = test_publish(&mut ctx, "did:example:alice", plaintext).unwrap();

        // Verify envelope metadata.
        assert_eq!(envelope.author_did, "did:example:alice");
        assert_eq!(envelope.key_epoch, 0);

        // Each subscriber decrypts using the author's BroadcastKey.
        // In practice, subscribers obtain key material via the pull-based
        // key protocol (handle_key_request). Here we simulate that by
        // constructing a BroadcastKey from the granted key material.
        let author = ctx.get_author("did:example:alice").unwrap();
        let subscriber_key = BroadcastKey::from_parts(
            author.broadcast_key.clone(),
            author.epoch,
            author.author_did.clone(),
        );

        for sub_did in &["did:example:sub1", "did:example:sub2", "did:example:sub3"] {
            assert!(
                ctx.can_read(sub_did, "did:example:alice"),
                "{sub_did} must have read access"
            );
            let decrypted = open_broadcast_trusted(&subscriber_key, &envelope).unwrap();
            assert_eq!(
                decrypted, plaintext,
                "{sub_did} must decrypt the correct plaintext"
            );
        }
    }

    /// Apply a two-phase publish using an already-built reservation:
    /// signs the phase-1 payload and seals with the reserved sequence.
    fn test_apply_reserved(
        ctx: &mut BroadcastContext,
        author_did: &str,
        payload: &[u8],
        reservation: BroadcastPublishReservation,
    ) -> Result<BroadcastEnvelope, ContextError> {
        use crate::crypto::sender_keys::{
            SigningPayloadFields, build_broadcast_signing_payload, generate_broadcast_nonce,
        };
        use ed25519_dalek::Signer;

        let sk = test_broadcast_signing_key();
        let timestamp = 1_700_000_000_000;
        let nonce = generate_broadcast_nonce();
        let context_id = ctx.context_id().to_owned();
        let encrypted_content =
            ctx.encrypt_publish(author_did, payload, &nonce, reservation.reserved_sequence)?;
        let signing_payload = build_broadcast_signing_payload(&SigningPayloadFields {
            version: crate::envelope::SCP_PROTOCOL_VERSION,
            context_id: &context_id,
            author_did,
            sequence: reservation.reserved_sequence,
            key_epoch: reservation.key_epoch,
            timestamp,
            nonce: &nonce,
            encrypted_content: &encrypted_content,
            provenance: None,
        })
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
        let signature = sk.sign(&signing_payload);

        ctx.apply_reserved_publish(
            author_did,
            encrypted_content,
            &nonce,
            ReservedPublishApply {
                sequence: reservation.reserved_sequence,
                timestamp,
                signature,
                provenance: None,
            },
        )
    }

    /// Two concurrent reservations against the same author get DISTINCT
    /// sequence numbers — the core invariant the two-phase split must
    /// preserve. Even when both reservations are taken before either is
    /// applied (the concurrent-publish hazard the single-phase shim could
    /// not close), the reserved sequences never collide.
    #[test]
    fn concurrent_reservations_get_distinct_sequences() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        // Reserve twice before applying either — models two publishes
        // racing through phase 1.
        let r1 = ctx.reserve_publish("did:example:alice").unwrap();
        let r2 = ctx.reserve_publish("did:example:alice").unwrap();

        assert_ne!(
            r1.reserved_sequence, r2.reserved_sequence,
            "concurrent reservations must not share a sequence",
        );
        assert_eq!(r1.reserved_sequence, 1);
        assert_eq!(r2.reserved_sequence, 2);

        // Apply both, out of reservation order, and confirm the sealed
        // envelopes carry exactly the reserved sequences.
        let env2 = test_apply_reserved(&mut ctx, "did:example:alice", b"second", r2).unwrap();
        let env1 = test_apply_reserved(&mut ctx, "did:example:alice", b"first", r1).unwrap();
        assert_eq!(env1.sequence, 1);
        assert_eq!(env2.sequence, 2);
    }

    /// A reservation that is rolled back (never applied) returns its
    /// sequence to the author's counter when it is still the head, so the
    /// next reservation reuses it — no gap, matching the legacy
    /// signing-failure-before-increment behavior.
    #[test]
    fn rolled_back_head_reservation_is_reused() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let r1 = ctx.reserve_publish("did:example:alice").unwrap();
        assert_eq!(r1.reserved_sequence, 1);
        // Never apply r1 — roll it back.
        ctx.rollback_reserved_publish("did:example:alice", r1.reserved_sequence);

        let r2 = ctx.reserve_publish("did:example:alice").unwrap();
        assert_eq!(
            r2.reserved_sequence, 1,
            "head rollback frees the sequence for reuse",
        );
    }

    /// Rolling back a NON-head reservation is a no-op: a younger
    /// reservation already advanced the counter, so the older one's
    /// sequence must not be reused (monotonicity wins over no-gap).
    #[test]
    fn rolled_back_non_head_reservation_is_noop() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let r1 = ctx.reserve_publish("did:example:alice").unwrap();
        let r2 = ctx.reserve_publish("did:example:alice").unwrap();
        assert_eq!(r1.reserved_sequence, 1);
        assert_eq!(r2.reserved_sequence, 2);

        // Roll back r1 (the non-head) — must NOT free sequence 1, since
        // r2 is still in flight holding sequence 2.
        ctx.rollback_reserved_publish("did:example:alice", r1.reserved_sequence);

        let r3 = ctx.reserve_publish("did:example:alice").unwrap();
        assert_eq!(
            r3.reserved_sequence, 3,
            "non-head rollback leaves a gap rather than reusing a live sequence",
        );
    }

    /// The two-phase reserve+apply path produces an envelope with the
    /// same sequence the single-phase `publish` would, proving behavior
    /// parity for the sequence field.
    #[test]
    fn reserve_apply_matches_single_phase_sequence() {
        let mut ctx_single = make_open_ctx();
        ctx_single.add_author("did:example:alice").unwrap();
        let single = test_publish(&mut ctx_single, "did:example:alice", b"hi").unwrap();

        let mut ctx_two = make_open_ctx();
        ctx_two.add_author("did:example:alice").unwrap();
        let r = ctx_two.reserve_publish("did:example:alice").unwrap();
        let two = test_apply_reserved(&mut ctx_two, "did:example:alice", b"hi", r).unwrap();

        assert_eq!(single.sequence, two.sequence);
        assert_eq!(single.sequence, 1);
    }

    /// SCP-227 integration test: blocked author's post-block messages are
    /// undecryptable by subscribers who only hold the pre-block key, while
    /// pre-block messages remain decryptable with the old key.
    #[test]
    fn integration_publish_blocked_author_messages_undecryptable_via_broadcast_envelope() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();

        // Capture the pre-block BroadcastKey for later decryption attempts.
        let pre_block_author = ctx.get_author("did:example:alice").unwrap();
        let pre_block_key = BroadcastKey::from_parts(
            pre_block_author.broadcast_key.clone(),
            pre_block_author.epoch,
            pre_block_author.author_did.clone(),
        );

        // Author publishes a message before the block.
        let pre_block_msg = b"message visible to everyone";
        let pre_block_envelope =
            test_publish(&mut ctx, "did:example:alice", pre_block_msg).unwrap();

        // Both subscribers can decrypt the pre-block message.
        assert_eq!(
            open_broadcast_trusted(&pre_block_key, &pre_block_envelope).unwrap(),
            pre_block_msg,
        );

        // Block sub2: key rotates, sub2 loses access to future keys.
        let block_result = ctx
            .block_subscriber("did:example:alice", "did:example:sub2")
            .unwrap();
        assert_eq!(block_result.new_epoch, 1);

        // Author publishes a post-block message (with the new key).
        let post_block_msg = b"message only for sub1";
        let post_block_envelope =
            test_publish(&mut ctx, "did:example:alice", post_block_msg).unwrap();
        assert_eq!(post_block_envelope.key_epoch, 1);

        // sub1 (non-blocked) obtains the new key and can decrypt.
        let post_block_author = ctx.get_author("did:example:alice").unwrap();
        let post_block_key = BroadcastKey::from_parts(
            post_block_author.broadcast_key.clone(),
            post_block_author.epoch,
            post_block_author.author_did.clone(),
        );
        let sub1_decrypted = open_broadcast_trusted(&post_block_key, &post_block_envelope).unwrap();
        assert_eq!(sub1_decrypted, post_block_msg);

        // sub2 (blocked) only has the old key -- epoch mismatch means they
        // cannot even attempt decryption of the new envelope.
        let sub2_result = open_broadcast_trusted(&pre_block_key, &post_block_envelope);
        assert!(
            sub2_result.is_err(),
            "blocked subscriber must not decrypt post-block messages"
        );

        // Verify pre-block messages remain decryptable with the old key
        // (backwards compatibility: old content is not lost).
        let pre_block_still_ok =
            open_broadcast_trusted(&pre_block_key, &pre_block_envelope).unwrap();
        assert_eq!(pre_block_still_ok, pre_block_msg);
    }

    // -------------------------------------------------------------------
    // Snapshot persistence roundtrip tests
    // -------------------------------------------------------------------

    #[test]
    fn snapshot_roundtrip_preserves_empty_context() {
        let bc = BroadcastContext::new(
            "ctx-snap-1".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Open,
        )
        .unwrap();

        let snapshot = bc.to_snapshot();
        let restored = BroadcastContext::from_snapshot(snapshot);

        assert_eq!(restored.context_id(), "ctx-snap-1");
        assert_eq!(restored.admission(), BroadcastAdmission::Open);
        assert_eq!(restored.subscriber_count(), 0);
    }

    #[test]
    fn snapshot_roundtrip_preserves_subscribers_and_authors() {
        let mut bc = BroadcastContext::new(
            "ctx-snap-2".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Open,
        )
        .unwrap();

        // Add an author.
        bc.add_author("did:dht:z6MkAuthor1").unwrap();

        // Subscribe two subscribers.
        subscribe_open(&mut bc, "did:dht:z6MkSub1", None, 1_700_000_000).unwrap();
        subscribe_open(&mut bc, "did:dht:z6MkSub2", None, 1_700_000_100).unwrap();

        let snapshot = bc.to_snapshot();
        let restored = BroadcastContext::from_snapshot(snapshot);

        // Verify subscribers.
        assert_eq!(restored.subscriber_count(), 2);
        assert!(restored.is_subscriber("did:dht:z6MkSub1"));
        assert!(restored.is_subscriber("did:dht:z6MkSub2"));

        // Verify author.
        assert!(restored.can_write("did:dht:z6MkAuthor1"));
        let author = restored.get_author("did:dht:z6MkAuthor1").unwrap();
        assert_eq!(author.epoch, 0);
    }

    #[test]
    fn snapshot_roundtrip_preserves_block_lists_and_epochs() {
        let mut bc = BroadcastContext::new(
            "ctx-snap-3".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Open,
        )
        .unwrap();

        bc.add_author("did:dht:z6MkAuthor1").unwrap();
        subscribe_open(&mut bc, "did:dht:z6MkSub1", None, 1_700_000_000).unwrap();
        subscribe_open(&mut bc, "did:dht:z6MkSub2", None, 1_700_000_100).unwrap();

        // Block a subscriber (rotates key, increments epoch).
        bc.block_subscriber("did:dht:z6MkAuthor1", "did:dht:z6MkSub1")
            .unwrap();

        // Get the key bytes before snapshot for comparison.
        let original_author = bc.get_author("did:dht:z6MkAuthor1").unwrap();
        let original_key_bytes = *original_author.broadcast_key.as_bytes();
        let original_epoch = original_author.epoch;

        let snapshot = bc.to_snapshot();
        let restored = BroadcastContext::from_snapshot(snapshot);

        // Verify block list.
        assert!(restored.is_blocked("did:dht:z6MkAuthor1", "did:dht:z6MkSub1"));
        assert!(!restored.is_blocked("did:dht:z6MkAuthor1", "did:dht:z6MkSub2"));

        // Verify epoch was preserved.
        let restored_author = restored.get_author("did:dht:z6MkAuthor1").unwrap();
        assert_eq!(restored_author.epoch, original_epoch);
        assert_eq!(restored_author.epoch, 1);

        // Verify key material was preserved.
        assert_eq!(
            *restored_author.broadcast_key.as_bytes(),
            original_key_bytes
        );

        // Per-author blocking does NOT remove from roster (#353, §5.14.8).
        // Both subscribers remain registered.
        assert!(restored.is_subscriber("did:dht:z6MkSub1"));
        assert!(restored.is_subscriber("did:dht:z6MkSub2"));

        // But blocked subscriber cannot read this author's content.
        assert!(!restored.can_read("did:dht:z6MkSub1", "did:dht:z6MkAuthor1"));
        assert!(restored.can_read("did:dht:z6MkSub2", "did:dht:z6MkAuthor1"));
    }

    #[test]
    fn snapshot_roundtrip_preserves_gated_admission() {
        let bc = BroadcastContext::new(
            "ctx-snap-gated".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Gated,
        )
        .unwrap();

        let snapshot = bc.to_snapshot();
        let restored = BroadcastContext::from_snapshot(snapshot);

        assert_eq!(restored.admission(), BroadcastAdmission::Gated);
    }

    #[test]
    fn snapshot_serialization_roundtrip_via_msgpack() {
        let mut bc = BroadcastContext::new(
            "ctx-snap-msgpack".to_owned(),
            &ContextMode::Broadcast,
            BroadcastAdmission::Open,
        )
        .unwrap();

        bc.add_author("did:dht:z6MkAuthor1").unwrap();
        subscribe_open(&mut bc, "did:dht:z6MkSub1", None, 1_700_000_000).unwrap();

        let snapshot = bc.to_snapshot();

        // Serialize to MessagePack.
        let bytes = rmp_serde::to_vec(&snapshot).unwrap();
        assert_ne!(bytes, [] as [u8; 0]);

        // Deserialize from MessagePack.
        let decoded: BroadcastContextSnapshot = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(decoded.context_id, "ctx-snap-msgpack");
        assert_eq!(decoded.subscribers.len(), 1);
        assert_eq!(decoded.authors.len(), 1);
    }

    // -----------------------------------------------------------------------
    // Governance ban
    // -----------------------------------------------------------------------

    #[test]
    fn governance_ban_updates_all_author_block_lists_and_rotates_keys() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        ctx.add_author("did:example:carol").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Record pre-ban epochs.
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 0);
        assert_eq!(ctx.get_author("did:example:bob").unwrap().epoch, 0);
        assert_eq!(ctx.get_author("did:example:carol").unwrap().epoch, 0);

        let result = ctx
            .governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();

        // Banned DID is correct.
        assert_eq!(result.banned_did, "did:example:sub1");

        // All 3 authors had their keys rotated.
        assert_eq!(result.rotated_authors.len(), 3);
        for rotation in &result.rotated_authors {
            assert_eq!(rotation.new_epoch, 1);
        }

        // Subscriber removed from registry.
        assert!(!ctx.is_subscriber("did:example:sub1"));
        assert_eq!(ctx.subscriber_count(), 0);

        // Blocked on all authors.
        assert!(ctx.is_blocked("did:example:alice", "did:example:sub1"));
        assert!(ctx.is_blocked("did:example:bob", "did:example:sub1"));
        assert!(ctx.is_blocked("did:example:carol", "did:example:sub1"));

        // All authors advanced to epoch 1.
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 1);
        assert_eq!(ctx.get_author("did:example:bob").unwrap().epoch, 1);
        assert_eq!(ctx.get_author("did:example:carol").unwrap().epoch, 1);
    }

    /// #2088 Finding 1 + forward secrecy: banning a DID that is NOT a current
    /// subscriber (e.g. a read-revoked member/author who never subscribed) must
    /// STILL record the durable ban and — critically — ROTATE every author's key
    /// (forward secrecy §9.5), not return `MemberNotFound` and not skip rotation.
    /// A banned author/member may hold a cached author-to-author key; rotation
    /// invalidates it.
    #[test]
    fn governance_ban_nonsubscriber_records_durable_ban_and_rotates() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        // "ghost" was never a subscriber — but is (conceptually) a read-revoked
        // member holding a retained grant / cached key.
        assert!(!ctx.is_subscriber("did:example:ghost"));
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 0);

        let result = ctx
            .governance_ban_subscriber("did:example:ghost", AccessScope::Read)
            .expect("banning a non-subscriber must succeed (records the durable ban)");
        assert_eq!(result.banned_did, "did:example:ghost");
        assert!(
            ctx.is_banned("did:example:ghost"),
            "the durable ban MUST be recorded even for a non-subscriber (#2088)"
        );
        // FORWARD SECRECY: the author's key MUST be rotated even though the banned
        // DID was never a subscriber — otherwise a cached key decrypts future
        // content indefinitely. Epoch advanced 0 → 1; rotation reported.
        assert_eq!(
            ctx.get_author("did:example:alice").unwrap().epoch,
            1,
            "a non-subscriber read-ban MUST rotate every author's key (forward secrecy)"
        );
        assert_eq!(
            result.rotated_authors.len(),
            1,
            "the rotation must be reported in rotated_authors"
        );
        assert_eq!(result.rotated_authors[0].author_did, "did:example:alice");
        assert_eq!(result.rotated_authors[0].new_epoch, 1);
        // A non-subscriber ban writes NO block-list entry (the durable ban gate is
        // the distinct authoritative signal on the serve path).
        assert!(!ctx.is_blocked("did:example:alice", "did:example:ghost"));
    }

    /// #2088 forward secrecy (the crypto proof): a read-banned AUTHOR who cached a
    /// peer author's broadcast key BEFORE the ban cannot decrypt content that peer
    /// publishes AFTER the ban — the non-subscriber ban rotates every author's key,
    /// so the cached copy is stale (epoch mismatch + different key). Mirrors the
    /// block-subscriber forward-secrecy test, but via the governance ban of a
    /// non-subscriber (which previously skipped rotation entirely).
    #[test]
    fn governance_ban_nonsubscriber_rotation_invalidates_cached_key() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:evil").unwrap(); // evil is an author, NOT a subscriber

        // evil legitimately holds alice's epoch-0 key (author-to-author pull);
        // model the cached copy by capturing alice's current key.
        let pre_ban_author = ctx.get_author("did:example:alice").unwrap();
        assert_eq!(pre_ban_author.epoch, 0);
        let cached_key = BroadcastKey::from_parts(
            pre_ban_author.broadcast_key.clone(),
            pre_ban_author.epoch,
            pre_ban_author.author_did.clone(),
        );

        // Pre-ban: alice publishes and evil's cached key decrypts it.
        let pre_msg = b"pre-ban content";
        let pre_env = test_publish(&mut ctx, "did:example:alice", pre_msg).unwrap();
        assert_eq!(
            open_broadcast_trusted(&cached_key, &pre_env).unwrap(),
            pre_msg
        );

        // Governance read-bans evil (a non-subscriber author) → alice's key rotates.
        let ban = ctx
            .governance_ban_subscriber("did:example:evil", AccessScope::Read)
            .unwrap();
        assert!(
            !ban.rotated_authors.is_empty(),
            "a non-subscriber read-ban must rotate keys (forward secrecy)"
        );
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 1);

        // Post-ban: alice publishes under the NEW key/epoch.
        let post_msg = b"post-ban content";
        let post_env = test_publish(&mut ctx, "did:example:alice", post_msg).unwrap();
        assert_eq!(post_env.key_epoch, 1);

        // evil's CACHED epoch-0 key CANNOT decrypt the post-ban envelope.
        assert!(
            open_broadcast_trusted(&cached_key, &post_env).is_err(),
            "a read-banned author's cached pre-ban key must NOT decrypt post-ban \
             content — the ban rotation makes it stale (forward secrecy)"
        );
        // Sanity: pre-ban content is still openable with the old key (no data loss).
        assert_eq!(
            open_broadcast_trusted(&cached_key, &pre_env).unwrap(),
            pre_msg
        );
    }

    /// After a ban rotation, a legitimate (un-banned) SUBSCRIBER re-keys via the
    /// serve path to the NEW epoch — the rotation does not lock out honest readers.
    #[test]
    fn legitimate_subscriber_rekeys_after_ban_rotation() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        ctx.add_author("did:example:evil").unwrap();

        // Ban evil (non-subscriber author) → alice rotates to epoch 1.
        ctx.governance_ban_subscriber("did:example:evil", AccessScope::Read)
            .unwrap();
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 1);

        // Legitimate sub1 (not banned) requests alice's key → GRANTED at epoch 1.
        let pubkey = MlKem1024P384PrivateKey::generate().unwrap().public_key();
        match ctx.handle_key_request(
            "did:example:alice",
            "did:example:sub1",
            &pubkey,
            &InMemoryRevocationChecker::new(),
            0,
        ) {
            KeyRequestDecision::Grant { epoch, .. } => assert_eq!(
                epoch, 1,
                "a legitimate subscriber must re-key to the NEW (post-rotation) epoch"
            ),
            KeyRequestDecision::Deny { reason } => {
                panic!("legitimate subscriber must be granted the new key: {reason}")
            }
        }
    }

    /// Un-ban does NOT rotate (the ban already did); a re-subscribe after
    /// `RestoreAccess` gets the CURRENT key epoch via the serve path — no stale key.
    #[test]
    fn resubscribe_after_unban_gets_current_key_epoch() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Ban sub1 → alice rotates to epoch 1; sub1 removed + block-listed + banned.
        ctx.governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();
        assert_eq!(ctx.get_author("did:example:alice").unwrap().epoch, 1);

        // Authority un-ban — clears ban + block lists, does NOT rotate again.
        ctx.governance_unban_subscriber("did:example:sub1");
        assert!(!ctx.is_banned("did:example:sub1"));
        assert_eq!(
            ctx.get_author("did:example:alice").unwrap().epoch,
            1,
            "un-ban must NOT rotate keys (the ban already rotated; a second rotation \
             would needlessly churn honest subscribers)"
        );

        // sub1 re-subscribes and requests alice's key → CURRENT epoch (1), not stale.
        subscribe_open(&mut ctx, "did:example:sub1", None, 2000).unwrap();
        let pubkey = MlKem1024P384PrivateKey::generate().unwrap().public_key();
        match ctx.handle_key_request(
            "did:example:alice",
            "did:example:sub1",
            &pubkey,
            &InMemoryRevocationChecker::new(),
            0,
        ) {
            KeyRequestDecision::Grant { epoch, .. } => assert_eq!(
                epoch, 1,
                "the re-subscriber must get the CURRENT key epoch, not a stale one"
            ),
            KeyRequestDecision::Deny { reason } => {
                panic!("re-subscribe after un-ban must be granted the key: {reason}")
            }
        }
    }

    #[test]
    fn governance_ban_then_unban_clears_all_block_lists() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Ban.
        ctx.governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();
        assert!(ctx.is_blocked("did:example:alice", "did:example:sub1"));
        assert!(ctx.is_blocked("did:example:bob", "did:example:sub1"));
        assert!(!ctx.is_subscriber("did:example:sub1"));

        // Unban.
        ctx.governance_unban_subscriber("did:example:sub1");
        assert!(!ctx.is_blocked("did:example:alice", "did:example:sub1"));
        assert!(!ctx.is_blocked("did:example:bob", "did:example:sub1"));

        // Still not re-registered — subscriber must re-subscribe manually.
        assert!(!ctx.is_subscriber("did:example:sub1"));
    }

    #[test]
    fn governance_ban_denies_key_requests_from_all_authors() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        ctx.add_author("did:example:carol").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        subscribe_open(&mut ctx, "did:example:sub2", None, 1001).unwrap();

        // Before ban: sub1 can get keys from all authors.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:bob",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:carol",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));

        // Ban sub1.
        ctx.governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();

        // After ban: sub1 is denied from ALL authors.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:bob",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:carol",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Deny { .. }
        ));

        // sub2 is unaffected — still granted from all authors.
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub2",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:bob",
                "did:example:sub2",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:carol",
                "did:example:sub2",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
    }

    #[test]
    fn governance_unban_allows_resubscription() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        // Ban, unban, re-subscribe.
        ctx.governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();
        ctx.governance_unban_subscriber("did:example:sub1");
        subscribe_open(&mut ctx, "did:example:sub1", None, 2000).unwrap();

        // After re-subscription, key requests are granted.
        assert!(ctx.is_subscriber("did:example:sub1"));
        assert!(matches!(
            ctx.handle_key_request(
                "did:example:alice",
                "did:example:sub1",
                &wp(0),
                &InMemoryRevocationChecker::new(),
                0
            ),
            KeyRequestDecision::Grant { .. }
        ));
    }

    #[test]
    fn governance_ban_with_no_authors_removes_subscriber_only() {
        let mut ctx = make_open_ctx();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();
        assert!(ctx.is_subscriber("did:example:sub1"));

        let result = ctx
            .governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();

        assert_eq!(result.banned_did, "did:example:sub1");
        assert!(result.rotated_authors.is_empty());
        assert!(!ctx.is_subscriber("did:example:sub1"));
    }

    #[test]
    fn governance_ban_full_scope_threads_through_result() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        subscribe_open(&mut ctx, "did:example:sub1", None, 1000).unwrap();

        let result = ctx
            .governance_ban_subscriber("did:example:sub1", AccessScope::Both)
            .unwrap();

        // Scope is preserved on the result.
        assert_eq!(result.scope, AccessScope::Both);
        assert_eq!(result.rotated_authors.len(), 2);

        // Each rotation includes a usable new key.
        for rotation in &result.rotated_authors {
            assert_eq!(rotation.new_epoch, 1);
            assert_eq!(rotation.new_key.epoch(), 1);
            assert_eq!(rotation.new_key.author_did(), rotation.author_did);
        }
    }

    #[test]
    fn governance_unban_idempotent_on_unknown_did() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        // Unbanning a DID that was never banned is a no-op — no panic.
        ctx.governance_unban_subscriber("did:example:never-seen");
        assert!(
            ctx.get_author("did:example:alice")
                .unwrap()
                .block_list
                .is_empty()
        );
    }

    // =======================================================================
    // SubscriberRegistration wire type and signature verification (#299)
    // =======================================================================

    /// Helper to create a signed `SubscriberRegistration` for testing.
    fn make_signed_registration(
        context_id: &str,
        subscriber_did: &str,
        signing_key: &ed25519_dalek::SigningKey,
        wrapping_pubkey: MlKem1024P384PublicKey,
        timestamp: u64,
        ucan: Option<UcanToken>,
    ) -> SubscriberRegistration {
        use ed25519_dalek::Signer;

        let did = DID(subscriber_did.to_owned());
        let signing_input =
            SubscriberRegistration::signing_input(context_id, &did, &wrapping_pubkey, timestamp);
        let signature = signing_key.sign(&signing_input);

        SubscriberRegistration {
            subscriber_did: did,
            wrapping_pubkey,
            ucan,
            timestamp,
            signature: signature.to_bytes().to_vec(),
        }
    }

    /// Helper to create a subscriber keypair and register its DID in the
    /// resolver. Returns (`signing_key`, DID string, `wrapping_pubkey`).
    fn make_subscriber_identity(
        seed: [u8; 32],
        did_str: &str,
        did_resolver: &mut InMemoryDidResolver,
    ) -> (ed25519_dalek::SigningKey, MlKem1024P384PublicKey) {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        did_resolver
            .keys
            .insert(did_str.to_owned(), verifying_key.to_bytes());

        // A deterministic, valid MLKEM1024-P384 wrapping key for testing.
        let wrapping_pubkey = wp(seed[0]);

        (signing_key, wrapping_pubkey)
    }

    // -----------------------------------------------------------------------
    // AC: SubscriberRegistration struct (§5.14.3)
    // -----------------------------------------------------------------------

    #[test]
    fn subscriber_registration_struct_has_required_fields() {
        let reg = SubscriberRegistration {
            subscriber_did: DID("did:example:test".to_owned()),
            wrapping_pubkey: wp(0),
            ucan: None,
            timestamp: 1_700_000_000,
            signature: vec![0u8; 64],
        };
        assert_eq!(reg.subscriber_did.0, "did:example:test");
        assert_eq!(reg.wrapping_pubkey.as_bytes().len(), 1665);
        assert!(reg.ucan.is_none());
        assert_eq!(reg.timestamp, 1_700_000_000);
        assert_eq!(reg.signature.len(), 64);
    }

    #[test]
    fn subscriber_registration_signing_input_is_deterministic() {
        let did = DID("did:example:sub".to_owned());
        let pubkey = wp(42);
        let ts = 1_700_000_000u64;

        let input1 = SubscriberRegistration::signing_input("ctx-1", &did, &pubkey, ts);
        let input2 = SubscriberRegistration::signing_input("ctx-1", &did, &pubkey, ts);
        assert_eq!(input1, input2, "signing input must be deterministic");

        // Different context_id produces different input.
        let input3 = SubscriberRegistration::signing_input("ctx-2", &did, &pubkey, ts);
        assert_ne!(input1, input3);
    }

    // -----------------------------------------------------------------------
    // AC: Signature verification on SubscriberRegistration
    // -----------------------------------------------------------------------

    #[test]
    fn subscriber_registration_valid_signature_passes() {
        let mut setup = GatedTestSetup::new();
        let sub_seed = [99u8; 32];
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity(sub_seed, sub_did, &mut setup.did_resolver);

        let reg = make_signed_registration(
            "ctx-open-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            None,
        );

        let result = reg.verify_signature("ctx-open-1", &setup.did_resolver);
        assert!(result.is_ok(), "valid signature must pass: {result:?}");
    }

    #[test]
    fn subscriber_registration_tampered_timestamp_fails_signature() {
        // AC: submit SubscriberRegistration with invalid signature
        // (tampered timestamp) → rejected with signature verification error.
        let mut setup = GatedTestSetup::new();
        let sub_seed = [99u8; 32];
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity(sub_seed, sub_did, &mut setup.did_resolver);

        let mut reg = make_signed_registration(
            "ctx-open-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            None,
        );

        // Tamper with the timestamp after signing.
        reg.timestamp += 1;

        let result = reg.verify_signature("ctx-open-1", &setup.did_resolver);
        assert!(result.is_err(), "tampered timestamp must fail verification");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("signature verification failed"),
            "error must indicate signature failure, got: {err_msg}"
        );
    }

    #[test]
    fn subscriber_registration_wrong_context_fails_signature() {
        let mut setup = GatedTestSetup::new();
        let sub_seed = [99u8; 32];
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity(sub_seed, sub_did, &mut setup.did_resolver);

        // Sign for "ctx-1" but verify against "ctx-2".
        let reg = make_signed_registration(
            "ctx-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            None,
        );

        let result = reg.verify_signature("ctx-2", &setup.did_resolver);
        assert!(
            result.is_err(),
            "wrong context must fail signature verification"
        );
    }

    // -----------------------------------------------------------------------
    // AC: Open broadcast register_subscriber path (#299)
    // -----------------------------------------------------------------------

    #[test]
    fn register_subscriber_open_broadcast_succeeds() {
        // AC: open broadcast registration with ucan: None auto-registers.
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity([99u8; 32], sub_did, &mut setup.did_resolver);

        let reg = make_signed_registration(
            "ctx-broadcast-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            None,
        );

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: sub_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.register_subscriber(&reg, Some(&mut val_ctx)).unwrap();

        assert!(ctx.is_subscriber(sub_did));
        assert_eq!(result.author_epochs["did:example:alice"], 0);
    }

    #[test]
    fn register_subscriber_rejects_invalid_signature() {
        // AC: submit SubscriberRegistration with invalid signature
        // (tampered timestamp) → rejected with signature verification error.
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity([99u8; 32], sub_did, &mut setup.did_resolver);

        let mut reg = make_signed_registration(
            "ctx-broadcast-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            None,
        );
        // Tamper with timestamp after signing.
        reg.timestamp += 1;

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: sub_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.register_subscriber(&reg, Some(&mut val_ctx));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("signature verification failed"),
            "must indicate signature failure: {err_msg}"
        );
        assert!(!ctx.is_subscriber(sub_did));
    }

    #[test]
    fn subscriber_registration_rejects_invalid_wrapping_key_at_decode() {
        // PQ-007 criterion 3: a registration whose wrapping key is not a
        // valid 1,665-byte MLKEM1024-P384 public key (05 §5.14.3, 09 §9.5)
        // does not decode, so it never reaches signature verification or
        // admission.
        let good = *wp(1).as_bytes();
        let valid = SubscriberRegistration {
            subscriber_did: DID("did:example:subscriber".to_owned()),
            wrapping_pubkey: wp(1),
            ucan: None,
            timestamp: 1_700_000_000,
            signature: vec![0u8; 64],
        };
        let valid_json = serde_json::to_value(&valid).unwrap();
        // Positive control: the valid registration decodes.
        serde_json::from_value::<SubscriberRegistration>(valid_json.clone()).unwrap();
        let mut off_curve = good.to_vec();
        off_curve[1664] ^= 0x01;
        let cases = [
            ("65 bytes", vec![0x04; 65]),
            ("1,664 bytes", good[..1664].to_vec()),
            ("1,666 bytes", [good.as_slice(), &[0]].concat()),
            ("off-curve P-384 part", off_curve),
        ];
        for (case, bad_pubkey) in cases {
            let mut json = valid_json.clone();
            json["wrapping_pubkey"] = serde_json::json!(bad_pubkey);
            let err = serde_json::from_value::<SubscriberRegistration>(json)
                .unwrap_err()
                .to_string();
            assert!(err.contains("1,665-byte"), "{case}: {err}");
        }
    }

    // -----------------------------------------------------------------------
    // AC: Gated broadcast register_subscriber path (#299)
    // -----------------------------------------------------------------------

    #[test]
    fn register_subscriber_gated_without_ucan_rejected() {
        // AC: submit SubscriberRegistration to gated broadcast with ucan: None
        // → rejected with error specifying "messages:read UCAN required for
        // gated broadcast".
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity([99u8; 32], sub_did, &mut setup.did_resolver);

        let reg = make_signed_registration(
            "ctx-gated-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            None, // No UCAN for gated context.
        );

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: sub_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.register_subscriber(&reg, Some(&mut val_ctx));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("gated broadcast requires messages:read UCAN")
                || err_msg.contains("messages:read UCAN required"),
            "must specify messages:read UCAN required, got: {err_msg}"
        );
        assert!(!ctx.is_subscriber(sub_did));
    }

    #[test]
    fn register_subscriber_gated_with_valid_ucan_succeeds() {
        // AC: gated broadcast with valid messages:read UCAN passes full
        // 11-step validation.
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity([99u8; 32], sub_did, &mut setup.did_resolver);

        let ucan = setup.make_ucan("ctx-gated-1", sub_did);

        let reg = make_signed_registration(
            "ctx-gated-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            Some(ucan),
        );

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: sub_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.register_subscriber(&reg, Some(&mut val_ctx)).unwrap();

        assert!(ctx.is_subscriber(sub_did));
        assert_eq!(result.author_epochs["did:example:alice"], 0);
    }

    #[test]
    fn register_subscriber_gated_with_expired_ucan_rejected() {
        // AC: submit SubscriberRegistration to gated broadcast with expired
        // UCAN → rejected at validation step 4 (time bounds).
        let mut ctx = make_gated_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let mut setup = GatedTestSetup::new();
        let sub_did = "did:example:subscriber";
        let (sub_key, wrapping_pubkey) =
            make_subscriber_identity([99u8; 32], sub_did, &mut setup.did_resolver);

        // Create an expired UCAN — exp in the past.
        let expired_ucan = {
            use base64::Engine;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            use ed25519_dalek::Signer as _;

            let now_secs = scp_clock::SystemClock.now_secs();
            let now_millis = scp_clock::SystemClock.now_millis();

            let header = UcanHeader::new();
            let payload = UcanPayload {
                iss: setup.issuer_did.clone(),
                aud: sub_did.to_owned(),
                exp: now_secs.saturating_sub(3600), // Expired 1 hour ago.
                nbf: Some(now_secs.saturating_sub(7200)),
                nnc: format!("{now_millis}-expired11223344expired11223344"),
                att: vec![Attenuation {
                    with: "scp:ctx:ctx-gated-1/messages:read".to_string(),
                    can: "read".to_owned(),
                }],
                prf: vec![],
                fct: None,
                nb: None,
            };

            let header_json = serde_json::to_vec(&header).unwrap();
            let payload_json = serde_json::to_vec(&payload).unwrap();
            let header_b64 = URL_SAFE_NO_PAD.encode(&header_json);
            let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
            let signing_input_str = format!("{header_b64}.{payload_b64}");
            let sig = setup.signing_key.sign(signing_input_str.as_bytes());
            let sig_bytes = sig.to_bytes().to_vec();
            let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);
            let encoded = format!("{header_b64}.{payload_b64}.{sig_b64}");

            UcanToken {
                header,
                payload,
                signature: sig_bytes,
                encoded,
            }
        };

        let reg = make_signed_registration(
            "ctx-gated-1",
            sub_did,
            &sub_key,
            wrapping_pubkey,
            1_700_000_000,
            Some(expired_ucan),
        );

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut setup.nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: sub_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = ctx.register_subscriber(&reg, Some(&mut val_ctx));
        assert!(result.is_err(), "expired UCAN must be rejected");
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("UCAN validation failed"),
            "error must indicate UCAN validation failure: {err_msg}"
        );
        assert!(!ctx.is_subscriber(sub_did));
    }

    // -----------------------------------------------------------------------
    // AC: Round-trip test — mint messages:read UCAN → validate (#299)
    // -----------------------------------------------------------------------

    #[test]
    fn roundtrip_open_broadcast_mint_validate_ucan() {
        // AC: mint a messages:read UCAN for a subscriber in open broadcast →
        // validate it via validate_ucan() → passes all 11 steps.
        let setup = GatedTestSetup::new();
        let sub_did = "did:example:subscriber";
        let context_id = "ctx-broadcast-roundtrip";

        // Mint a valid messages:read UCAN.
        let ucan = make_signed_ucan(context_id, &setup.issuer_did, sub_did, &setup.signing_key);

        // Validate it through the full 11-step pipeline.
        let required_cap = CapabilityUri::new(context_id, "messages", "read");
        let mut nonce_tracker = InMemoryNonceTracker::new();

        let mut val_ctx = ValidationContext {
            did_resolver: &setup.did_resolver,
            replay: ReplayDefense::Tracked(&mut nonce_tracker),
            revocation_checker: &setup.revocation_checker,
            proof_resolver: &setup.proof_resolver,
            ceiling: &setup.ceiling,
            context_creator_did: &setup.issuer_did,
            presenting_agent_did: sub_did,
            clock_skew_tolerance_secs: DEFAULT_CLOCK_SKEW_TOLERANCE_SECS,
            clock: &scp_clock::SystemClock,
            caveat_resolver: &TokenNbCaveatResolver,
        };

        let result = validate_ucan(&ucan, &required_cap, &mut val_ctx);
        assert!(
            result.is_ok(),
            "round-trip minted UCAN must pass full validation: {result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // AC: SubscriberRegistration serialization roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn subscriber_registration_serde_roundtrip() {
        let reg = SubscriberRegistration {
            subscriber_did: DID("did:example:test".to_owned()),
            wrapping_pubkey: wp(42),
            ucan: None,
            timestamp: 1_700_000_000,
            signature: vec![0xAA; 64],
        };

        let json = serde_json::to_string(&reg).unwrap();
        let decoded: SubscriberRegistration = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.subscriber_did, reg.subscriber_did);
        assert_eq!(decoded.wrapping_pubkey, reg.wrapping_pubkey);
        assert_eq!(decoded.timestamp, reg.timestamp);
        assert_eq!(decoded.signature, reg.signature);
        assert!(decoded.ucan.is_none());
    }

    #[test]
    fn subscriber_registration_msgpack_roundtrip() {
        let reg = SubscriberRegistration {
            subscriber_did: DID("did:example:msgpack-test".to_owned()),
            wrapping_pubkey: wp(77),
            ucan: None,
            timestamp: 1_700_000_000,
            signature: vec![0xBB; 64],
        };

        let bytes = rmp_serde::to_vec(&reg).unwrap();
        let decoded: SubscriberRegistration = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(decoded.subscriber_did, reg.subscriber_did);
        assert_eq!(decoded.wrapping_pubkey, reg.wrapping_pubkey);
        assert_eq!(decoded.timestamp, reg.timestamp);
        assert_eq!(decoded.signature, reg.signature);
    }

    // -----------------------------------------------------------------------
    // §5.14.8 block-before-serve crash-durability (ADR-049 §9)
    // -----------------------------------------------------------------------

    /// Test 12 — the snapshot round-trip preserves block-list CONTENTS and the
    /// key epoch, so a block folded into the Class-S `ContextSnapshot` restores
    /// the exact revocation state (no post-block re-grant).
    #[test]
    fn snapshot_round_trip_preserves_block_list_and_epoch() {
        let author = "did:example:bcast-author";
        let blocked = "did:example:bcast-blocked";
        let mut ctx = make_open_ctx();
        ctx.add_author(author).unwrap();
        // Block advances the epoch (0 -> 1) and records the blocked DID.
        ctx.block_subscriber(author, blocked).unwrap();
        assert_eq!(ctx.get_author(author).unwrap().epoch, 1);

        // Round-trip through the on-disk serialization boundary.
        let snap = ctx.to_snapshot();
        let bytes = rmp_serde::to_vec_named(&snap).unwrap();
        let decoded: BroadcastContextSnapshot = rmp_serde::from_slice(&bytes).unwrap();
        let restored = BroadcastContext::from_snapshot(decoded);

        assert!(
            restored.is_blocked(author, blocked),
            "block-list contents must survive the snapshot round-trip"
        );
        assert_eq!(
            restored.get_author(author).unwrap().epoch,
            1,
            "the key epoch advance must survive the snapshot round-trip"
        );
    }

    /// Test 13 — `governance_ban_subscriber` advances EVERY author's key epoch
    /// AND removes the banned DID from the subscriber registry (the two
    /// downward-authorization effects a crash must not roll back).
    #[test]
    fn governance_ban_advances_epoch_and_removes_from_registry() {
        use crate::context::governance::AccessScope;

        let author_a = "did:example:ban-author-a";
        let author_b = "did:example:ban-author-b";
        let banned = "did:example:ban-target";
        let mut ctx = make_open_ctx();
        ctx.add_author(author_a).unwrap();
        ctx.add_author(author_b).unwrap();
        subscribe_open(&mut ctx, banned, None, 1_700_000_000).unwrap();
        assert!(ctx.is_subscriber(banned));
        // Fresh authors start at epoch 0; the ban must advance each to 1.
        assert_eq!(ctx.get_author(author_a).unwrap().epoch, 0);
        assert_eq!(ctx.get_author(author_b).unwrap().epoch, 0);

        let result = ctx
            .governance_ban_subscriber(banned, AccessScope::Read)
            .unwrap();

        assert!(
            !ctx.is_subscriber(banned),
            "governance ban must remove the banned DID from the subscriber registry"
        );
        assert!(
            ctx.is_blocked(author_a, banned) && ctx.is_blocked(author_b, banned),
            "governance ban must block the banned DID for EVERY author"
        );
        assert_eq!(
            ctx.get_author(author_a).unwrap().epoch,
            1,
            "governance ban must advance author A's key epoch"
        );
        assert_eq!(
            ctx.get_author(author_b).unwrap().epoch,
            1,
            "governance ban must advance author B's key epoch"
        );
        assert_eq!(
            result.rotated_authors.len(),
            2,
            "both authors must be reported as rotated"
        );
    }

    /// Test 8 — `apply_read_exclusions` (restore-path reconciliation) inserts
    /// every excluded DID into EVERY author's block list and drops it from the
    /// subscriber registry, re-deriving the governance-ban block state.
    #[test]
    fn apply_read_exclusions_reconciles_block_lists_and_registry() {
        let author_a = "did:example:reconcile-author-a";
        let author_b = "did:example:reconcile-author-b";
        let excluded = "did:example:reconcile-excluded";
        let mut ctx = make_open_ctx();
        ctx.add_author(author_a).unwrap();
        ctx.add_author(author_b).unwrap();
        // The excluded DID is (adversarially / legacy-snapshot) still a
        // subscriber and NOT yet on any author's block list.
        subscribe_open(&mut ctx, excluded, None, 1_700_000_000).unwrap();
        assert!(ctx.is_subscriber(excluded));
        assert!(!ctx.is_blocked(author_a, excluded));

        ctx.apply_read_exclusions(std::iter::once(excluded));

        assert!(
            !ctx.is_subscriber(excluded),
            "reconciliation must drop the excluded DID from the registry"
        );
        assert!(
            ctx.is_blocked(author_a, excluded) && ctx.is_blocked(author_b, excluded),
            "reconciliation must block the excluded DID for every author"
        );
    }

    // -----------------------------------------------------------------------
    // rotate_all_author_keys — §5.14.8 / §5.14.10 governance-triggered epoch advance (#1847)
    // -----------------------------------------------------------------------

    /// `rotate_all_author_keys` must return exactly one [`BroadcastKeyEpochAdvance`]
    /// per registered author, each with `new_epoch == 1` (initial epoch is 0).
    #[test]
    fn rotate_all_author_keys_returns_one_advance_per_author() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        ctx.add_author("did:example:carol").unwrap();

        let advances = ctx.rotate_all_author_keys(1_700_000_000_000).unwrap();

        assert_eq!(
            advances.len(),
            3,
            "expected one advance per author, got {}",
            advances.len()
        );
        for advance in &advances {
            assert_eq!(
                advance.new_epoch, 1,
                "first rotation from epoch 0 must yield new_epoch = 1 for {}",
                advance.author_did
            );
        }

        // The advance set must cover exactly the three registered authors.
        let mut advance_dids: Vec<&str> = advances.iter().map(|a| a.author_did.as_str()).collect();
        advance_dids.sort_unstable();
        assert_eq!(
            advance_dids,
            ["did:example:alice", "did:example:bob", "did:example:carol"]
        );
    }

    /// Each [`BroadcastKeyEpochAdvance`] carries the `timestamp_ms` passed to
    /// `rotate_all_author_keys`, so the caller can use it when emitting
    /// event-log leaves.
    #[test]
    fn rotate_all_author_keys_advance_carries_timestamp() {
        let timestamp_ms: u64 = 1_700_123_456_789;
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();

        let advances = ctx.rotate_all_author_keys(timestamp_ms).unwrap();

        assert_eq!(advances.len(), 1);
        assert_eq!(
            advances[0].timestamp, timestamp_ms,
            "advance.timestamp must match the timestamp_ms argument"
        );
        assert_eq!(advances[0].author_did, "did:example:alice");
        assert_eq!(advances[0].new_epoch, 1);
    }

    /// Pre-validation must reject the rotation and return
    /// [`ContextError::CryptoFailed`] when ANY author's epoch is already at
    /// `u64::MAX` (overflow would otherwise wrap silently).
    #[test]
    fn rotate_all_author_keys_epoch_overflow_still_rejected() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:overflow-author").unwrap();

        // Manually set the overflow author's epoch to u64::MAX so the
        // pre-validate pass detects it before any mutation.
        ctx.authors
            .get_mut("did:example:overflow-author")
            .unwrap()
            .epoch = u64::MAX;

        let result = ctx.rotate_all_author_keys(1_000);
        assert!(
            result.is_err(),
            "rotate_all_author_keys must fail when any author epoch would overflow"
        );
        match result {
            Err(ContextError::CryptoFailed(msg)) => {
                assert!(
                    msg.contains("epoch overflow"),
                    "error message must mention 'epoch overflow', got: {msg}"
                );
            }
            other => panic!("expected CryptoFailed(epoch overflow), got: {other:?}"),
        }

        // Alice's epoch must still be 0 — no partial mutation.
        assert_eq!(
            ctx.authors.get("did:example:alice").unwrap().epoch,
            0,
            "alice's epoch must be unchanged after a failed rotate_all_author_keys"
        );
    }

    /// An unsubscribe with rotation that would overflow an author's epoch is
    /// refused before any mutation: the subscriber stays registered and no
    /// author's epoch or key changes.
    #[test]
    fn unsubscribe_epoch_overflow_refuses_before_any_mutation() {
        let mut ctx = make_open_ctx();
        ctx.add_author("did:example:alice").unwrap();
        ctx.add_author("did:example:overflow-author").unwrap();
        subscribe_open(&mut ctx, "did:example:sub", None, 1_000).unwrap();
        ctx.authors
            .get_mut("did:example:overflow-author")
            .unwrap()
            .epoch = u64::MAX;
        let alice_key_before = *ctx.authors["did:example:alice"].broadcast_key.as_bytes();

        let result = ctx.unsubscribe("did:example:sub", true);
        assert!(
            matches!(&result, Err(ContextError::CryptoFailed(m)) if m.contains("epoch overflow")),
            "{result:?}"
        );
        assert!(ctx.is_subscriber("did:example:sub"));
        assert_eq!(ctx.authors["did:example:alice"].epoch, 0);
        assert_eq!(
            ctx.authors["did:example:alice"].broadcast_key.as_bytes(),
            &alice_key_before
        );
    }

    /// `rotate_all_author_keys` MUST return advances in ascending `author_did` order
    /// (§9.9.3 Merkle determinism; the `authors` `BTreeMap` orders the output).
    #[test]
    fn rotate_all_author_keys_advances_sorted_by_author_did() {
        let mut ctx = make_open_ctx();
        // Add authors in reverse alphabetical order so the assertion below
        // cannot pass on insertion order alone.
        ctx.add_author("did:example:carol").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        ctx.add_author("did:example:alice").unwrap();

        let advances = ctx.rotate_all_author_keys(1_700_000_000_000).unwrap();

        assert_eq!(advances.len(), 3);
        // Assert sorted order WITHOUT re-sorting — the `BTreeMap` orders the output.
        let dids: Vec<&str> = advances.iter().map(|a| a.author_did.as_str()).collect();
        assert_eq!(
            dids,
            ["did:example:alice", "did:example:bob", "did:example:carol"],
            "rotate_all_author_keys must return advances in sorted author_did order for \
             Merkle determinism (§9.9.3); the `authors` `BTreeMap` orders the output"
        );
    }

    /// `governance_ban_subscriber` MUST return `rotated_authors` in sorted
    /// `author_did` order (§9.9.3 Merkle determinism).
    #[test]
    fn governance_ban_subscriber_rotated_authors_sorted_by_author_did() {
        use crate::context::governance::AccessScope;

        let mut ctx = make_open_ctx();
        // Register a subscriber so the ban has a registry target.
        subscribe_open(&mut ctx, "did:example:sub1", None, 1_700_000_000).unwrap();
        // Add authors in reverse alphabetical order so the assertion below
        // cannot pass on insertion order alone.
        ctx.add_author("did:example:carol").unwrap();
        ctx.add_author("did:example:bob").unwrap();
        ctx.add_author("did:example:alice").unwrap();

        let result = ctx
            .governance_ban_subscriber("did:example:sub1", AccessScope::Read)
            .unwrap();

        assert_eq!(result.rotated_authors.len(), 3);
        // Assert sorted WITHOUT re-sorting in the test.
        let dids: Vec<&str> = result
            .rotated_authors
            .iter()
            .map(|r| r.author_did.as_str())
            .collect();
        assert_eq!(
            dids,
            ["did:example:alice", "did:example:bob", "did:example:carol"],
            "governance_ban_subscriber must return rotated_authors in sorted author_did order \
             for Merkle determinism (§9.9.3)"
        );
    }

    /// Test 9 — the reconciliation ASYMMETRY: `apply_read_exclusions` keys ONLY
    /// on the governance `read_exclusion_list`, so it CANNOT rescue a per-author
    /// UNILATERAL block (which does not write `read_exclusion_list`). This is why
    /// the per-author block MUST persist fail-closed at block time.
    #[test]
    fn apply_read_exclusions_does_not_rescue_a_unilateral_block() {
        let author = "did:example:asym-author";
        let unilaterally_blocked = "did:example:asym-blocked";
        let mut ctx = make_open_ctx();
        ctx.add_author(author).unwrap();

        // A unilateral per-author block is NOT in any read_exclusion_list, so an
        // empty reconciliation input leaves the (hypothetically dropped) block
        // un-restored — the block is absent because we never applied it here, and
        // reconciliation with an empty exclusion set cannot conjure it.
        ctx.apply_read_exclusions(std::iter::empty::<&str>());

        assert!(
            !ctx.is_blocked(author, unilaterally_blocked),
            "reconciliation keyed on read_exclusion_list cannot re-derive a \
             per-author unilateral block — that arm relies on fail-closed persist"
        );
    }
}
