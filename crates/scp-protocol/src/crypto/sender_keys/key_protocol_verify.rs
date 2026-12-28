//! Pure synchronous verification and cryptographic primitives for the sender
//! key distribution protocol.
//!
//! This module contains all **sync, platform-independent** items from the
//! sender key protocol: constants, wire types, HPKE context-binding helpers,
//! hash helpers, signature verification, nonce deduplication, and block list
//! expansion.
//!
//! Sender key distribution is sealed/opened with RFC 9180 HPKE via the shared
//! [`crate::crypto::hpke::mlkem1024p384`] suite (§9.5); the
//! `build_hpke_info`/`build_hpke_aad` helpers below supply the §9.16.2
//! domain-separated `info`/`aad`.
//!
//! Async signing operations that depend on `KeyCustody` remain in
//! `key_protocol` (in `scp-runtime`).

use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;

use scp_crypto::mlkem1024p384::{
    KemSharedSecret, MlKem1024P384Enc, MlKem1024P384PrivateKey, MlKem1024P384PublicKey,
};
use serde::{Deserialize, Serialize};

use super::{SenderKey, SenderKeyError};
use crate::crypto::hpke::mlkem1024p384::{self, serde_enc, serde_public_key};
use crate::serde_util::{serde_hpke_sealed_48, serde_signature_64};
use scp_did::SigningKeyId;

// ---------------------------------------------------------------------------
// Wrapping keypair generation (§9.16.1)
// ---------------------------------------------------------------------------

/// Generates an MLKEM1024-P384 wrapping key for sender key distribution
/// (09 §9.5, §9.16.1), from a fresh seed of the operating system's random
/// source.
///
/// Each member maintains one key per context, published as the
/// `scp_wrapping_key` MLS `LeafNode` extension. The key is used for HPKE
/// wrapping of sender key distributions (§9.16.2) and remains stable across
/// MLS epoch advances, rotating only on identity key rotation (§9.12) or
/// suspected compromise.
///
/// Returns `(public_key, private_key)`: the 1,665-byte public key and the
/// private key, whose 32-byte seed ([`MlKem1024P384PrivateKey::seed`]) is the
/// one value a custody persists (§9.5 "A private key is a 32-byte seed"). The
/// runtime publishes the public key in the `LeafNode` extension.
///
/// See spec §9.16.1.
///
/// # Errors
///
/// [`SenderKeyError::HpkeEncryptionFailed`] when the random source fails.
pub fn generate_wrapping_keypair()
-> Result<(MlKem1024P384PublicKey, MlKem1024P384PrivateKey), SenderKeyError> {
    let key = MlKem1024P384PrivateKey::generate()
        .map_err(|e| SenderKeyError::HpkeEncryptionFailed(e.to_string()))?;
    Ok((key.public_key(), key))
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum size of a serialized [`SenderKeyDistributionMessage`] in bytes (64 KiB).
///
/// Pre-deserialization guard against allocation bombs from malformed input.
pub const MAX_SENDER_KEY_MESSAGE_SIZE: usize = 65_536;

/// HKDF info domain separator for sender key HPKE encryption (§9.16.2).
/// The full info string is length-prefixed (see [`build_hpke_info`]):
/// `"scp-sender-key-v1" || BE32(len(context_id)) || context_id ||
/// BE32(len(sender_did)) || sender_did || BE64(epoch)`.
const HPKE_INFO_PREFIX: &[u8] = b"scp-sender-key-v1";

/// Grace period in seconds during which the old key should still be accepted
/// for decryption of in-flight messages after an epoch advance.
pub const GRACE_PERIOD_SECS: u64 = 30;

/// Size of the cryptographic nonce embedded in sender key requests (bytes).
pub const REQUEST_NONCE_SIZE: usize = 16;

/// Duration in seconds for which a seen nonce is remembered to prevent replay.
///
/// This is the eviction TTL of the [`NonceDedup`] cache: an entry older than
/// this is pruned. Exported so consumers that gate accepts in front of a
/// `NonceDedup` (e.g. the cross-context saga's per-target nonce cache) can
/// statically reason about the window — the maximum number of distinct nonces a
/// caller can land within `NONCE_EXPIRY_SECS` must stay safely below
/// [`NONCE_DEDUP_CAPACITY`] or eviction, not TTL expiry, would bound the cache
/// and erode the replay guarantee.
pub const NONCE_EXPIRY_SECS: u64 = 300; // 5 minutes

/// Maximum age in milliseconds for a block notification to be considered fresh.
pub const BLOCK_NOTIFICATION_FRESHNESS_MS: u64 = 30_000; // 30 seconds

/// Maximum age in seconds for a sender key request to be considered fresh.
///
/// Matches `NONCE_EXPIRY_SECS` so timestamp freshness and nonce dedup windows
/// are aligned: a request that survived nonce replay should also survive the
/// freshness check, and vice versa.
pub const REQUEST_FRESHNESS_SECS: u64 = NONCE_EXPIRY_SECS;

/// Maximum number of nonces tracked by [`NonceDedup`] to prevent memory
/// exhaustion. Once full, [`NonceDedup::record`] evicts the oldest entry.
///
/// Exported so a consumer that fronts the cache with its own accept gate (e.g.
/// the §6.2.4 cross-context saga) can assert that its configured inbound accept
/// rate over [`NONCE_EXPIRY_SECS`] cannot fill the cache — keeping eviction out
/// of the replay window so the TTL, not the capacity, is what bounds replay.
pub const NONCE_DEDUP_CAPACITY: usize = 10_000;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// Lightweight notification that a sender rotated their key to a new epoch.
///
/// Published as an MLS application message (broadcast to all group members).
/// Recipients verify the signature and record the new epoch, then request
/// the actual key material via [`SenderKeyRequest`]. **O(1) cost** regardless
/// of group size.
///
/// Signature payload: `SHA-256(context_id || sender_did || "key_epoch" || epoch_BE || signer_key_ref)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyEpochAdvance {
    /// The DID of the sender who rotated their key.
    pub sender_did: String,
    /// The new epoch number for this sender's key.
    pub epoch: u64,
    /// Identifies which DID verification method (`#active`) produced the
    /// signature. Defaults to `Active`.
    #[serde(default)]
    pub signer_key_ref: SigningKeyId,
    /// Ed25519 signature over the epoch advance payload.
    #[serde(with = "serde_signature_64")]
    pub signature: [u8; 64],
}

/// Request for a sender's current key at a specific epoch.
///
/// Sent as an MLS application message to the key holder. The requester
/// includes a fresh MLKEM1024-P384 wrapping public key so the responder can
/// HPKE-encrypt the sender key material.
///
/// Contains a cryptographic nonce and timestamp for replay protection.
/// The responder rejects requests with duplicate nonces within a 5-minute
/// window and echoes the nonce in the response for binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyRequest {
    /// The DID of the member requesting the key.
    pub requester_did: String,
    /// The DID of the sender whose key is being requested.
    pub sender_did: String,
    /// The epoch number being requested.
    pub epoch: u64,
    /// Fresh MLKEM1024-P384 public key for HPKE wrapping: 1,665 bytes,
    /// validated (§9.5) when the request is decoded, which refuses any other
    /// length.
    #[serde(with = "serde_public_key")]
    pub wrapping_pubkey: MlKem1024P384PublicKey,
    /// Cryptographic nonce for replay protection (16 bytes, generated with
    /// `OsRng`). The responder echoes this in [`SenderKeyResponse::request_nonce`]
    /// and rejects duplicate nonces within `NONCE_EXPIRY_SECS`.
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; REQUEST_NONCE_SIZE],
    /// Unix timestamp in seconds when the request was created.
    pub timestamp: u64,
    /// Ed25519 signature over the request payload.
    #[serde(with = "serde_signature_64")]
    pub signature: [u8; 64],
}

/// Response containing HPKE-encrypted sender key material.
///
/// Sent as an MLS application message back to the requester. The sender
/// key is sealed with RFC 9180 HPKE Base mode (§9.5, §9.16.2): the
/// `ephemeral_pubkey` carries the HPKE encapsulated key (`enc`) and
/// `hpke_sealed_key` carries the AEAD ciphertext (`ct = ciphertext || tag`).
/// The AEAD nonce is derived internally by RFC 9180 (`base_nonce` at
/// sequence 0) — there is NO external nonce on the wire.
///
/// The [`request_nonce`][SenderKeyResponse::request_nonce] field echoes the
/// nonce from the corresponding [`SenderKeyRequest`] to bind the response to
/// the originating request and prevent response substitution attacks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SenderKeyResponse {
    /// The DID of the sender whose key is being distributed.
    pub sender_did: String,
    /// The epoch of the distributed key.
    pub epoch: u64,
    /// HPKE ciphertext (`ct = ciphertext || tag`), 48 bytes: encrypted key
    /// (32) + AES-256-GCM tag (16). The AEAD nonce is internal per RFC 9180.
    #[serde(with = "serde_hpke_sealed_48")]
    pub hpke_sealed_key: [u8; 48],
    /// The HPKE encapsulated key (`enc`, 1,665 bytes, §9.16.2 Seal step 3)
    /// that the requester decapsulates. Its length and its P-384 part are
    /// checked (§9.5) when the response is decoded, so a malformed `enc`
    /// never reaches `KeyCustody::decapsulate`.
    #[serde(with = "serde_enc")]
    pub ephemeral_pubkey: MlKem1024P384Enc,
    /// Echo of the request nonce from [`SenderKeyRequest::nonce`], binding
    /// this response to the originating request.
    #[serde(with = "serde_bytes")]
    pub request_nonce: [u8; REQUEST_NONCE_SIZE],
}

/// A signed block notification sent as an MLS application message.
///
/// When Alice blocks Dave, Alice sends this notification so Dave's client
/// can automatically rotate Dave's sender key excluding Alice. The signature
/// prevents forgery by other group members.
///
/// Signature payload (via canonical hash):
/// `SHA-256("SCP-BLOCK-NOTIFICATION-V1:" || context_id || blocker_did || blocked_did || signing_key_id || timestamp_BE)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockNotification {
    /// The type discriminator for deserialization.
    #[serde(rename = "type")]
    pub notification_type: String,
    /// The DID of the member who initiated the block.
    pub blocker: String,
    /// The DID of the member being blocked.
    pub blocked: String,
    /// Identifies which DID verification method (`#active`) produced the
    /// signature. Verifiers resolve the correct public key from the
    /// blocker's DID document using this field.
    #[serde(default)]
    pub signing_key_id: SigningKeyId,
    /// Unix timestamp in milliseconds when the block was issued.
    pub timestamp: u64,
    /// Ed25519 signature from the blocker's Active Signing Key.
    #[serde(with = "serde_signature_64")]
    pub signature: [u8; 64],
}

/// Tagged-union envelope for sender key distribution sub-protocol messages.
///
/// Wraps the four sender key wire types ([`SenderKeyEpochAdvance`],
/// [`SenderKeyRequest`], [`SenderKeyResponse`], [`BlockNotification`]) with a
/// `msg_type` discriminator so they can ride as the payload of an inner
/// envelope with [`MessageType::KeyDistribution`].
///
/// Serialized with `MessagePack` via `rmp-serde`. The `msg_type` tag is a
/// string discriminator (`"epoch_advance"`, `"key_request"`, `"key_response"`,
/// `"block_notification"`) for forward-compatible decoding.
///
/// # Transport Path
///
/// In **Encrypted** contexts, sender key messages travel inside MLS application
/// messages: the caller serializes a `SenderKeyDistributionMessage` as the
/// `payload` of an [`InnerEnvelope`] with
/// `message_type: MessageType::KeyDistribution`, then seals it into an
/// [`OuterEnvelope`] via the normal MLS pipeline.
///
/// In **Broadcast** contexts, where MLS is not used, the same serialized
/// `SenderKeyDistributionMessage` is published as a relay blob on the
/// context's routing ID, with the `recipient_hint` set for directed messages
/// (key requests and responses).
///
/// [`MessageType::KeyDistribution`]: crate::envelope::inner::MessageType::KeyDistribution
/// [`InnerEnvelope`]: crate::envelope::inner::InnerEnvelope
/// [`OuterEnvelope`]: crate::envelope::OuterEnvelope
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "msg_type")]
pub enum SenderKeyDistributionMessage {
    /// A sender rotated their key to a new epoch (§9.16.2 step 1).
    #[serde(rename = "epoch_advance")]
    EpochAdvance(SenderKeyEpochAdvance),

    /// A member requests a sender's key at a specific epoch (§9.16.2 step 2).
    #[serde(rename = "key_request")]
    KeyRequest(SenderKeyRequest),

    /// A sender responds with HPKE-encrypted key material (§9.16.2 step 3).
    #[serde(rename = "key_response")]
    KeyResponse(SenderKeyResponse),

    /// A block notification triggering mutual key rotation (§9.16.3).
    #[serde(rename = "block_notification")]
    BlockNotification(BlockNotification),
}

impl SenderKeyDistributionMessage {
    /// Serializes this message to `MessagePack` bytes for transmission.
    ///
    /// # Errors
    ///
    /// Returns [`SenderKeyError::SerializationFailed`] if serialization fails.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SenderKeyError> {
        rmp_serde::to_vec_named(self)
            .map_err(|e| SenderKeyError::SerializationFailed(e.to_string()))
    }

    /// Deserializes a `SenderKeyDistributionMessage` from `MessagePack` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SenderKeyError::MessageTooLarge`] if `bytes.len()` exceeds
    /// [`MAX_SENDER_KEY_MESSAGE_SIZE`].
    /// Returns [`SenderKeyError::SerializationFailed`] if deserialization fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SenderKeyError> {
        if bytes.len() > MAX_SENDER_KEY_MESSAGE_SIZE {
            return Err(SenderKeyError::MessageTooLarge {
                size: bytes.len(),
                max: MAX_SENDER_KEY_MESSAGE_SIZE,
            });
        }
        rmp_serde::from_slice(bytes).map_err(|e| SenderKeyError::SerializationFailed(e.to_string()))
    }
}

/// Result of `key_protocol::rotate_sender_key_for_block` (in `scp-runtime`), containing the new key,
/// updated epoch, and the serialized epoch advance notification.
#[derive(Debug)]
pub struct RotateForBlockResult {
    /// The newly generated sender key.
    pub new_key: SenderKey,
    /// The new epoch number after rotation.
    pub new_epoch: u64,
    /// The serialized [`SenderKeyEpochAdvance`] message to broadcast.
    pub epoch_advance_message: Vec<u8>,
}

/// Parameters for `key_protocol::handle_sender_key_request` (in `scp-runtime`).
///
/// Groups the responder-side context that does not vary per request,
/// avoiding `clippy::too_many_arguments`.
pub struct HandleRequestParams<'a, S: BuildHasher = std::collections::hash_map::RandomState> {
    /// The current sender key to distribute.
    pub sender_key: &'a SenderKey,
    /// The SCP context identifier for HPKE context binding (§9.16.2).
    pub context_id: &'a str,
    /// The sender's full DID.
    pub sender_did: &'a str,
    /// The current epoch for the sender key.
    pub epoch: u64,
    /// DIDs blocked by this sender. Blocked requesters receive `None`.
    pub block_list: &'a HashSet<String, S>,
    /// If `Some`, the requester must be in this set or the request is
    /// rejected with [`SenderKeyError::NotContextMember`]. Pass `None`
    /// to disable the membership check (backward compatibility).
    pub context_members: Option<&'a HashSet<String>>,
    /// Current Unix timestamp in seconds for freshness validation.
    pub now_secs: u64,
}

/// Parameters for `key_protocol::rotate_sender_key_for_block` (in `scp-runtime`).
///
/// Groups the non-cryptographic parameters that describe the rotation
/// context, avoiding the excessive argument count that would otherwise
/// trigger `clippy::too_many_arguments`.
pub struct RotateForBlockParams<'a> {
    /// The SCP context identifier.
    pub context_id: &'a str,
    /// The sender's full DID.
    pub sender_did: &'a str,
    /// The current epoch number before rotation.
    pub current_epoch: u64,
    /// The DID being blocked.
    pub blocked_did: &'a str,
    /// Which DID verification method produced the signature.
    pub signer_key_ref: SigningKeyId,
}

// ---------------------------------------------------------------------------
// Epoch advance — verification
// ---------------------------------------------------------------------------

/// Verifies the Ed25519 signature on a [`SenderKeyEpochAdvance`].
///
/// The caller must provide the `context_id` since it is not embedded in the
/// advance message (it is known from the MLS group context).
///
/// **Key resolution:** Callers must inspect `advance.signer_key_ref` to
/// determine which verification method public key to pass as
/// `sender_public_key`. For [`SigningKeyId::Active`], use the `#active`
/// verification method from the sender's DID document.
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if the public key or
/// signature bytes are malformed. Returns `Ok(false)` if the signature is
/// well-formed but invalid.
pub fn verify_epoch_advance(
    advance: &SenderKeyEpochAdvance,
    context_id: &str,
    sender_public_key: &[u8],
) -> Result<bool, SenderKeyError> {
    let hash = compute_epoch_advance_hash(
        context_id,
        &advance.sender_did,
        advance.epoch,
        advance.signer_key_ref,
    )?;
    verify_ed25519_signature(sender_public_key, &hash, &advance.signature)
}

// ---------------------------------------------------------------------------
// Sender key request — verification
// ---------------------------------------------------------------------------

/// Verifies the Ed25519 signature on a [`SenderKeyRequest`].
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if the public key or
/// signature bytes are malformed. Returns `Ok(false)` if the signature is
/// well-formed but invalid.
pub fn verify_sender_key_request(
    request: &SenderKeyRequest,
    requester_public_key: &[u8],
) -> Result<bool, SenderKeyError> {
    let hash = compute_request_hash(
        &request.requester_did,
        &request.sender_did,
        &request.wrapping_pubkey,
        &request.nonce,
        RequestHashInput {
            epoch: request.epoch,
            requested_at: request.timestamp,
        },
    )?;
    verify_ed25519_signature(requester_public_key, &hash, &request.signature)
}

/// Validates that a [`SenderKeyRequest`] timestamp is within the freshness
/// window.
///
/// Sender key requests older than `REQUEST_FRESHNESS_SECS` seconds are
/// rejected to prevent replay of old requests. Requests with timestamps far
/// in the future (beyond the freshness window) are also rejected to guard
/// against clock-skew manipulation.
///
/// The freshness window is aligned with `NONCE_EXPIRY_SECS` so that
/// timestamp validation and nonce dedup cover the same time horizon.
///
/// # Parameters
///
/// - `request` -- The request to validate.
/// - `now_secs` -- The current Unix timestamp in seconds.
///
/// # Errors
///
/// Returns [`SenderKeyError::StaleSenderKeyRequest`] if the request
/// timestamp is outside the freshness window.
pub const fn validate_sender_key_request_freshness(
    request: &SenderKeyRequest,
    now_secs: u64,
) -> Result<(), SenderKeyError> {
    // Reject far-future timestamps (clock skew / manipulation).
    if request.timestamp > now_secs.saturating_add(REQUEST_FRESHNESS_SECS) {
        return Err(SenderKeyError::StaleSenderKeyRequest);
    }
    // Reject stale timestamps.
    let age_secs = now_secs.saturating_sub(request.timestamp);
    if age_secs > REQUEST_FRESHNESS_SECS {
        return Err(SenderKeyError::StaleSenderKeyRequest);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Block notification — freshness + verification
// ---------------------------------------------------------------------------

/// Validates that a [`BlockNotification`] timestamp is within the freshness
/// window.
///
/// Block notifications older than `BLOCK_NOTIFICATION_FRESHNESS_MS`
/// milliseconds are rejected to prevent replay of old block events.
///
/// # Parameters
///
/// - `notification` -- The notification to validate.
/// - `now_ms` -- The current Unix timestamp in milliseconds.
///
/// # Errors
///
/// Returns [`SenderKeyError::StaleBlockNotification`] if the notification
/// timestamp is outside the freshness window.
pub const fn validate_block_notification_freshness(
    notification: &BlockNotification,
    now_ms: u64,
) -> Result<(), SenderKeyError> {
    // Reject future timestamps: saturating_sub would return 0 for future
    // timestamps, bypassing the staleness check. A far-future timestamp
    // would make the notification valid indefinitely.
    if notification.timestamp > now_ms.saturating_add(BLOCK_NOTIFICATION_FRESHNESS_MS) {
        return Err(SenderKeyError::StaleBlockNotification);
    }
    let age_ms = now_ms.saturating_sub(notification.timestamp);
    if age_ms > BLOCK_NOTIFICATION_FRESHNESS_MS {
        return Err(SenderKeyError::StaleBlockNotification);
    }
    Ok(())
}

/// Verifies the Ed25519 signature on a [`BlockNotification`].
///
/// The caller must provide the `context_id` since it is not embedded in the
/// notification (it is known from the MLS group context).
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if the public key or
/// signature bytes are malformed. Returns `Ok(false)` if the signature is
/// well-formed but invalid.
pub fn verify_block_notification(
    notification: &BlockNotification,
    context_id: &str,
    blocker_public_key: &[u8],
) -> Result<bool, SenderKeyError> {
    let hash = compute_block_notification_hash(
        context_id,
        &notification.blocker,
        &notification.blocked,
        notification.signing_key_id,
        notification.timestamp,
    )?;
    verify_ed25519_signature(blocker_public_key, &hash, &notification.signature)
}

// ---------------------------------------------------------------------------
// Expand block list with identity-linked DIDs (BLACK-006, §9.16.6)
// ---------------------------------------------------------------------------

/// Expands a block list to include identity-linked DIDs (Sybil defense).
///
/// Given a block list and a resolver that maps each blocked DID to its
/// identity-linked DIDs (e.g., other DIDs attested to the same human via
/// attestation chains, or DIDs flagged by context governance as Sybil
/// aliases), returns a new `HashSet` containing the union of the original
/// block list and all linked DIDs.
///
/// This function is the caller's integration point for identity-group
/// blocking (§9.16.6). The `identity_links` callback is deliberately
/// abstract: it may consult attestation chains (§3.5, §7.4), governance
/// records, or any context-specific Sybil detection mechanism. The sender
/// key layer does not prescribe the linking strategy — it provides the
/// expansion mechanism.
///
/// # Example
///
/// ```
/// use std::collections::{HashMap, HashSet};
/// use scp_protocol::crypto::sender_keys::expand_block_list;
///
/// let mut block_list = HashSet::new();
/// block_list.insert("did:dht:dave".to_owned());
///
/// // Identity resolver: dave has a known Sybil alias
/// let mut links: HashMap<String, Vec<String>> = HashMap::new();
/// links.insert(
///     "did:dht:dave".to_owned(),
///     vec!["did:dht:dave-alt".to_owned()],
/// );
///
/// let expanded = expand_block_list(&block_list, |did| {
///     links.get(did).cloned().unwrap_or_default()
/// });
///
/// assert!(expanded.contains("did:dht:dave"));
/// assert!(expanded.contains("did:dht:dave-alt"));
/// ```
#[must_use]
pub fn expand_block_list<F, S: BuildHasher>(
    block_list: &HashSet<String, S>,
    identity_links: F,
) -> HashSet<String>
where
    F: Fn(&str) -> Vec<String>,
{
    let mut expanded: HashSet<String> = block_list.iter().cloned().collect();
    for did in block_list {
        for linked in identity_links(did) {
            expanded.insert(linked);
        }
    }
    expanded
}

// ---------------------------------------------------------------------------
// HPKE open (§9.16.2 Open steps 2 and 3)
// ---------------------------------------------------------------------------

/// Opens an HPKE-sealed sender key from the KEM shared secret that
/// `KeyCustody::decapsulate` returned for the response's `ephemeral_pubkey`
/// (RFC 9180 Base mode, MLKEM1024-P384, §9.5, §9.16.2 Open).
///
/// The caller decoded the response, which validated `enc` (Open step 1), and
/// asked custody to decapsulate it under the request's wrapping key (step 2);
/// this function runs step 3. A shared secret from another key or another
/// `enc` fails the AEAD, as ML-KEM rejects implicitly.
///
/// # Arguments
///
/// * `sealed` - The HPKE ciphertext `ct` (`ciphertext || tag`).
/// * `shared` - The KEM shared secret custody's decapsulation returned.
/// * `context_id` - The SCP context identifier (hex string).
/// * `sender_did` - The DID of the sender.
/// * `epoch` - The sender key epoch.
///
/// # Errors
///
/// Returns [`SenderKeyError::HpkeDecryptionFailed`] if HPKE open fails (wrong
/// key, wrong `info`/`aad`, or tampered `enc`/`ct`), or if the recovered
/// plaintext is not exactly 32 bytes.
pub fn hpke_open_sender_key(
    sealed: &[u8],
    shared: &KemSharedSecret,
    context_id: &str,
    sender_did: &str,
    epoch: u64,
) -> Result<SenderKey, SenderKeyError> {
    let info = build_hpke_info(context_id, sender_did, epoch)?;
    let aad = build_hpke_aad(context_id, sender_did, epoch)?;

    let plaintext = mlkem1024p384::custody::open_with_shared_secret(shared, &info, &aad, sealed)
        .map_err(|e| SenderKeyError::HpkeDecryptionFailed(e.to_string()))?;

    let key_bytes: [u8; 32] = plaintext.as_slice().try_into().map_err(|_| {
        SenderKeyError::HpkeDecryptionFailed(format!(
            "decrypted key must be 32 bytes, got {}",
            plaintext.len()
        ))
    })?;

    Ok(SenderKey::from_bytes(key_bytes))
}

// ---------------------------------------------------------------------------
// Nonce deduplication
// ---------------------------------------------------------------------------

/// Bounded nonce deduplication cache for sender key request replay protection.
///
/// Tracks seen request nonces for up to the cache's configured TTL
/// (`ttl_secs`, defaulting to [`NONCE_EXPIRY_SECS`]) and caps the stored
/// count at `NONCE_DEDUP_CAPACITY` entries to prevent memory exhaustion from
/// `DoS` attacks.
///
/// The TTL is per-instance so that a consumer whose anti-replay window must
/// strictly exceed its own freshness/skew tolerance can configure a longer
/// retention than the default. The §6.2.4 cross-context saga uses
/// [`Self::with_ttl`] to set its nonce-dedup window to **strictly more than**
/// its clock-skew tolerance: an in-window (still-fresh) envelope's `nonce`
/// must always still be remembered, or a post-skew replay carrying a refreshed
/// timestamp could slip past both the freshness and the dedup gates (the
/// coterminous-window gap, BLACK-XCTX-01). The sender-key request path keeps
/// the default ([`NONCE_EXPIRY_SECS`]), where freshness and dedup windows are
/// deliberately aligned ([`REQUEST_FRESHNESS_SECS`]).
///
/// Callers should call [`NonceDedup::is_replayed`] before processing a
/// request, then [`NonceDedup::record`] once the request is accepted.
#[derive(Debug)]
pub struct NonceDedup {
    /// Nonce bytes → Unix timestamp (seconds) when first seen.
    seen: HashMap<[u8; REQUEST_NONCE_SIZE], u64>,
    /// Eviction TTL in seconds: an entry older than this is pruned and no
    /// longer counts as a replay. Per-instance so the saga can retain longer
    /// than the sender-key default (see the type doc).
    ttl_secs: u64,
}

impl Default for NonceDedup {
    fn default() -> Self {
        Self::new()
    }
}

impl NonceDedup {
    /// Creates a new, empty dedup cache with the default
    /// [`NONCE_EXPIRY_SECS`] TTL (the sender-key request path).
    #[must_use]
    pub fn new() -> Self {
        Self::with_ttl(NONCE_EXPIRY_SECS)
    }

    /// Creates a new, empty dedup cache with an explicit eviction TTL in
    /// seconds. Used by a consumer (e.g. the §6.2.4 cross-context saga) whose
    /// anti-replay window must strictly exceed its own freshness/skew
    /// tolerance, so a still-fresh envelope's `nonce` is always still
    /// remembered.
    #[must_use]
    pub fn with_ttl(ttl_secs: u64) -> Self {
        Self {
            seen: HashMap::new(),
            ttl_secs,
        }
    }

    /// Returns this cache's eviction TTL in seconds (the window within which a
    /// re-seen `nonce` counts as a replay). Exposed so a consumer can
    /// mechanically assert it was constructed with the expected window — e.g.
    /// the §6.2.4 cross-context saga asserts every spawn / restore site builds
    /// the cache with `SAGA_NONCE_DEDUP_TTL_SECS` (strictly longer than the
    /// freshness skew), so a future regression to the default-TTL
    /// [`Self::new`] is caught at the construction site rather than silently
    /// re-opening the coterminous-window replay gap (BLACK-XCTX-01).
    #[must_use]
    pub const fn ttl_secs(&self) -> u64 {
        self.ttl_secs
    }

    /// Returns `true` if `nonce` has been seen within this cache's TTL
    /// (`ttl_secs`) of `now_secs`, indicating a replay attempt.
    ///
    /// Also evicts entries older than the TTL.
    pub fn is_replayed(&mut self, nonce: &[u8; REQUEST_NONCE_SIZE], now_secs: u64) -> bool {
        // Additive split: the mutating eviction is now a separate named
        // operation, and the replay decision is a pure read. This preserves
        // the exact original behavior (evict-then-decide) for existing
        // callers while letting newer callers take the replay decision
        // without a `&mut` borrow (see [`Self::is_replayed_read`] /
        // [`Self::evict_expired`]).
        self.evict_expired(now_secs);
        self.is_replayed_read(nonce, now_secs)
    }

    /// Pure read: returns `true` iff an **unexpired** entry for `nonce`
    /// exists, indicating a replay attempt — without mutating the cache.
    ///
    /// Applies the SAME TTL freshness filter as [`Self::is_replayed`] inline:
    /// an entry whose age (`now_secs - seen_at`) has reached the TTL is
    /// already expired and MUST NOT count as a replay (it is the entry
    /// [`Self::evict_expired`] would have dropped). This makes the read
    /// decision identical to `is_replayed`'s without requiring eviction
    /// first, so a caller holding only `&self` can take the replay decision.
    #[must_use]
    pub fn is_replayed_read(&self, nonce: &[u8; REQUEST_NONCE_SIZE], now_secs: u64) -> bool {
        let ttl = self.ttl_secs;
        self.seen
            .get(nonce)
            .is_some_and(|seen_at| now_secs.saturating_sub(*seen_at) < ttl)
    }

    /// Evicts every entry older than this cache's TTL relative to `now_secs`.
    ///
    /// This is the mutating TTL `retain` extracted from [`Self::is_replayed`]:
    /// an entry whose age (`now_secs - seen_at`) has reached `ttl_secs` is
    /// removed. Idempotent for a fixed `now_secs`.
    pub fn evict_expired(&mut self, now_secs: u64) {
        let ttl = self.ttl_secs;
        self.seen
            .retain(|_, seen_at| now_secs.saturating_sub(*seen_at) < ttl);
    }

    /// Records `nonce` as seen at `now_secs`.
    ///
    /// If at capacity (`NONCE_DEDUP_CAPACITY`), the oldest entry is evicted
    /// to make room.
    pub fn record(&mut self, nonce: [u8; REQUEST_NONCE_SIZE], now_secs: u64) {
        if self.seen.len() >= NONCE_DEDUP_CAPACITY
            && let Some(oldest_key) = self.seen.iter().min_by_key(|(_, ts)| *ts).map(|(k, _)| *k)
        {
            self.seen.remove(&oldest_key);
        }
        self.seen.insert(nonce, now_secs);
    }

    /// Project the live cache to its serializable `{nonce → first-seen secs}`
    /// entries, for durable persistence (e.g. a crash-survival snapshot). The
    /// map IS the entire dedup state — restoring it via [`Self::from_entries`]
    /// reconstructs an equivalent cache (the TTL prune in [`Self::is_replayed`]
    /// drops any entry that has since expired). Cloned rather than borrowed so a
    /// snapshot builder need not hold a borrow across its persist.
    #[must_use]
    pub fn entries(&self) -> HashMap<[u8; REQUEST_NONCE_SIZE], u64> {
        self.seen.clone()
    }

    /// Reconstruct a dedup cache from persisted [`Self::entries`] with the
    /// default [`NONCE_EXPIRY_SECS`] TTL (the sender-key request path). Entries
    /// past the TTL are pruned lazily on the next [`Self::is_replayed`] call (no
    /// eager prune here — the restoring caller may not have a clock). If the
    /// persisted set somehow exceeds `NONCE_DEDUP_CAPACITY`, the next
    /// [`Self::record`] evicts oldest-first back toward the cap.
    #[must_use]
    pub const fn from_entries(seen: HashMap<[u8; REQUEST_NONCE_SIZE], u64>) -> Self {
        Self {
            seen,
            ttl_secs: NONCE_EXPIRY_SECS,
        }
    }

    /// Reconstruct a dedup cache from persisted [`Self::entries`] with an
    /// explicit eviction TTL in seconds. The §6.2.4 cross-context saga uses
    /// this on crash-restore so the rehydrated cache keeps the same
    /// longer-than-skew anti-replay window it had before the crash (the same
    /// TTL it was created with via [`Self::with_ttl`]). Lazy pruning and
    /// capacity eviction behave identically to [`Self::from_entries`].
    #[must_use]
    pub const fn from_entries_with_ttl(
        seen: HashMap<[u8; REQUEST_NONCE_SIZE], u64>,
        ttl_secs: u64,
    ) -> Self {
        Self { seen, ttl_secs }
    }
}

// ---------------------------------------------------------------------------
// HPKE context binding helpers (§9.16.2)
// ---------------------------------------------------------------------------

/// `BE32(len(field)) || field`, refusing a field a BE32 prefix cannot name
/// (§9.5.1), so no two inputs share one encoding.
fn push_be32_prefixed(buf: &mut Vec<u8>, field: &[u8]) -> Result<(), SenderKeyError> {
    let len = u32::try_from(field.len()).map_err(|_| {
        SenderKeyError::HpkeEncryptionFailed("info field exceeds 2^32 - 1 bytes".to_owned())
    })?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(field);
    Ok(())
}

/// Builds the HPKE `info` parameter for sender-key HPKE encryption (spec §9.16.2).
///
/// `"scp-sender-key-v1" || BE32(len(context_id)) || context_id ||
/// BE32(len(sender_did)) || sender_did || BE64(epoch)`.
///
/// # Errors
///
/// [`SenderKeyError::HpkeEncryptionFailed`] for a field of 2^32 bytes or more.
pub fn build_hpke_info(
    context_id: &str,
    sender_did: &str,
    epoch: u64,
) -> Result<Vec<u8>, SenderKeyError> {
    let mut info = Vec::with_capacity(
        HPKE_INFO_PREFIX.len() + 4 + context_id.len() + 4 + sender_did.len() + 8,
    );
    info.extend_from_slice(HPKE_INFO_PREFIX);
    push_be32_prefixed(&mut info, context_id.as_bytes())?;
    push_be32_prefixed(&mut info, sender_did.as_bytes())?;
    info.extend_from_slice(&epoch.to_be_bytes());
    Ok(info)
}

/// Builds the HPKE `aad` (additional authenticated data) for sender-key HPKE encryption (spec §9.16.2).
///
/// `BE32(len(context_id)) || context_id || BE32(len(sender_did)) || sender_did
/// || BE64(epoch)`.
///
/// # Errors
///
/// [`SenderKeyError::HpkeEncryptionFailed`] for a field of 2^32 bytes or more.
pub fn build_hpke_aad(
    context_id: &str,
    sender_did: &str,
    epoch: u64,
) -> Result<Vec<u8>, SenderKeyError> {
    let mut aad = Vec::with_capacity(4 + context_id.len() + 4 + sender_did.len() + 8);
    push_be32_prefixed(&mut aad, context_id.as_bytes())?;
    push_be32_prefixed(&mut aad, sender_did.as_bytes())?;
    aad.extend_from_slice(&epoch.to_be_bytes());
    Ok(aad)
}

// ---------------------------------------------------------------------------
// HPKE seal (RFC 9180 Base mode, §9.16.2)
// ---------------------------------------------------------------------------

/// HPKE-seals a 32-byte sender key to a recipient's MLKEM1024-P384 wrapping
/// public key (RFC 9180 Base mode via [`crate::crypto::hpke::mlkem1024p384`],
/// §9.5, §9.16.2 Seal).
///
/// Returns `(sealed_ct, enc)` where `sealed_ct` is the HPKE ciphertext
/// (`ciphertext || tag`, 48 bytes for a 32-byte plaintext) and `enc` is the
/// 1,665-byte HPKE encapsulated key. There is NO external nonce — the AEAD
/// nonce is derived internally by RFC 9180.
///
/// Context binding: both `info` and `aad` include `context_id`, `sender_did`,
/// and `epoch` to prevent cross-context/cross-epoch replay (§9.16.2).
///
/// # Errors
///
/// Returns [`SenderKeyError::HpkeEncryptionFailed`] if HPKE sealing fails.
pub fn hpke_seal_sender_key(
    plaintext: &[u8; 32],
    recipient_pub: &MlKem1024P384PublicKey,
    context_id: &str,
    sender_did: &str,
    epoch: u64,
) -> Result<(Vec<u8>, MlKem1024P384Enc), SenderKeyError> {
    let info = build_hpke_info(context_id, sender_did, epoch)?;
    let aad = build_hpke_aad(context_id, sender_did, epoch)?;

    let (enc, ct) = mlkem1024p384::seal(recipient_pub, &info, &aad, plaintext)
        .map_err(|e| SenderKeyError::HpkeEncryptionFailed(e.to_string()))?;

    Ok((ct, enc))
}

// ---------------------------------------------------------------------------
// Hash helpers
// ---------------------------------------------------------------------------

/// Computes `SHA-256("SCP-EPOCH-ADVANCE-V1:" || len(context_id) || context_id
///   || len(sender_did) || sender_did || "key_epoch" || epoch_BE
///   || len(signer_key_ref) || signer_key_ref)`.
///
/// Variable-length fields are prefixed with their length as a 4-byte
/// big-endian u32 to prevent field-boundary ambiguity. The domain separator
/// prevents cross-protocol hash confusion.
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if any field exceeds the
/// canonical hash length-prefix ceiling (`u32::MAX` bytes). This cannot occur
/// in practice — protocol messages are bounded to 256 KB (§9.10.3).
pub fn compute_epoch_advance_hash(
    context_id: &str,
    sender_did: &str,
    epoch: u64,
    signer_key_ref: SigningKeyId,
) -> Result<Vec<u8>, SenderKeyError> {
    use crate::crypto::canonical::{CanonicalField, canonical_hash};

    // Field order per §9.5.2: context_id, sender_did, "key_epoch" literal, epoch, signer_key_ref.
    canonical_hash(
        "SCP-EPOCH-ADVANCE-V1:",
        &[
            CanonicalField::VarBytes(context_id.as_bytes()),
            CanonicalField::VarBytes(sender_did.as_bytes()),
            CanonicalField::RawBytes(b"key_epoch"),
            CanonicalField::U64(epoch),
            CanonicalField::VarBytes(signer_key_ref.as_bytes()),
        ],
    )
    .map(|h| h.to_vec())
    .map_err(|e| SenderKeyError::VerificationFailed(format!("canonical hash failed: {e}")))
}

/// The two `u64` fields of the `SenderKeyRequest` signature preimage as it
/// was before spec 09 §9.5.2 added `context_id` to it, named so a caller
/// cannot pass them in the wrong order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestHashInput {
    /// The sender-key epoch requested (field 3 of the preimage before
    /// `context_id` joined it).
    pub epoch: u64,
    /// The request's Unix timestamp in seconds, `SenderKeyRequest::timestamp`
    /// (field 6 of the preimage before `context_id` joined it).
    pub requested_at: u64,
}

/// Computes `SHA-256("SCP-KEY-REQUEST-V1:" || len(requester_did) || requester_did
///   || len(sender_did) || sender_did || epoch_BE || len(wrapping_pubkey)
///   || wrapping_pubkey || nonce || timestamp_BE)`.
///
/// This is the six-field preimage as it was before spec 09 §9.5.2 added
/// `context_id` as its field 1; the function does not yet compute the
/// current seven-field preimage.
///
/// Variable-length fields are prefixed with their length as a 4-byte
/// big-endian u32 to prevent field-boundary ambiguity. The domain separator
/// prevents cross-protocol hash confusion. `nonce` is fixed-size
/// (`REQUEST_NONCE_SIZE`) and needs no prefix.
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if any field exceeds the
/// canonical hash length-prefix ceiling (`u32::MAX` bytes). This cannot occur
/// in practice — protocol messages are bounded to 256 KB (§9.10.3).
pub fn compute_request_hash(
    requester_did: &str,
    sender_did: &str,
    wrapping_pubkey: &MlKem1024P384PublicKey,
    nonce: &[u8; REQUEST_NONCE_SIZE],
    input: RequestHashInput,
) -> Result<Vec<u8>, SenderKeyError> {
    use crate::crypto::canonical::{CanonicalField, canonical_hash};

    // The field order of the preimage before §9.5.2 added `context_id`:
    // requester_did, sender_did, epoch, wrapping_pubkey, nonce, timestamp.
    canonical_hash(
        "SCP-KEY-REQUEST-V1:",
        &[
            CanonicalField::VarBytes(requester_did.as_bytes()),
            CanonicalField::VarBytes(sender_did.as_bytes()),
            CanonicalField::U64(input.epoch),
            CanonicalField::VarBytes(wrapping_pubkey.as_bytes()),
            CanonicalField::RawBytes(nonce),
            CanonicalField::U64(input.requested_at),
        ],
    )
    .map(|h| h.to_vec())
    .map_err(|e| SenderKeyError::VerificationFailed(format!("canonical hash failed: {e}")))
}

/// Computes the block notification hash for sender key blocking.
///
/// `SHA-256("SCP-BLOCK-NOTIFICATION-V1:" || len(context_id) || context_id
///   || len(blocker_did) || blocker_did || len(blocked_did) || blocked_did
///   || len(signing_key_id) || signing_key_id || timestamp_BE)`.
///
/// Variable-length fields are prefixed with their length as a 4-byte
/// big-endian u32 to prevent field-boundary ambiguity. The domain separator
/// prevents cross-protocol hash confusion.
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if any field exceeds the
/// canonical hash length-prefix ceiling (`u32::MAX` bytes). This cannot occur
/// in practice — protocol messages are bounded to 256 KB (§9.10.3).
#[allow(clippy::similar_names)] // blocker_did/blocked_did are domain terms
pub fn compute_block_notification_hash(
    context_id: &str,
    blocker_did: &str,
    blocked_did: &str,
    signing_key_id: SigningKeyId,
    timestamp: u64,
) -> Result<Vec<u8>, SenderKeyError> {
    use crate::crypto::canonical::{CanonicalField, canonical_hash};

    // Field order per ADR-007 §6: context_id, blocker_did, blocked_did, signing_key_id, timestamp.
    canonical_hash(
        "SCP-BLOCK-NOTIFICATION-V1:",
        &[
            CanonicalField::VarBytes(context_id.as_bytes()),
            CanonicalField::VarBytes(blocker_did.as_bytes()),
            CanonicalField::VarBytes(blocked_did.as_bytes()),
            CanonicalField::VarBytes(signing_key_id.as_bytes()),
            CanonicalField::U64(timestamp),
        ],
    )
    .map(|h| h.to_vec())
    .map_err(|e| SenderKeyError::VerificationFailed(format!("canonical hash failed: {e}")))
}

/// Verifies an Ed25519 signature against a public key and message using
/// strict verification (rejects small-order points).
///
/// Returns `Ok(true)` if valid, `Ok(false)` if well-formed but invalid.
///
/// # Errors
///
/// Returns [`SenderKeyError::VerificationFailed`] if the public key or
/// signature bytes are malformed.
pub(super) fn verify_ed25519_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, SenderKeyError> {
    match scp_crypto::verify_ed25519_signature(public_key, message, signature) {
        Ok(()) => Ok(true),
        Err(reason) => {
            // Signature mismatch → Ok(false). Malformed inputs → Err.
            // Match the known verification-failure prefix so unknown errors
            // default to Err (safe) rather than Ok(false) (silent suppression).
            if reason.starts_with("signature verification failed") {
                Ok(false)
            } else {
                Err(SenderKeyError::VerificationFailed(reason))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests — pure sync only
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::items_after_statements
)]
mod tests {
    use std::collections::HashSet;

    use zeroize::Zeroizing;

    use super::*;

    /// A valid MLKEM1024-P384 public key for a wire field, from a nonzero
    /// seed.
    fn test_point(seed: u8) -> MlKem1024P384PublicKey {
        test_private(seed).public_key()
    }

    /// The private key behind [`test_point`].
    fn test_private(seed: u8) -> MlKem1024P384PrivateKey {
        MlKem1024P384PrivateKey::from_seed(&Zeroizing::new([seed | 0x80; 32])).unwrap()
    }

    /// A valid 1,665-byte `enc` for a wire field: an encapsulation to
    /// [`test_point`].
    fn test_enc(seed: u8) -> MlKem1024P384Enc {
        scp_crypto::mlkem1024p384::encapsulate(&test_point(seed))
            .unwrap()
            .0
    }

    /// The requester's §9.16.2 Open steps 2 and 3, decapsulating as the
    /// software custody's `KeyCustody::decapsulate` does.
    fn open_as_custody(
        sealed: &[u8],
        enc: &MlKem1024P384Enc,
        key: &MlKem1024P384PrivateKey,
        ctx: &str,
        sender: &str,
        epoch: u64,
    ) -> Result<SenderKey, SenderKeyError> {
        let shared = scp_crypto::mlkem1024p384::decapsulate(key, enc);
        hpke_open_sender_key(sealed, &shared, ctx, sender, epoch)
    }

    // -------------------------------------------------------------------
    // HPKE helpers
    // -------------------------------------------------------------------

    /// PQ-007 criterion 1, sender keys: a sender key sealed to a generated
    /// MLKEM1024-P384 key opens through custody decapsulation, the seal is 48
    /// bytes and its `enc` 1,665.
    #[test]
    fn sender_key_hpke_round_trips_mlkem1024p384() {
        let plaintext = [0xABu8; 32];
        let (public, private) = generate_wrapping_keypair().unwrap();
        let (sealed, enc) =
            hpke_seal_sender_key(&plaintext, &public, "ctx-test", "did:dht:alice", 1).unwrap();
        assert_eq!(sealed.len(), 48);
        assert_eq!(enc.as_bytes().len(), 1665);
        let recovered =
            open_as_custody(&sealed, &enc, &private, "ctx-test", "did:dht:alice", 1).unwrap();
        assert_eq!(recovered.as_bytes(), &plaintext);
    }

    /// One open of [`hpke_open_fails_on_every_binding_change`]: its name,
    /// the sealed bytes, the `enc`, the opening key, and the `context_id`,
    /// `sender_did` and `epoch` it opens under.
    type OpenCase<'a> = (
        &'a str,
        &'a [u8],
        &'a MlKem1024P384Enc,
        &'a MlKem1024P384PrivateKey,
        &'a str,
        &'a str,
        u64,
    );

    /// Another recipient, a tampered `ct`, another `enc`, and a changed
    /// `context_id`, `sender_did` or `epoch` (§9.16.2 `info`/`aad`) each fail
    /// the open.
    #[test]
    fn hpke_open_fails_on_every_binding_change() {
        let plaintext = [0xCDu8; 32];
        let recipient = test_private(1);
        let (sealed, enc) = hpke_seal_sender_key(
            &plaintext,
            &recipient.public_key(),
            "ctx-A",
            "did:dht:alice",
            1,
        )
        .unwrap();
        let mut tampered = sealed.clone();
        tampered[0] ^= 0x01;
        let other_enc = test_enc(1);
        let wrong = test_private(2);
        let cases: [OpenCase<'_>; 6] = [
            (
                "recipient",
                &sealed,
                &enc,
                &wrong,
                "ctx-A",
                "did:dht:alice",
                1,
            ),
            (
                "ciphertext",
                &tampered,
                &enc,
                &recipient,
                "ctx-A",
                "did:dht:alice",
                1,
            ),
            (
                "enc",
                &sealed,
                &other_enc,
                &recipient,
                "ctx-A",
                "did:dht:alice",
                1,
            ),
            (
                "context_id",
                &sealed,
                &enc,
                &recipient,
                "ctx-B",
                "did:dht:alice",
                1,
            ),
            (
                "sender_did",
                &sealed,
                &enc,
                &recipient,
                "ctx-A",
                "did:dht:bob",
                1,
            ),
            (
                "epoch",
                &sealed,
                &enc,
                &recipient,
                "ctx-A",
                "did:dht:alice",
                2,
            ),
        ];
        for (what, ct, enc, key, ctx, sender, epoch) in cases {
            assert!(
                matches!(
                    open_as_custody(ct, enc, key, ctx, sender, epoch),
                    Err(SenderKeyError::HpkeDecryptionFailed(_))
                ),
                "{what}"
            );
        }
    }

    // -------------------------------------------------------------------
    // NonceDedup — replay protection
    // -------------------------------------------------------------------

    #[test]
    fn nonce_dedup_accepts_fresh_nonce() {
        let mut dedup = NonceDedup::new();
        let nonce = [1u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        assert!(
            !dedup.is_replayed(&nonce, now),
            "fresh nonce should not be replayed"
        );
    }

    #[test]
    fn nonce_dedup_rejects_recorded_nonce_within_window() {
        let mut dedup = NonceDedup::new();
        let nonce = [2u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        dedup.record(nonce, now);
        assert!(
            dedup.is_replayed(&nonce, now + 60),
            "nonce recorded 60s ago should still be replayed within 5-min window"
        );
    }

    #[test]
    fn nonce_dedup_evicts_expired_nonce() {
        let mut dedup = NonceDedup::new();
        let nonce = [3u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        dedup.record(nonce, now);
        // Advance time past the expiry window.
        let future = now + NONCE_EXPIRY_SECS + 1;
        assert!(
            !dedup.is_replayed(&nonce, future),
            "expired nonce should be evicted and not considered replayed"
        );
    }

    #[test]
    fn nonce_dedup_distinct_nonces_not_replayed() {
        let mut dedup = NonceDedup::new();
        let nonce_a = [10u8; REQUEST_NONCE_SIZE];
        let nonce_b = [20u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        dedup.record(nonce_a, now);
        assert!(
            !dedup.is_replayed(&nonce_b, now),
            "different nonce should not be replayed"
        );
    }

    #[test]
    fn nonce_dedup_evicts_oldest_at_capacity() {
        let mut dedup = NonceDedup::new();
        let now = 1_700_000_000u64;

        // Fill to capacity using distinct nonces.
        for i in 0..NONCE_DEDUP_CAPACITY {
            let mut nonce = [0u8; REQUEST_NONCE_SIZE];
            let i_bytes = (i as u64).to_be_bytes();
            nonce[..8].copy_from_slice(&i_bytes);
            dedup.record(nonce, now + i as u64);
        }

        // Adding one more should evict the oldest without panicking.
        let mut new_nonce = [0xFFu8; REQUEST_NONCE_SIZE];
        new_nonce[0] = 0xAA;
        let check_time = now + NONCE_DEDUP_CAPACITY as u64 + 1;
        // Before recording: the new nonce is not a replay.
        assert!(!dedup.is_replayed(&new_nonce, check_time));
        // Recording it makes subsequent uses a replay.
        dedup.record(new_nonce, check_time);
        assert!(dedup.is_replayed(&new_nonce, check_time));
    }

    // -------------------------------------------------------------------
    // NonceDedup split: is_replayed_read / evict_expired equivalence
    // -------------------------------------------------------------------

    /// `is_replayed_read` returns the SAME decision as `is_replayed` for a
    /// fresh (never-seen) nonce: not a replay.
    #[test]
    fn nonce_dedup_read_matches_is_replayed_for_fresh_nonce() {
        let mut a = NonceDedup::new();
        let read = NonceDedup::new();
        let nonce = [1u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        let decision_mut = a.is_replayed(&nonce, now);
        let decision_read = read.is_replayed_read(&nonce, now);
        assert_eq!(decision_mut, decision_read);
        assert!(!decision_read, "fresh nonce is not a replay");
    }

    /// Within the TTL window, `is_replayed_read` (no mutation) agrees with the
    /// `is_replayed` decision: still a replay.
    #[test]
    fn nonce_dedup_read_matches_is_replayed_within_window() {
        let mut dedup = NonceDedup::new();
        let nonce = [2u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        dedup.record(nonce, now);

        let check = now + 60;
        // The read decision (no mutation) must equal the old behavior's
        // decision. Compute the read first so the cache is unmutated.
        let decision_read = dedup.is_replayed_read(&nonce, check);
        let decision_mut = dedup.is_replayed(&nonce, check);
        assert_eq!(decision_mut, decision_read);
        assert!(decision_read, "nonce within window is a replay");
    }

    /// The expired-entry-is-NOT-a-replay case: a still-present-but-expired
    /// entry must read as not-a-replay (matching what `is_replayed` returns
    /// after its eviction pass).
    #[test]
    fn nonce_dedup_read_treats_expired_entry_as_not_replayed() {
        let mut dedup = NonceDedup::new();
        let nonce = [3u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        dedup.record(nonce, now);

        let future = now + NONCE_EXPIRY_SECS + 1;
        // Read first (entry still physically present but expired): must be
        // false, exactly as old `is_replayed` returns after eviction.
        assert!(
            !dedup.is_replayed_read(&nonce, future),
            "expired entry must not count as a replay on the read path"
        );
        // And the mutating path agrees.
        assert!(
            !dedup.is_replayed(&nonce, future),
            "expired entry must not count as a replay on the mutating path"
        );
    }

    /// Exact TTL boundary: an entry whose age equals `ttl_secs` is expired
    /// (the predicate is strict `<`), so both paths return not-a-replay.
    #[test]
    fn nonce_dedup_read_at_exact_ttl_boundary_is_not_replay() {
        let mut dedup = NonceDedup::new();
        let nonce = [4u8; REQUEST_NONCE_SIZE];
        let now = 1_700_000_000u64;
        dedup.record(nonce, now);

        let boundary = now + NONCE_EXPIRY_SECS; // age == ttl → expired
        assert!(!dedup.is_replayed_read(&nonce, boundary));
        assert!(!dedup.is_replayed(&nonce, boundary));
    }

    /// `evict_expired` drops exactly the expired entries and keeps the fresh
    /// ones.
    #[test]
    fn nonce_dedup_evict_expired_drops_only_expired() {
        let mut dedup = NonceDedup::new();
        let now = 1_700_000_000u64;

        let stale = [5u8; REQUEST_NONCE_SIZE];
        let fresh = [6u8; REQUEST_NONCE_SIZE];
        // `stale` recorded far enough back to be expired at `later`.
        dedup.record(stale, now);
        // `fresh` recorded recently.
        let later = now + NONCE_EXPIRY_SECS + 1;
        dedup.record(fresh, later);

        // Before eviction, both are physically present.
        assert_eq!(dedup.entries().len(), 2);

        dedup.evict_expired(later);

        let remaining = dedup.entries();
        assert_eq!(remaining.len(), 1, "exactly the expired entry is dropped");
        assert!(remaining.contains_key(&fresh), "fresh entry survives");
        assert!(!remaining.contains_key(&stale), "stale entry is evicted");
    }

    /// `evict_expired` is a no-op when nothing has expired.
    #[test]
    fn nonce_dedup_evict_expired_noop_when_all_fresh() {
        let mut dedup = NonceDedup::new();
        let now = 1_700_000_000u64;
        let n1 = [7u8; REQUEST_NONCE_SIZE];
        let n2 = [8u8; REQUEST_NONCE_SIZE];
        dedup.record(n1, now);
        dedup.record(n2, now + 1);

        dedup.evict_expired(now + 2);
        assert_eq!(dedup.entries().len(), 2, "no fresh entry is dropped");
    }

    // -------------------------------------------------------------------
    // validate_sender_key_request_freshness
    // -------------------------------------------------------------------

    #[test]
    fn fresh_request_passes_freshness_check() {
        let now = 1_700_000_000u64;
        let request = SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            wrapping_pubkey: test_point(0),
            nonce: [0u8; REQUEST_NONCE_SIZE],
            timestamp: now,
            signature: [0u8; 64],
        };
        assert!(
            validate_sender_key_request_freshness(&request, now).is_ok(),
            "request at current time should pass freshness check"
        );
    }

    #[test]
    fn stale_request_rejected_by_freshness_check() {
        let now = 1_700_000_000u64;
        let request = SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            wrapping_pubkey: test_point(0),
            nonce: [0u8; REQUEST_NONCE_SIZE],
            timestamp: now,
            signature: [0u8; 64],
        };
        // Simulate receiving far in the future.
        let far_future = now + REQUEST_FRESHNESS_SECS + 1;
        let result = validate_sender_key_request_freshness(&request, far_future);
        assert!(
            matches!(result, Err(SenderKeyError::StaleSenderKeyRequest)),
            "stale request should be rejected with StaleSenderKeyRequest"
        );
    }

    #[test]
    fn future_timestamp_request_rejected_by_freshness_check() {
        let now = 1_700_000_000u64;
        let request = SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            wrapping_pubkey: test_point(0),
            nonce: [0u8; REQUEST_NONCE_SIZE],
            // Timestamp far ahead of "now".
            timestamp: now + REQUEST_FRESHNESS_SECS + 10_000,
            signature: [0u8; 64],
        };
        let result = validate_sender_key_request_freshness(&request, now);
        assert!(
            matches!(result, Err(SenderKeyError::StaleSenderKeyRequest)),
            "future-timestamped request should be rejected with StaleSenderKeyRequest"
        );
    }

    // -------------------------------------------------------------------
    // length prefix prevents field boundary ambiguity: the Ed25519 hashes
    // -------------------------------------------------------------------

    #[test]
    fn epoch_advance_hash_boundary_shift_produces_different_hash() {
        let hash_a =
            compute_epoch_advance_hash("ctx-AB", "did:key:CD", 1, SigningKeyId::Active).unwrap();
        let hash_b =
            compute_epoch_advance_hash("ctx-ABC", "did:key:D", 1, SigningKeyId::Active).unwrap();
        assert_ne!(
            hash_a, hash_b,
            "shifting bytes between context_id and sender_did must produce different hashes"
        );
    }

    #[test]
    fn request_hash_boundary_shift_produces_different_hash() {
        let nonce = [0u8; REQUEST_NONCE_SIZE];
        let key = test_point(0xAA);
        let input = RequestHashInput {
            epoch: 1,
            requested_at: 100,
        };
        let hash_a = compute_request_hash("did:key:AB", "did:key:CD", &key, &nonce, input).unwrap();
        let hash_b = compute_request_hash("did:key:ABC", "did:key:D", &key, &nonce, input).unwrap();
        assert_ne!(
            hash_a, hash_b,
            "shifting bytes between requester_did and sender_did must produce different hashes"
        );
    }

    /// The `SenderKeyRequest` preimage as it was before spec 09 §9.5.2 added
    /// `context_id`, built by hand: domain, `requester_did` (4-byte BE length + bytes),
    /// `sender_did` (same), `epoch` (8-byte BE), `wrapping_pubkey` (4-byte BE
    /// length + 1,665 bytes), `nonce` (16 bytes), `timestamp` (8-byte BE).
    #[test]
    fn request_hash_matches_spec_field_table() {
        use sha2::{Digest, Sha256};

        let key = test_point(0x31);
        let nonce = [0x5C; REQUEST_NONCE_SIZE];
        let (epoch, requested_at) = (7_u64, 1_700_000_123_u64);

        let mut preimage = b"SCP-KEY-REQUEST-V1:".to_vec();
        for did in ["did:dht:requester", "did:dht:sender"] {
            preimage.extend_from_slice(&u32::try_from(did.len()).unwrap().to_be_bytes());
            preimage.extend_from_slice(did.as_bytes());
        }
        preimage.extend_from_slice(&epoch.to_be_bytes());
        preimage.extend_from_slice(&1665_u32.to_be_bytes());
        preimage.extend_from_slice(key.as_bytes());
        preimage.extend_from_slice(&nonce);
        preimage.extend_from_slice(&requested_at.to_be_bytes());
        let expected = Sha256::digest(&preimage).to_vec();

        let hash = compute_request_hash(
            "did:dht:requester",
            "did:dht:sender",
            &key,
            &nonce,
            RequestHashInput {
                epoch,
                requested_at,
            },
        )
        .unwrap();
        assert_eq!(hash, expected);
    }

    #[test]
    fn block_notification_hash_boundary_shift_produces_different_hash() {
        let hash_a = compute_block_notification_hash(
            "ctx-1",
            "did:key:AB",
            "did:key:CD",
            SigningKeyId::Active,
            100,
        )
        .unwrap();
        let hash_b = compute_block_notification_hash(
            "ctx-1",
            "did:key:ABC",
            "did:key:D",
            SigningKeyId::Active,
            100,
        )
        .unwrap();
        assert_ne!(
            hash_a, hash_b,
            "shifting bytes between blocker_did and blocked_did must produce different hashes"
        );
    }

    #[test]
    fn verify_ed25519_rejects_invalid_pubkey_length() {
        let result = verify_ed25519_signature(&[0u8; 16], &[0u8; 32], &[0u8; 64]);
        assert!(result.is_err());
    }

    #[test]
    fn verify_ed25519_rejects_invalid_signature_length() {
        let result = verify_ed25519_signature(&[0u8; 32], &[0u8; 32], &[0u8; 32]);
        assert!(result.is_err());
    }

    // -------------------------------------------------------------------
    // length prefix prevents field boundary ambiguity: the §9.5.2 preimages
    // -------------------------------------------------------------------

    #[test]
    fn epoch_advance_preimage_boundary_shift_produces_different_preimage() {
        use crate::crypto::sender_keys::in_group::{EpochAdvancePreimage, epoch_advance_digest};
        let preimage = |context_id, sender_did| {
            epoch_advance_digest(&EpochAdvancePreimage {
                context_id,
                sender_did,
                epoch: 1,
                signer_key_ref: SigningKeyId::Active,
            })
            .unwrap()
        };
        assert_ne!(
            preimage("ctx-AB", "did:key:CD"),
            preimage("ctx-ABC", "did:key:D"),
            "shifting bytes between context_id and sender_did must change the preimage"
        );
    }

    #[test]
    fn key_request_preimage_boundary_shift_produces_different_preimage() {
        use crate::crypto::sender_keys::in_group::{KeyRequestPreimage, key_request_digest};
        let nonce = [0u8; REQUEST_NONCE_SIZE];
        let key = test_point(0xAA);
        let preimage = |requester_did, sender_did| {
            key_request_digest(&KeyRequestPreimage {
                context_id: "ctx-1",
                requester_did,
                sender_did,
                epoch: 1,
                wrapping_pubkey: &key,
                nonce: &nonce,
                timestamp: 100,
            })
            .unwrap()
        };
        assert_ne!(
            preimage("did:key:AB", "did:key:CD"),
            preimage("did:key:ABC", "did:key:D"),
            "shifting bytes between requester_did and sender_did must change the preimage"
        );
    }

    #[test]
    fn block_notification_preimage_boundary_shift_produces_different_preimage() {
        use crate::crypto::sender_keys::in_group::{
            BlockNotificationPreimage, block_notification_digest,
        };
        let preimage = |blocker, blocked| {
            block_notification_digest(&BlockNotificationPreimage {
                context_id: "ctx-1",
                blocker,
                blocked,
                signing_key_id: SigningKeyId::Active,
                timestamp: 100,
            })
            .unwrap()
        };
        assert_ne!(
            preimage("did:key:AB", "did:key:CD"),
            preimage("did:key:ABC", "did:key:D"),
            "shifting bytes between blocker_did and blocked_did must change the preimage"
        );
    }

    // -------------------------------------------------------------------
    // expand_block_list — identity-linked blocking (BLACK-006)
    // -------------------------------------------------------------------

    #[test]
    fn expand_block_list_adds_linked_dids() {
        let mut block_list = HashSet::new();
        block_list.insert("did:dht:dave".to_owned());

        let expanded = expand_block_list(&block_list, |did| {
            if did == "did:dht:dave" {
                vec!["did:dht:dave-alt".to_owned(), "did:dht:dave-bot".to_owned()]
            } else {
                vec![]
            }
        });

        assert!(expanded.contains("did:dht:dave"));
        assert!(expanded.contains("did:dht:dave-alt"));
        assert!(expanded.contains("did:dht:dave-bot"));
        assert_eq!(expanded.len(), 3);
    }

    #[test]
    fn expand_block_list_no_links_returns_original() {
        let mut block_list = HashSet::new();
        block_list.insert("did:dht:dave".to_owned());

        let expanded = expand_block_list(&block_list, |_| vec![]);

        assert_eq!(expanded, block_list);
    }

    #[test]
    fn expand_block_list_deduplicates() {
        let mut block_list = HashSet::new();
        block_list.insert("did:dht:dave".to_owned());
        block_list.insert("did:dht:eve".to_owned());

        // Both dave and eve link to the same alias.
        let expanded = expand_block_list(&block_list, |did| {
            if did == "did:dht:dave" || did == "did:dht:eve" {
                vec!["did:dht:shared-alias".to_owned()]
            } else {
                vec![]
            }
        });

        assert!(expanded.contains("did:dht:dave"));
        assert!(expanded.contains("did:dht:eve"));
        assert!(expanded.contains("did:dht:shared-alias"));
        assert_eq!(expanded.len(), 3);
    }

    // -------------------------------------------------------------------
    // Deserialization size-limit tests (#347)
    // -------------------------------------------------------------------

    #[test]
    fn hpke_sealed_key_wrong_length_rejected_on_deser() {
        // hpke_sealed_key is [u8; 48] (RFC 9180 ct = 32-byte key + 16-byte
        // tag) — length is enforced at the type level by serde_hpke_sealed_48.
        // Verify deserialization rejects wrong sizes (#347).
        #[derive(serde::Serialize)]
        struct FakeResponse {
            sender_did: String,
            epoch: u64,
            #[serde(with = "serde_bytes")]
            hpke_sealed_key: Vec<u8>,
            #[serde(with = "serde_bytes")]
            ephemeral_pubkey: Vec<u8>,
            #[serde(with = "serde_bytes")]
            request_nonce: [u8; REQUEST_NONCE_SIZE],
        }

        let valid_enc = test_enc(6).as_bytes().to_vec();

        // 47 bytes — too short.
        let fake_short = FakeResponse {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            hpke_sealed_key: vec![0u8; 47],
            ephemeral_pubkey: valid_enc.clone(),
            request_nonce: [0u8; REQUEST_NONCE_SIZE],
        };
        let serialized = rmp_serde::to_vec_named(&fake_short).unwrap();
        let result = rmp_serde::from_slice::<SenderKeyResponse>(&serialized);
        assert!(result.is_err(), "should reject 47-byte sealed key");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("48-byte HPKE sealed key"),
            "error should mention 48-byte: {err}"
        );

        // 49 bytes — too long.
        let fake_long = FakeResponse {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            hpke_sealed_key: vec![0u8; 49],
            ephemeral_pubkey: valid_enc.clone(),
            request_nonce: [0u8; REQUEST_NONCE_SIZE],
        };
        let serialized_long = rmp_serde::to_vec_named(&fake_long).unwrap();
        let result_long = rmp_serde::from_slice::<SenderKeyResponse>(&serialized_long);
        assert!(result_long.is_err(), "should reject 49-byte sealed key");

        // PQ-007 criterion 3: `enc` is 1,665 bytes (§9.16.2 Seal step 3). A
        // 65-byte (P-256-sized), 1,664-byte or 1,666-byte `ephemeral_pubkey`,
        // or one whose P-384 part is off the curve, is refused; a valid `enc`
        // is accepted.
        let mut too_long = valid_enc.clone();
        too_long.push(0);
        let mut off_curve = valid_enc.clone();
        *off_curve.last_mut().unwrap() ^= 0x01;
        for (case, enc, ok) in [
            ("65 bytes", valid_enc[..65].to_vec(), false),
            ("1,664 bytes", valid_enc[..1664].to_vec(), false),
            ("1,666 bytes", too_long, false),
            ("off the curve", off_curve, false),
            ("valid enc", valid_enc.clone(), true),
        ] {
            let fake = FakeResponse {
                sender_did: "did:dht:alice".to_owned(),
                epoch: 1,
                hpke_sealed_key: vec![0u8; 48],
                ephemeral_pubkey: enc,
                request_nonce: [0u8; REQUEST_NONCE_SIZE],
            };
            let bytes = rmp_serde::to_vec_named(&fake).unwrap();
            let result = rmp_serde::from_slice::<SenderKeyResponse>(&bytes);
            assert_eq!(result.is_ok(), ok, "{case}");
            if let Err(e) = result {
                assert!(e.to_string().contains("1,665-byte"), "{case}: {e}");
            }
        }
    }

    #[test]
    fn oversized_signature_rejected_on_deser() {
        // A SenderKeyEpochAdvance with a 65-byte signature field must be
        // rejected during deserialization because serde_signature_64 enforces
        // exactly 64 bytes (#347).
        #[derive(serde::Serialize)]
        struct FakeAdvance {
            sender_did: String,
            epoch: u64,
            signer_key_ref: SigningKeyId,
            #[serde(with = "serde_bytes")]
            signature: Vec<u8>,
        }

        let fake = FakeAdvance {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            signer_key_ref: SigningKeyId::Active,
            signature: vec![0u8; 65],
        };

        let serialized = rmp_serde::to_vec_named(&fake).unwrap();
        let result = rmp_serde::from_slice::<SenderKeyEpochAdvance>(&serialized);
        assert!(result.is_err(), "should reject 65-byte signature");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("64-byte signature"),
            "error should mention 64-byte: {err}"
        );
    }

    // -------------------------------------------------------------------
    // MessagePack wire-format round-trip serde tests (#335)
    // -------------------------------------------------------------------

    #[test]
    fn sender_key_epoch_advance_msgpack_roundtrip() {
        let advance = SenderKeyEpochAdvance {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 42,
            signer_key_ref: SigningKeyId::Active,
            signature: [0xAB; 64],
        };
        let bytes = rmp_serde::to_vec_named(&advance).unwrap();
        let deserialized: SenderKeyEpochAdvance = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(deserialized.sender_did, advance.sender_did);
        assert_eq!(deserialized.epoch, advance.epoch);
        assert_eq!(deserialized.signer_key_ref, advance.signer_key_ref);
        assert_eq!(deserialized.signature, advance.signature);
    }

    #[test]
    fn sender_key_request_msgpack_roundtrip() {
        let request = SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 7,
            wrapping_pubkey: test_point(0x11),
            nonce: [0x22; REQUEST_NONCE_SIZE],
            timestamp: 1_700_000_000,
            signature: [0x33; 64],
        };
        let bytes = rmp_serde::to_vec_named(&request).unwrap();
        let deserialized: SenderKeyRequest = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(deserialized.requester_did, request.requester_did);
        assert_eq!(deserialized.sender_did, request.sender_did);
        assert_eq!(deserialized.epoch, request.epoch);
        assert_eq!(deserialized.wrapping_pubkey, request.wrapping_pubkey);
        assert_eq!(deserialized.nonce, request.nonce);
        assert_eq!(deserialized.timestamp, request.timestamp);
        assert_eq!(deserialized.signature, request.signature);
    }

    /// PQ-007 criterion 3: a request's `wrapping_pubkey` is 1,665 bytes. A
    /// 65-byte (P-256-sized), 1,664-byte or 1,666-byte key, or one whose
    /// P-384 point is off the curve, is refused on decode; a valid key is
    /// accepted.
    #[test]
    fn sender_key_request_refuses_a_wrapping_key_of_another_length() {
        #[derive(serde::Serialize)]
        struct FakeRequest {
            requester_did: String,
            sender_did: String,
            epoch: u64,
            #[serde(with = "serde_bytes")]
            wrapping_pubkey: Vec<u8>,
            #[serde(with = "serde_bytes")]
            nonce: [u8; REQUEST_NONCE_SIZE],
            timestamp: u64,
            #[serde(with = "serde_signature_64")]
            signature: [u8; 64],
        }
        let valid = test_point(0x11).as_bytes().to_vec();
        let mut too_long = valid.clone();
        too_long.push(0);
        let mut off_curve = valid.clone();
        *off_curve.last_mut().unwrap() ^= 0x01;
        for (case, key, ok) in [
            ("65 bytes", valid[..65].to_vec(), false),
            ("1,664 bytes", valid[..1664].to_vec(), false),
            ("1,666 bytes", too_long, false),
            ("off the curve", off_curve, false),
            ("valid key", valid.clone(), true),
        ] {
            let fake = FakeRequest {
                requester_did: "did:dht:bob".to_owned(),
                sender_did: "did:dht:alice".to_owned(),
                epoch: 7,
                wrapping_pubkey: key,
                nonce: [0x22; REQUEST_NONCE_SIZE],
                timestamp: 1_700_000_000,
                signature: [0x33; 64],
            };
            let bytes = rmp_serde::to_vec_named(&fake).unwrap();
            let result = rmp_serde::from_slice::<SenderKeyRequest>(&bytes);
            assert_eq!(result.is_ok(), ok, "{case}");
            if let Err(e) = result {
                assert!(e.to_string().contains("1,665-byte"), "{case}: {e}");
            }
        }
    }

    #[test]
    fn sender_key_response_msgpack_roundtrip() {
        let response = SenderKeyResponse {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 3,
            hpke_sealed_key: [0x44; 48],
            ephemeral_pubkey: test_enc(0x55),
            request_nonce: [0x66; REQUEST_NONCE_SIZE],
        };
        let bytes = rmp_serde::to_vec_named(&response).unwrap();
        let deserialized: SenderKeyResponse = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(deserialized.sender_did, response.sender_did);
        assert_eq!(deserialized.epoch, response.epoch);
        assert_eq!(deserialized.hpke_sealed_key, response.hpke_sealed_key);
        assert_eq!(deserialized.ephemeral_pubkey, response.ephemeral_pubkey);
        assert_eq!(deserialized.request_nonce, response.request_nonce);
    }

    #[test]
    fn block_notification_msgpack_roundtrip() {
        let notification = BlockNotification {
            notification_type: "block".to_owned(),
            blocker: "did:dht:alice".to_owned(),
            blocked: "did:dht:dave".to_owned(),
            signing_key_id: SigningKeyId::Active,
            timestamp: 1_700_000_000_000,
            signature: [0x77; 64],
        };
        let bytes = rmp_serde::to_vec_named(&notification).unwrap();
        let deserialized: BlockNotification = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(
            deserialized.notification_type,
            notification.notification_type
        );
        assert_eq!(deserialized.blocker, notification.blocker);
        assert_eq!(deserialized.blocked, notification.blocked);
        assert_eq!(deserialized.signing_key_id, notification.signing_key_id);
        assert_eq!(deserialized.timestamp, notification.timestamp);
        assert_eq!(deserialized.signature, notification.signature);
    }

    // -------------------------------------------------------------------
    // SenderKeyDistributionMessage transport envelope tests (#335)
    // -------------------------------------------------------------------

    #[test]
    fn distribution_message_epoch_advance_roundtrip() {
        let advance = SenderKeyEpochAdvance {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 5,
            signer_key_ref: SigningKeyId::Active,
            signature: [0xAA; 64],
        };
        let msg = SenderKeyDistributionMessage::EpochAdvance(advance);
        let bytes = msg.to_bytes().unwrap();
        let deserialized = SenderKeyDistributionMessage::from_bytes(&bytes).unwrap();
        match deserialized {
            SenderKeyDistributionMessage::EpochAdvance(a) => {
                assert_eq!(a.sender_did, "did:dht:alice");
                assert_eq!(a.epoch, 5);
            }
            other => panic!("expected EpochAdvance, got {other:?}"),
        }
    }

    #[test]
    fn distribution_message_key_request_roundtrip() {
        let request = SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            wrapping_pubkey: test_point(0xBB),
            nonce: [0xCC; REQUEST_NONCE_SIZE],
            timestamp: 1_700_000_000,
            signature: [0xDD; 64],
        };
        let msg = SenderKeyDistributionMessage::KeyRequest(request);
        let bytes = msg.to_bytes().unwrap();
        let deserialized = SenderKeyDistributionMessage::from_bytes(&bytes).unwrap();
        match deserialized {
            SenderKeyDistributionMessage::KeyRequest(r) => {
                assert_eq!(r.requester_did, "did:dht:bob");
                assert_eq!(r.sender_did, "did:dht:alice");
                assert_eq!(r.epoch, 1);
            }
            other => panic!("expected KeyRequest, got {other:?}"),
        }
    }

    #[test]
    fn distribution_message_key_response_roundtrip() {
        let response = SenderKeyResponse {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 2,
            hpke_sealed_key: [0xEE; 48],
            ephemeral_pubkey: test_enc(0xFF),
            request_nonce: [0x11; REQUEST_NONCE_SIZE],
        };
        let msg = SenderKeyDistributionMessage::KeyResponse(response);
        let bytes = msg.to_bytes().unwrap();
        let deserialized = SenderKeyDistributionMessage::from_bytes(&bytes).unwrap();
        match deserialized {
            SenderKeyDistributionMessage::KeyResponse(r) => {
                assert_eq!(r.sender_did, "did:dht:alice");
                assert_eq!(r.epoch, 2);
                assert_eq!(r.hpke_sealed_key, [0xEE; 48]);
            }
            other => panic!("expected KeyResponse, got {other:?}"),
        }
    }

    #[test]
    fn distribution_message_block_notification_roundtrip() {
        let notification = BlockNotification {
            notification_type: "block".to_owned(),
            blocker: "did:dht:alice".to_owned(),
            blocked: "did:dht:dave".to_owned(),
            signing_key_id: SigningKeyId::Active,
            timestamp: 1_700_000_000_000,
            signature: [0x99; 64],
        };
        let msg = SenderKeyDistributionMessage::BlockNotification(notification);
        let bytes = msg.to_bytes().unwrap();
        let deserialized = SenderKeyDistributionMessage::from_bytes(&bytes).unwrap();
        match deserialized {
            SenderKeyDistributionMessage::BlockNotification(n) => {
                assert_eq!(n.blocker, "did:dht:alice");
                assert_eq!(n.blocked, "did:dht:dave");
            }
            other => panic!("expected BlockNotification, got {other:?}"),
        }
    }

    #[test]
    fn distribution_message_discriminator_preserved_in_wire_format() {
        // Verify that the msg_type tag is correctly set for each variant.
        let advance = SenderKeyDistributionMessage::EpochAdvance(SenderKeyEpochAdvance {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            signer_key_ref: SigningKeyId::Active,
            signature: [0u8; 64],
        });
        let request = SenderKeyDistributionMessage::KeyRequest(SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            wrapping_pubkey: test_point(0),
            nonce: [0; REQUEST_NONCE_SIZE],
            timestamp: 0,
            signature: [0u8; 64],
        });
        let response = SenderKeyDistributionMessage::KeyResponse(SenderKeyResponse {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 1,
            hpke_sealed_key: [0; 48],
            ephemeral_pubkey: test_enc(0),
            request_nonce: [0; REQUEST_NONCE_SIZE],
        });
        let block = SenderKeyDistributionMessage::BlockNotification(BlockNotification {
            notification_type: "block".to_owned(),
            blocker: "did:dht:alice".to_owned(),
            blocked: "did:dht:dave".to_owned(),
            signing_key_id: SigningKeyId::Active,
            timestamp: 0,
            signature: [0u8; 64],
        });

        // All four variants should serialize and deserialize back to the same
        // variant (discriminator is preserved in wire format).
        for (msg, expected_variant) in [
            (&advance, "EpochAdvance"),
            (&request, "KeyRequest"),
            (&response, "KeyResponse"),
            (&block, "BlockNotification"),
        ] {
            let bytes = msg.to_bytes().unwrap();
            let restored = SenderKeyDistributionMessage::from_bytes(&bytes).unwrap();
            let variant = format!("{restored:?}");
            assert!(
                variant.starts_with(expected_variant),
                "expected {expected_variant} variant, got: {variant}"
            );
        }
    }

    #[test]
    fn sender_key_hpke_info_prefix_is_scp_sender_key_v1() {
        // The HPKE info domain-separation label (§9.16.2) is "scp-sender-key-v1".
        assert_eq!(HPKE_INFO_PREFIX, b"scp-sender-key-v1");
    }

    // -------------------------------------------------------------------
    // Forward compatibility: unknown fields ignored (§13.5.1, #593)
    // -------------------------------------------------------------------

    #[test]
    fn sender_key_epoch_advance_ignores_unknown_fields() {
        let advance = SenderKeyEpochAdvance {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 42,
            signer_key_ref: SigningKeyId::Active,
            signature: [0xAB; 64],
        };
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::to_value(&advance).unwrap()).unwrap();
        map.insert("future_field".into(), "v2-data".into());
        let result =
            serde_json::from_value::<SenderKeyEpochAdvance>(serde_json::Value::Object(map));
        assert!(
            result.is_ok(),
            "wire-format types must ignore unknown fields per §13.5.1: {:?}",
            result.unwrap_err()
        );
        let decoded = result.unwrap();
        assert_eq!(decoded.sender_did, "did:dht:alice");
        assert_eq!(decoded.epoch, 42);
    }

    #[test]
    fn sender_key_request_ignores_unknown_fields() {
        let request = SenderKeyRequest {
            requester_did: "did:dht:bob".to_owned(),
            sender_did: "did:dht:alice".to_owned(),
            epoch: 7,
            wrapping_pubkey: test_point(0x11),
            nonce: [0x22; REQUEST_NONCE_SIZE],
            timestamp: 1_700_000_000,
            signature: [0x33; 64],
        };
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::to_value(&request).unwrap()).unwrap();
        map.insert("future_field".into(), 42.into());
        let result = serde_json::from_value::<SenderKeyRequest>(serde_json::Value::Object(map));
        assert!(
            result.is_ok(),
            "wire-format types must ignore unknown fields per §13.5.1: {:?}",
            result.unwrap_err()
        );
        let decoded = result.unwrap();
        assert_eq!(decoded.requester_did, "did:dht:bob");
        assert_eq!(decoded.epoch, 7);
    }

    #[test]
    fn sender_key_response_ignores_unknown_fields() {
        let response = SenderKeyResponse {
            sender_did: "did:dht:alice".to_owned(),
            epoch: 3,
            hpke_sealed_key: [0x44; 48],
            ephemeral_pubkey: test_enc(0x55),
            request_nonce: [0x66; REQUEST_NONCE_SIZE],
        };
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::to_value(&response).unwrap()).unwrap();
        map.insert("future_field".into(), serde_json::json!({"nested": true}));
        let result = serde_json::from_value::<SenderKeyResponse>(serde_json::Value::Object(map));
        assert!(
            result.is_ok(),
            "wire-format types must ignore unknown fields per §13.5.1: {:?}",
            result.unwrap_err()
        );
        let decoded = result.unwrap();
        assert_eq!(decoded.sender_did, "did:dht:alice");
        assert_eq!(decoded.epoch, 3);
    }

    #[test]
    fn block_notification_ignores_unknown_fields() {
        let notification = BlockNotification {
            notification_type: "block".to_owned(),
            blocker: "did:dht:alice".to_owned(),
            blocked: "did:dht:dave".to_owned(),
            signing_key_id: SigningKeyId::Active,
            timestamp: 1_700_000_000_000,
            signature: [0x77; 64],
        };
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::to_value(&notification).unwrap()).unwrap();
        map.insert("future_field".into(), "v2-data".into());
        let result = serde_json::from_value::<BlockNotification>(serde_json::Value::Object(map));
        assert!(
            result.is_ok(),
            "wire-format types must ignore unknown fields per §13.5.1: {:?}",
            result.unwrap_err()
        );
        let decoded = result.unwrap();
        assert_eq!(decoded.blocker, "did:dht:alice");
        assert_eq!(decoded.blocked, "did:dht:dave");
    }

    // -------------------------------------------------------------------
    // Pre-deserialization size limit tests for SenderKeyDistributionMessage
    // -------------------------------------------------------------------

    #[test]
    fn sender_key_distribution_message_from_bytes_rejects_oversize() {
        let oversized = vec![0u8; MAX_SENDER_KEY_MESSAGE_SIZE + 1];
        let result = SenderKeyDistributionMessage::from_bytes(&oversized);
        assert!(
            matches!(
                result,
                Err(SenderKeyError::MessageTooLarge { size, max })
                    if size == MAX_SENDER_KEY_MESSAGE_SIZE + 1 && max == MAX_SENDER_KEY_MESSAGE_SIZE
            ),
            "expected MessageTooLarge, got: {result:?}"
        );
    }

    #[test]
    fn sender_key_distribution_message_from_bytes_accepts_at_max_size() {
        // A buffer exactly at the limit is accepted by the size gate; invalid
        // MessagePack yields SerializationFailed, not MessageTooLarge.
        let at_limit = vec![0xFFu8; MAX_SENDER_KEY_MESSAGE_SIZE];
        let result = SenderKeyDistributionMessage::from_bytes(&at_limit);
        assert!(
            matches!(result, Err(SenderKeyError::SerializationFailed(_))),
            "expected SerializationFailed at limit (not MessageTooLarge), got: {result:?}"
        );
    }
}
