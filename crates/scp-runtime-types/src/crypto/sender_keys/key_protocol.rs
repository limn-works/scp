//! Async signing operations for the sender key distribution protocol.
//!
//! This module contains the **async** operations that depend on
//! [`KeyCustody`] for signing and decapsulation. Pure synchronous
//! verification, wire types, HPKE helpers, and constants live in
//! [`scp_protocol::crypto::sender_keys::key_protocol_verify`] and are
//! re-exported here for backward compatibility.
//!
//! Every seal runs under MLKEM1024-P384 in Base mode and opens through
//! [`KeyCustody::decapsulate`] (`09-security-model.md` §9.5, §9.16.2;
//! ADR-073 decisions 3 and 7).
//!
//! See ADR-007 in `.docs/adrs/phase-1.md` for the full protocol design
//! and §5.14.8 for broadcast-mode blocking specifics.

pub use scp_protocol::crypto::sender_keys::key_protocol_verify::*;

use std::collections::HashSet;
use std::hash::BuildHasher;

use rand::RngCore;
use rand::rngs::OsRng;

use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};

use scp_crypto::mlkem1024p384::{KemSharedSecret, MlKem1024P384PublicKey};
use scp_did::SigningKeyId;
use scp_protocol::crypto::hpke::mlkem1024p384 as hpke;
use scp_protocol::crypto::sender_keys::{SenderKey, SenderKeyError, generate_sender_key};

/// The sealed sender key: the 32-byte key and the 16-byte AEAD tag.
const SEALED_KEY_LEN: usize = 32 + hpke::TAG_LEN;

// ---------------------------------------------------------------------------
// SenderKeyRequestResult — holds KeyHandle from scp-platform
// ---------------------------------------------------------------------------

/// Result of [`request_sender_key`], containing the serialized request
/// message and the MLKEM1024-P384 wrapping key handle for later HPKE
/// decryption.
#[derive(Debug)]
pub struct SenderKeyRequestResult {
    /// The serialized [`SenderKeyRequest`] message to send.
    pub request_message: Vec<u8>,
    /// The [`KeyType::HpkeMlKem1024P384`] key handle used for HPKE wrapping. The caller
    /// retains this to decrypt the eventual [`SenderKeyResponse`].
    pub wrapping_key_handle: KeyHandle,
}

// ---------------------------------------------------------------------------
// Epoch advance — signing
// ---------------------------------------------------------------------------

/// Constructs a signed [`SenderKeyEpochAdvance`] and serializes it for
/// transmission as an MLS application message.
///
/// The sender signs `SHA-256(context_id || sender_did || "key_epoch" || epoch_BE || signer_key_ref)`
/// with their signing key (Active or Agent, as specified by `signer_key_ref`).
///
/// # Errors
///
/// Returns [`SenderKeyError::Custody`] if custody signing fails, and
/// [`SenderKeyError::SigningFailed`] if the signature is not 64 bytes.
/// Returns [`SenderKeyError::SerializationFailed`] if serialization fails.
pub async fn publish_sender_key_epoch_advance(
    key_custody: &impl KeyCustody,
    signing_key: &KeyHandle,
    context_id: &str,
    sender_did: &str,
    epoch: u64,
    signer_key_ref: SigningKeyId,
) -> Result<Vec<u8>, SenderKeyError> {
    let hash = compute_epoch_advance_hash(context_id, sender_did, epoch, signer_key_ref)?;

    let signature = key_custody
        .sign(signing_key, &hash)
        .await
        .map_err(|e| SenderKeyError::Custody(e.into()))?;

    let sig_bytes: [u8; 64] = signature
        .into_bytes()
        .try_into()
        .map_err(|_| SenderKeyError::SigningFailed("Ed25519 signature must be 64 bytes".into()))?;

    let advance = SenderKeyEpochAdvance {
        sender_did: sender_did.to_owned(),
        epoch,
        signer_key_ref,
        signature: sig_bytes,
    };

    rmp_serde::to_vec_named(&advance)
        .map_err(|e| SenderKeyError::SerializationFailed(e.to_string()))
}

// ---------------------------------------------------------------------------
// Sender key request — signing
// ---------------------------------------------------------------------------

/// Constructs a signed [`SenderKeyRequest`] with a fresh MLKEM1024-P384
/// wrapping key and serializes it for transmission.
///
/// The requester signs the request with their Active Signing Key. The
/// wrapping key handle is returned so the caller can later decrypt the
/// [`SenderKeyResponse`] via [`open_sender_key_response`].
///
/// # Errors
///
/// Returns [`SenderKeyError::Custody`] if key generation, the public-key
/// lookup or signing fails in custody.
/// Returns [`SenderKeyError::MalformedWrappingPublicKey`] if custody returns a
/// wrapping public key that fails §9.5 validation as a 1,665-byte
/// MLKEM1024-P384 public key.
/// Returns [`SenderKeyError::SerializationFailed`] if serialization fails.
pub async fn request_sender_key(
    key_custody: &impl KeyCustody,
    signing_key: &KeyHandle,
    requester_did: &str,
    sender_did: &str,
    epoch: u64,
    clock: &dyn scp_clock::Clock,
) -> Result<SenderKeyRequestResult, SenderKeyError> {
    // Generate a fresh MLKEM1024-P384 wrapping key inside custody.
    let wrapping_key_handle = key_custody
        .generate_keypair(KeyType::HpkeMlKem1024P384)
        .await
        .map_err(|e| SenderKeyError::Custody(e.into()))?;

    let wrapping_pubkey = key_custody
        .public_key(&wrapping_key_handle)
        .await
        .map_err(|e| SenderKeyError::Custody(e.into()))?;
    // Validate before signing, so the request never commits to a malformed key.
    let wrap_point = MlKem1024P384PublicKey::from_bytes(wrapping_pubkey.as_bytes())
        .map_err(|e| SenderKeyError::MalformedWrappingPublicKey(e.to_string()))?;

    // Generate cryptographic nonce and timestamp for replay protection.
    let mut nonce = [0u8; REQUEST_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    let timestamp = clock.now_secs();

    // Sign the request (including nonce and timestamp).
    let hash = compute_request_hash(
        requester_did,
        sender_did,
        &wrap_point,
        &nonce,
        RequestHashInput {
            epoch,
            requested_at: timestamp,
        },
    )?;

    let signature = key_custody
        .sign(signing_key, &hash)
        .await
        .map_err(|e| SenderKeyError::Custody(e.into()))?;

    let sig_bytes: [u8; 64] = signature
        .into_bytes()
        .try_into()
        .map_err(|_| SenderKeyError::SigningFailed("Ed25519 signature must be 64 bytes".into()))?;

    let request = SenderKeyRequest {
        requester_did: requester_did.to_owned(),
        sender_did: sender_did.to_owned(),
        epoch,
        wrapping_pubkey: wrap_point,
        nonce,
        timestamp,
        signature: sig_bytes,
    };

    let message = rmp_serde::to_vec_named(&request)
        .map_err(|e| SenderKeyError::SerializationFailed(e.to_string()))?;

    Ok(SenderKeyRequestResult {
        request_message: message,
        wrapping_key_handle,
    })
}

// ---------------------------------------------------------------------------
// Handle sender key request (responder side) — async
// ---------------------------------------------------------------------------

/// Handles an incoming [`SenderKeyRequest`].
///
/// Verifies the signature, validates timestamp freshness, checks nonce
/// replay, verifies membership and the block list, and HPKE-encrypts
/// the sender key to the requester's wrapping public key.
///
/// Returns `None` if the requester is blocked (no response, the requester
/// cannot obtain the key). Returns `Some(serialized_response)` otherwise.
///
/// # Replay Protection
///
/// Two layers of replay defense:
///
/// 1. **Timestamp freshness** — rejects requests with timestamps outside
///    `REQUEST_FRESHNESS_SECS` (past or future), preventing replay of old
///    requests and guarding against clock-skew manipulation.
/// 2. **Nonce dedup** — rejects requests whose nonce has been seen within
///    `NONCE_EXPIRY_SECS`, preventing replay of recently-valid requests.
///    After processing, the nonce is recorded in the dedup cache.
///
/// # Sybil Resistance (BLACK-006, §9.16.6)
///
/// When `context_members` is `Some`, the requester's DID must be in the
/// membership set or the request is rejected with
/// [`SenderKeyError::NotContextMember`]. This is the primary mechanical
/// defense against Sybil block bypass: a Sybil DID that has not been
/// admitted to the context through normal admission controls cannot obtain
/// sender keys, even though it is not on the block list.
///
/// In **Encrypted** contexts, MLS group membership already gates who can
/// see application messages, so `context_members` is a defense-in-depth
/// redundancy. In **Broadcast** contexts, where key requests travel as
/// relay messages outside MLS, `context_members` is the primary gate.
///
/// Callers SHOULD always provide `context_members`. Passing `None` is
/// permitted for backward compatibility but disables the membership check.
///
/// # HPKE Assembly
///
/// Seals via RFC 9180 HPKE Base mode (§9.16.2) through the shared
/// `scp_protocol::crypto::hpke::mlkem1024p384` suite: an MLKEM1024-P384
/// Encap to the requester's wrapping key, `KeySchedule_base` derives the
/// AEAD key/nonce, and a single seq-0 `Seal` produces the 48-byte
/// ciphertext. The `ephemeral_pubkey` (the 1,665-byte HPKE `enc`) is
/// returned in the response; there is no external nonce.
///
/// # Errors
///
/// Returns [`SenderKeyError::StaleSenderKeyRequest`] if the request
/// timestamp is outside the freshness window.
/// Returns [`SenderKeyError::ReplayedRequest`] if the request nonce has
/// already been seen within the dedup window.
/// Returns [`SenderKeyError::NotContextMember`] if `context_members` is
/// provided and the requester is not a member.
/// Returns [`SenderKeyError::VerificationFailed`] if the request signature
/// is invalid or malformed. Returns other variants for HPKE failures.
#[allow(clippy::unused_async)] // API contract: callers expect async; may need await in future
pub async fn handle_sender_key_request<S: BuildHasher + Sync>(
    request: &SenderKeyRequest,
    requester_public_key: &[u8],
    params: &HandleRequestParams<'_, S>,
    nonce_dedup: &mut NonceDedup,
) -> Result<Option<Vec<u8>>, SenderKeyError> {
    // Verify the request signature.
    let valid = verify_sender_key_request(request, requester_public_key)?;
    if !valid {
        return Err(SenderKeyError::VerificationFailed(
            "sender key request signature verification failed".to_owned(),
        ));
    }

    // Timestamp freshness: reject requests outside the freshness window.
    validate_sender_key_request_freshness(request, params.now_secs)?;

    // Nonce replay protection: reject requests with previously-seen nonces.
    if nonce_dedup.is_replayed(&request.nonce, params.now_secs) {
        return Err(SenderKeyError::ReplayedRequest);
    }

    // Membership gate (BLACK-006, §9.16.6): reject requests from DIDs
    // that are not context members. This prevents Sybil identities —
    // which bypass per-DID block lists by definition — from obtaining
    // sender keys. The Sybil DID must first pass the context's admission
    // controls (MLS membership, UCAN gating, earned capacity thresholds)
    // before it can even request a key.
    if let Some(members) = params.context_members
        && !members.contains(&request.requester_did)
    {
        return Err(SenderKeyError::NotContextMember {
            did: request.requester_did.clone(),
        });
    }

    // Check block list: if requester is blocked, return None (no response).
    if params.block_list.contains(&request.requester_did) {
        return Ok(None);
    }

    // Decoding validated the 1,665-byte wrapping key (§9.5).
    // HPKE seal: encrypt the sender key to the requester's wrapping key.
    // Context binding (§9.16.2): info and AAD include context_id, sender_did, epoch.
    let (sealed_vec, ephemeral_pub) = hpke_seal_sender_key(
        params.sender_key.as_bytes(),
        &request.wrapping_pubkey,
        params.context_id,
        params.sender_did,
        params.epoch,
    )?;

    // Convert to fixed-size array. The HPKE seal always returns exactly 48
    // bytes (ciphertext 32 + AES-256-GCM tag 16) for a 32-byte plaintext;
    // the AEAD nonce is internal per RFC 9180.
    let sealed: [u8; SEALED_KEY_LEN] = sealed_vec.try_into().map_err(|v: Vec<u8>| {
        SenderKeyError::HpkeEncryptionFailed(format!(
            "HPKE seal produced {} bytes, expected {SEALED_KEY_LEN}",
            v.len()
        ))
    })?;

    let response = SenderKeyResponse {
        sender_did: params.sender_did.to_owned(),
        epoch: params.epoch,
        hpke_sealed_key: sealed,
        ephemeral_pubkey: ephemeral_pub,
        request_nonce: request.nonce,
    };

    let message = rmp_serde::to_vec_named(&response)
        .map_err(|e| SenderKeyError::SerializationFailed(e.to_string()))?;

    // Record nonce only after successful processing to prevent the dedup
    // cache from being poisoned by requests that fail for other reasons
    // (e.g., the requester is blocked or not a member).
    nonce_dedup.record(request.nonce, params.now_secs);

    Ok(Some(message))
}

// ---------------------------------------------------------------------------
// Open sender key response (requester side) — async custody variant
// ---------------------------------------------------------------------------

/// Checks that a [`SenderKeyResponse`] names `mls_sender`, the member the
/// MLS layer authenticated as the message's sender.
///
/// The response's `sender_did` is bound into the HPKE `info` and `aad`, so an
/// open under the wrong sender fails anyway; this check rejects it from the
/// public field alone, before any custody call. Every receive path runs it
/// first: [`open_sender_key_response`] and the runtime's
/// `NodeMlsFactory::open_incoming_sender_key`.
///
/// # Errors
///
/// [`SenderKeyError::SenderMismatch`] if `response.sender_did` is not
/// `mls_sender`.
pub fn check_response_sender(
    mls_sender: &str,
    response: &SenderKeyResponse,
) -> Result<(), SenderKeyError> {
    if response.sender_did == mls_sender {
        Ok(())
    } else {
        Err(SenderKeyError::SenderMismatch {
            claimed: response.sender_did.clone(),
            mls_sender: mls_sender.to_owned(),
        })
    }
}

/// Opens `response` with the wrapping key `wrapping_key_handle` names.
///
/// It first checks the response's sender against `mls_sender`. Custody then
/// decapsulates the response's `enc` (ADR-073 decision 7), and the HPKE key
/// schedule opens the sealed key.
///
/// # Errors
///
/// [`SenderKeyError::SenderMismatch`]; [`SenderKeyError::Custody`] when
/// custody no longer holds the key or refuses `enc`; the errors of
/// [`open_sender_key_response_with_shared_secret`].
pub async fn open_sender_key_response(
    key_custody: &impl KeyCustody,
    wrapping_key_handle: &KeyHandle,
    context_id: &str,
    mls_sender: &str,
    response: &SenderKeyResponse,
) -> Result<SenderKey, SenderKeyError> {
    check_response_sender(mls_sender, response)?;

    let shared = key_custody
        .decapsulate(wrapping_key_handle, response.ephemeral_pubkey.as_bytes())
        .await
        .map_err(|e| SenderKeyError::Custody(e.into()))?;

    open_sender_key_response_with_shared_secret(&shared, context_id, response)
}

/// Opens `response` from the KEM shared secret a custody decapsulation of
/// its `enc` returned.
///
/// # Errors
///
/// [`SenderKeyError::HpkeDecryptionFailed`] when the AEAD tag does not verify
/// (a secret from another key or `enc`, another context, sender or epoch, a
/// tampered ciphertext) or the plaintext is not 32 bytes.
pub fn open_sender_key_response_with_shared_secret(
    shared: &KemSharedSecret,
    context_id: &str,
    response: &SenderKeyResponse,
) -> Result<SenderKey, SenderKeyError> {
    hpke_open_sender_key(
        &response.hpke_sealed_key,
        shared,
        context_id,
        &response.sender_did,
        response.epoch,
    )
}

// ---------------------------------------------------------------------------
// Block notification — signing
// ---------------------------------------------------------------------------

/// Constructs a signed [`BlockNotification`] and serializes it for
/// transmission as an MLS application message.
///
/// Signature payload:
/// `SHA-256(context_id || "block" || blocker_did || blocked_did || signing_key_id || timestamp_BE)`.
///
/// # Errors
///
/// Returns [`SenderKeyError::Custody`] if custody signing fails, and
/// [`SenderKeyError::SigningFailed`] if the signature is not 64 bytes.
/// Returns [`SenderKeyError::SerializationFailed`] if serialization fails.
#[allow(clippy::similar_names)] // blocker_did/blocked_did are domain terms
pub async fn send_block_notification(
    key_custody: &impl KeyCustody,
    signing_key: &KeyHandle,
    context_id: &str,
    blocker_did: &str,
    blocked_did: &str,
    signing_key_id: SigningKeyId,
    clock: &dyn scp_clock::Clock,
) -> Result<Vec<u8>, SenderKeyError> {
    let timestamp = clock.now_millis();

    let hash = compute_block_notification_hash(
        context_id,
        blocker_did,
        blocked_did,
        signing_key_id,
        timestamp,
    )?;

    let signature = key_custody
        .sign(signing_key, &hash)
        .await
        .map_err(|e| SenderKeyError::Custody(e.into()))?;

    let sig_bytes: [u8; 64] = signature
        .into_bytes()
        .try_into()
        .map_err(|_| SenderKeyError::SigningFailed("Ed25519 signature must be 64 bytes".into()))?;

    let notification = BlockNotification {
        notification_type: "block".to_owned(),
        blocker: blocker_did.to_owned(),
        blocked: blocked_did.to_owned(),
        signing_key_id,
        timestamp,
        signature: sig_bytes,
    };

    rmp_serde::to_vec_named(&notification)
        .map_err(|e| SenderKeyError::SerializationFailed(e.to_string()))
}

// ---------------------------------------------------------------------------
// Rotate sender key for block — async
// ---------------------------------------------------------------------------

/// Generates a new sender key, increments the epoch, publishes a
/// [`SenderKeyEpochAdvance`], and adds the blocked DID to the block list.
///
/// Non-blocked members observe the epoch advance, send a
/// [`SenderKeyRequest`], and receive the new key via
/// [`handle_sender_key_request`] which checks the block list. The blocked
/// party can send a request but receives no response.
///
/// # Errors
///
/// Returns [`SenderKeyError::EpochOverflow`] if the epoch counter is at
/// `u64::MAX` and cannot be incremented.
/// Returns [`SenderKeyError::Custody`] if custody signing of the epoch advance
/// fails.
/// Returns [`SenderKeyError::SerializationFailed`] if serialization fails.
pub async fn rotate_sender_key_for_block<S: BuildHasher + Send + Sync>(
    key_custody: &impl KeyCustody,
    signing_key: &KeyHandle,
    params: &RotateForBlockParams<'_>,
    block_list: &mut HashSet<String, S>,
) -> Result<RotateForBlockResult, SenderKeyError> {
    // Generate new sender key.
    let new_key = generate_sender_key();
    let new_epoch = params
        .current_epoch
        .checked_add(1)
        .ok_or(SenderKeyError::EpochOverflow)?;

    // Add blocked DID to block list.
    block_list.insert(params.blocked_did.to_owned());

    // Publish epoch advance notification.
    let epoch_advance_message = publish_sender_key_epoch_advance(
        key_custody,
        signing_key,
        params.context_id,
        params.sender_did,
        new_epoch,
        params.signer_key_ref,
    )
    .await?;

    Ok(RotateForBlockResult {
        new_key,
        new_epoch,
        epoch_advance_message,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::items_after_statements
)]
mod tests;
