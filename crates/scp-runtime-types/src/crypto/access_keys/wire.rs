//! Wire types and HPKE distribution protocol for access keys.
//!
//! Access keys are distributed via the same pull-based RFC 9180 HPKE protocol
//! as sender keys (§9.16.2), but with a distinct domain separator
//! (`"scp-access-key-v1"`) to prevent cross-protocol key confusion. Sealing
//! and opening run under the one HPKE suite of `09-security-model.md` §9.5,
//! MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM, in Base mode, through
//! [`scp_protocol::crypto::hpke::mlkem1024p384`]; the requester opens through
//! [`KeyCustody::decapsulate`] (ADR-073 decision 7).
//!
//! Protocol flow:
//! 1. New member sends [`AccessKeyRequest`] with a fresh 1,665-byte
//!    MLKEM1024-P384 wrapping public key, signature, nonce, and timestamp
//!    for replay protection.
//! 2. Key holder verifies the request and HPKE-seals the access key.
//! 3. Key holder responds with [`AccessKeyResponse`] containing the sealed
//!    ciphertext (`ct`) and the 1,665-byte encapsulated key (`enc`).
//! 4. Requester opens via [`open_access_key_response`].
//!
//! The request's composite form, signed whole under the requester's
//! `#active` composite key (§9.5), is
//! [`super::wire_composite::CompositeAccessKeyRequest`].
//!
//! See ADR-038 §2 and spec §9.17.1.

use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use scp_clock::Clock;
use scp_crypto::mlkem1024p384::{MlKem1024P384Enc, MlKem1024P384PublicKey};
use scp_platform::traits::{KeyCustody, KeyHandle, KeyType};

use scp_did::{DID, SigningKeyId};
use scp_protocol::context::governance::KeyResolver;
use scp_protocol::crypto::access_keys::{AccessKey, AccessKeyError};
use scp_protocol::crypto::canonical::SignedPreimage;
use scp_protocol::crypto::hpke::mlkem1024p384::{self as hpke, serde_enc, serde_public_key};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Size of the cryptographic nonce in access key requests (bytes).
pub(crate) const ACCESS_KEY_NONCE_SIZE: usize = 16;

/// HKDF info prefix for access key HPKE encryption.
///
/// The full info string is:
/// `"scp-access-key-v1" || BE32(len(context_id)) || context_id || BE32(len(member_did)) || member_did || epoch_bytes`
///
/// Variable-length fields (`context_id`, `member_did`) are preceded by 4-byte
/// big-endian length prefixes to prevent concatenation ambiguity. The epoch
/// is fixed-width (8 bytes BE) and needs no prefix.
///
/// This MUST be distinct from the sender key HPKE info (`"scp-sender-key-v1"`)
/// to prevent cross-protocol key confusion per spec §9.17.1.
const HPKE_INFO_PREFIX: &[u8] = b"scp-access-key-v1";

/// Maximum age (seconds) for an access key request. Requests older than
/// this are rejected. Set to 300s (5 minutes) to accommodate network
/// latency and clock skew for past timestamps.
pub(crate) const REQUEST_MAX_AGE_SECS: u64 = 300;

/// Maximum future tolerance (seconds) for access key request timestamps.
/// Requests timestamped further in the future than this are rejected.
/// Tighter than the past window because future timestamps indicate clock
/// manipulation rather than legitimate network delay.
const REQUEST_MAX_FUTURE_SECS: u64 = 30;

/// The sealed access key: the 32-byte key and the 16-byte AEAD tag.
const SEALED_KEY_LEN: usize = 32 + hpke::TAG_LEN;

// ---------------------------------------------------------------------------
// Wire types
// ---------------------------------------------------------------------------

/// Request for a member's access key.
///
/// Sent to the key holder (context creator or `AddMember` executor).
/// The requester includes a fresh MLKEM1024-P384 wrapping public key so the
/// responder can HPKE-encrypt the access key material.
///
/// Contains a timestamp and cryptographic nonce for replay protection.
/// The responder rejects requests older than 300 seconds or more than 30
/// seconds in the future, and deduplicates by nonce within the window.
///
/// Signature payload: `SHA-256("SCP-ACCESS-KEY-REQUEST-V1:" || BE32(len(context_id)) || context_id || BE32(len(requester_did)) || requester_did || timestamp_BE || wrapping_pubkey || nonce)`,
/// the §9.5.2 `AccessKeyRequest` field table.
///
/// See spec §9.17.1 and §9.5.2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessKeyRequest {
    /// The DID of the member requesting the access key.
    pub requester_did: String,
    /// The context the access key belongs to.
    pub context_id: String,
    /// Fresh 1,665-byte MLKEM1024-P384 public key for HPKE wrapping,
    /// validated (§9.5) when the request is decoded, so no hash or seal reads
    /// an unvalidated key.
    #[serde(with = "serde_public_key")]
    pub wrapping_pubkey: MlKem1024P384PublicKey,
    /// Cryptographic nonce for replay protection (16 bytes, CSPRNG).
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; ACCESS_KEY_NONCE_SIZE],
    /// Unix timestamp in seconds when the request was created.
    pub timestamp: u64,
    /// Ed25519 signature over the request payload.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Response containing HPKE-encrypted access key material.
///
/// Sent back to the requester. The access key is sealed with RFC 9180 HPKE
/// Base mode (MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM, §9.5) under the
/// `"scp-access-key-v1"` domain separator. The AEAD nonce is internal per
/// RFC 9180 — there is no external nonce on the wire.
///
/// See spec §9.17.1 and ADR-038 §2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessKeyResponse {
    /// The context the access key belongs to.
    pub context_id: String,
    /// The DID of the member who owns this access key.
    pub member_did: String,
    /// The epoch of the distributed access key.
    pub epoch: u64,
    /// HPKE ciphertext (`ct = ciphertext || tag`, exactly 48 bytes: a 32-byte
    /// access key plus the 16-byte AES-256-GCM tag). Fixed-size so deserialize
    /// cannot allocate an arbitrarily large buffer from malicious input.
    #[serde(with = "scp_protocol::serde_util::serde_hpke_sealed_48")]
    pub hpke_sealed_key: [u8; SEALED_KEY_LEN],
    /// HPKE encapsulated key (`enc`, 1,665 bytes), validated (§9.5) when the
    /// response is decoded, before any decapsulation on open.
    #[serde(with = "serde_enc")]
    pub ephemeral_pubkey: MlKem1024P384Enc,
}

/// Result of [`request_access_key`], containing the serialized request
/// message and the MLKEM1024-P384 wrapping key handle for later HPKE
/// decryption.
#[derive(Debug)]
pub struct AccessKeyRequestResult {
    /// The serialized [`AccessKeyRequest`] message to send.
    pub request_message: Vec<u8>,
    /// The [`KeyType::HpkeMlKem1024P384`] key handle used for HPKE wrapping.
    /// The caller retains this to decrypt the eventual [`AccessKeyResponse`].
    pub wrapping_key_handle: KeyHandle,
}

// ---------------------------------------------------------------------------
// Request construction (requester side)
// ---------------------------------------------------------------------------

/// Constructs a signed [`AccessKeyRequest`] with a fresh MLKEM1024-P384
/// wrapping keypair and serializes it for transmission.
///
/// The requester signs the request with their signing key (Active or Agent).
/// The wrapping key handle is returned so the caller can later decrypt
/// the [`AccessKeyResponse`] via [`open_access_key_response`].
///
/// # Errors
///
/// Returns [`AccessKeyError::Custody`] if key generation, the public-key
/// lookup or signing fails in custody.
/// Returns [`AccessKeyError::MalformedWrappingPublicKey`] if custody returns a
/// wrapping public key that fails §9.5 validation.
/// Returns [`AccessKeyError::SerializationFailed`] if serialization fails.
pub async fn request_access_key(
    key_custody: &impl KeyCustody,
    signing_key: &KeyHandle,
    requester_did: &str,
    context_id: &str,
    clock: &dyn Clock,
) -> Result<AccessKeyRequestResult, AccessKeyError> {
    // Generate a fresh MLKEM1024-P384 wrapping keypair inside custody.
    let wrapping_key_handle = key_custody
        .generate_keypair(KeyType::HpkeMlKem1024P384)
        .await
        .map_err(|e| AccessKeyError::Custody(e.into()))?;

    let wrapping_pubkey = key_custody
        .public_key(&wrapping_key_handle)
        .await
        .map_err(|e| AccessKeyError::Custody(e.into()))?;
    let wrapping_pubkey = MlKem1024P384PublicKey::from_bytes(wrapping_pubkey.as_bytes())
        .map_err(|e| AccessKeyError::MalformedWrappingPublicKey(e.to_string()))?;

    let timestamp = clock.now_secs();

    // Generate cryptographic nonce for replay protection.
    let mut nonce = [0u8; ACCESS_KEY_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);

    // Sign the request payload.
    let hash = compute_request_hash(
        context_id,
        requester_did,
        timestamp,
        &wrapping_pubkey,
        &nonce,
    )?;

    let signature = key_custody
        .sign(signing_key, &hash)
        .await
        .map_err(|e| AccessKeyError::Custody(e.into()))?;

    let request = AccessKeyRequest {
        requester_did: requester_did.to_owned(),
        context_id: context_id.to_owned(),
        wrapping_pubkey,
        nonce,
        timestamp,
        signature: signature.into_bytes(),
    };

    let message = serde_json::to_vec(&request)
        .map_err(|e| AccessKeyError::SerializationFailed(e.to_string()))?;

    Ok(AccessKeyRequestResult {
        request_message: message,
        wrapping_key_handle,
    })
}

// ---------------------------------------------------------------------------
// Request verification and handling (responder side)
// ---------------------------------------------------------------------------

/// Verifies the Ed25519 signature on an [`AccessKeyRequest`].
///
/// # Errors
///
/// Returns [`AccessKeyError::VerificationFailed`] if the signing public key or
/// signature bytes are malformed. Returns `Ok(false)` if the signature is
/// well-formed but invalid.
pub fn verify_access_key_request(
    request: &AccessKeyRequest,
    requester_public_key: &[u8],
) -> Result<bool, AccessKeyError> {
    let hash = compute_request_hash(
        &request.context_id,
        &request.requester_did,
        request.timestamp,
        &request.wrapping_pubkey,
        &request.nonce,
    )?;
    verify_ed25519_signature(requester_public_key, &hash, &request.signature)
}

/// Validates that a request timestamp is within the freshness window.
///
/// Requests older than `REQUEST_MAX_AGE_SECS` (300s) or more than
/// `REQUEST_MAX_FUTURE_SECS` (30s) in the future are rejected to prevent
/// replay attacks and clock manipulation per spec §9.17.1. The Ed25519
/// [`AccessKeyRequest`] and its composite form share the window.
///
/// # Errors
///
/// Returns [`AccessKeyError::StaleRequest`] if the request timestamp
/// is outside the freshness window.
pub const fn validate_request_freshness(
    request: &AccessKeyRequest,
    now_secs: u64,
) -> Result<(), AccessKeyError> {
    validate_timestamp_freshness(request.timestamp, now_secs)
}

/// The window of [`validate_request_freshness`] over a bare `timestamp`.
///
/// # Errors
///
/// As [`validate_request_freshness`].
pub(crate) const fn validate_timestamp_freshness(
    timestamp: u64,
    now_secs: u64,
) -> Result<(), AccessKeyError> {
    // Reject far-future timestamps (clock skew / manipulation).
    if timestamp > now_secs.saturating_add(REQUEST_MAX_FUTURE_SECS) {
        return Err(AccessKeyError::StaleRequest);
    }
    let age = now_secs.saturating_sub(timestamp);
    if age > REQUEST_MAX_AGE_SECS {
        return Err(AccessKeyError::StaleRequest);
    }
    Ok(())
}

/// Handles an incoming [`AccessKeyRequest`] and seals the access key to it.
///
/// It binds the request to the context this holder serves, verifies the
/// signature against the requester's `#active` key as `key_resolver` resolves
/// it, checks freshness, checks nonce replay, and HPKE-encrypts the access key
/// to the requester's wrapping public key.
///
/// The holder resolves the verification key itself, so a request is accepted
/// only when its signature verifies under the key bound to the DID it claims
/// (spec 09 §9.17.1).
///
/// Returns the serialized [`AccessKeyResponse`] on success.
///
/// # HPKE Assembly
///
/// RFC 9180 Base mode under the §9.5 suite: MLKEM1024-P384 `Encap` to the
/// requester's wrapping key, HKDF-SHA384 with info =
/// `"scp-access-key-v1" || BE32(len(context_id)) || context_id || BE32(len(member_did)) || member_did || epoch_bytes`,
/// and AES-256-GCM over the access key bytes. The response carries `enc`.
///
/// # Errors
///
/// Returns [`AccessKeyError::ContextMismatch`] if the request names a context
/// other than `expected_context_id`.
/// Returns [`AccessKeyError::VerificationFailed`] if the requester DID does
/// not resolve to an `#active` key, or the request signature is invalid or
/// malformed.
/// Returns [`AccessKeyError::StaleRequest`] if the request is too old or
/// too far in the future.
/// Returns [`AccessKeyError::ReplayedNonce`] if the request nonce has been
/// seen before within the expiry window.
/// Returns other variants for HPKE failures.
pub fn handle_access_key_request(
    request: &AccessKeyRequest,
    expected_context_id: &str,
    key_resolver: &KeyResolver,
    access_key: &AccessKey,
    now_secs: u64,
    nonce_dedup: &mut scp_protocol::crypto::sender_keys::NonceDedup,
) -> Result<Vec<u8>, AccessKeyError> {
    // Bind the request to the context this holder serves before any other
    // check, so a request for another context never reaches the seal.
    if request.context_id != expected_context_id {
        return Err(AccessKeyError::ContextMismatch {
            expected: expected_context_id.to_owned(),
            actual: request.context_id.clone(),
        });
    }

    // Resolve the claimed requester's `#active` key; an unresolvable DID
    // fails closed.
    let requester_did = DID(request.requester_did.clone());
    let requester_key = key_resolver(&requester_did, SigningKeyId::Active).ok_or_else(|| {
        AccessKeyError::VerificationFailed(format!(
            "no #active key resolves for requester {}",
            request.requester_did
        ))
    })?;

    // Verify the request signature.
    let valid = verify_access_key_request(request, requester_key.as_bytes())?;
    if !valid {
        return Err(AccessKeyError::VerificationFailed(
            "access key request signature verification failed".to_owned(),
        ));
    }

    // Check freshness (replay protection).
    validate_request_freshness(request, now_secs)?;

    // Nonce replay protection: reject requests with previously-seen nonces.
    if nonce_dedup.is_replayed(&request.nonce, now_secs) {
        return Err(AccessKeyError::ReplayedNonce);
    }

    // HPKE seal with access-key-specific info string and AAD binding
    // (RFC 9180 Base mode via the shared hpke core).
    let info = build_hpke_info(
        access_key.context_id(),
        access_key.member_did(),
        access_key.epoch(),
    );
    let aad = build_hpke_aad(
        access_key.context_id(),
        access_key.member_did(),
        access_key.epoch(),
    );
    let (enc, sealed_vec) =
        hpke::seal(&request.wrapping_pubkey, &info, &aad, access_key.as_bytes())
            .map_err(|e| AccessKeyError::HpkeEncryptionFailed(e.to_string()))?;

    // Convert to fixed-size array. The HPKE seal always returns exactly 48
    // bytes (ciphertext 32 + AES-256-GCM tag 16) for a 32-byte access key;
    // the AEAD nonce is internal per RFC 9180.
    let sealed: [u8; SEALED_KEY_LEN] = sealed_vec.try_into().map_err(|v: Vec<u8>| {
        AccessKeyError::HpkeEncryptionFailed(format!(
            "HPKE seal produced {} bytes, expected {SEALED_KEY_LEN}",
            v.len()
        ))
    })?;

    let response = AccessKeyResponse {
        context_id: access_key.context_id().to_owned(),
        member_did: access_key.member_did().to_owned(),
        epoch: access_key.epoch(),
        hpke_sealed_key: sealed,
        ephemeral_pubkey: enc,
    };

    // Record the nonce only after the request has been fully validated and
    // the response constructed. This prevents the nonce dedup cache from
    // being poisoned by requests that fail for other reasons.
    nonce_dedup.record(request.nonce, now_secs);

    serde_json::to_vec(&response).map_err(|e| AccessKeyError::SerializationFailed(e.to_string()))
}

// ---------------------------------------------------------------------------
// Response handling (requester side)
// ---------------------------------------------------------------------------

/// Opens an [`AccessKeyResponse`] using the requester's wrapping key handle
/// inside the [`KeyCustody`] boundary (RFC 9180 HPKE Base mode, §9.17.1).
///
/// Custody decapsulates `enc` (ADR-073 decision 7), so the wrapping private
/// key never leaves the boundary; the key schedule and the AEAD open then
/// complete in software via
/// [`scp_protocol::crypto::hpke::mlkem1024p384::custody::open_with_shared_secret`].
///
/// # Errors
///
/// Returns [`AccessKeyError::HpkeDecryptionFailed`] if HPKE open fails
/// (wrong key/`info`/`aad`, tampered `enc`/`ct`) or the recovered plaintext
/// is not exactly 32 bytes. The response's `enc` was validated (§9.5) when it
/// was decoded.
/// Returns [`AccessKeyError::Custody`] if custody no longer holds the
/// wrapping key or refuses `enc`.
pub async fn open_access_key_response(
    key_custody: &impl KeyCustody,
    wrapping_key_handle: &KeyHandle,
    response: &AccessKeyResponse,
) -> Result<AccessKey, AccessKeyError> {
    let shared = key_custody
        .decapsulate(wrapping_key_handle, response.ephemeral_pubkey.as_bytes())
        .await
        .map_err(|e| AccessKeyError::Custody(e.into()))?;

    // Build context-bound info and AAD (§9.17.1).
    let info = build_hpke_info(&response.context_id, &response.member_did, response.epoch);
    let aad = build_hpke_aad(&response.context_id, &response.member_did, response.epoch);

    let plaintext =
        hpke::custody::open_with_shared_secret(&shared, &info, &aad, &response.hpke_sealed_key)
            .map_err(|e| AccessKeyError::HpkeDecryptionFailed(e.to_string()))?;

    let key_bytes: Zeroizing<[u8; 32]> =
        Zeroizing::new(plaintext.as_slice().try_into().map_err(|_| {
            AccessKeyError::HpkeDecryptionFailed(format!(
                "decrypted key must be 32 bytes, got {}",
                plaintext.len()
            ))
        })?);

    Ok(AccessKey::from_parts(
        *key_bytes,
        response.context_id.clone(),
        response.member_did.clone(),
        response.epoch,
    ))
}

// ---------------------------------------------------------------------------
// HPKE helpers (access-key-specific domain separator)
// ---------------------------------------------------------------------------

/// Builds the HPKE info string for access key distribution.
///
/// Format: `"scp-access-key-v1" || BE32(len(context_id)) || context_id || BE32(len(member_did)) || member_did || epoch_bytes`
/// (§25.12 Vector 25).
///
/// Variable-length fields are preceded by 4-byte big-endian length prefixes
/// to prevent concatenation ambiguity. The epoch is fixed-width (8 bytes BE)
/// and needs no prefix.
///
/// This MUST be distinct from sender key HPKE info to prevent
/// cross-protocol key confusion per spec §9.17.1.
fn build_hpke_info(context_id: &str, member_did: &str, epoch: u64) -> Vec<u8> {
    let mut info = Vec::with_capacity(
        HPKE_INFO_PREFIX.len() + 4 + context_id.len() + 4 + member_did.len() + 8,
    );
    info.extend_from_slice(HPKE_INFO_PREFIX);
    append_len_prefixed(&mut info, context_id.as_bytes());
    append_len_prefixed(&mut info, member_did.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    info
}

/// Builds Additional Authenticated Data (AAD) for access key HPKE
/// AES-256-GCM operations.
///
/// Format: length-prefixed binary —
/// `[4-byte context_id len (BE)][context_id bytes][4-byte member_did len (BE)][member_did bytes][8-byte epoch (BE)]`.
///
/// This matches the sender key HPKE AAD pattern in `key_protocol.rs`
/// for consistent AAD construction across key distribution protocols.
fn build_hpke_aad(context_id: &str, member_did: &str, epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + context_id.len() + 4 + member_did.len() + 8);
    append_len_prefixed(&mut aad, context_id.as_bytes());
    append_len_prefixed(&mut aad, member_did.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

/// Appends `bytes` behind its 4-byte big-endian length. An identifier or
/// context id longer than `u32::MAX` bytes saturates its prefix, which no
/// identifier reaches.
fn append_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// Hash / signature helpers
// ---------------------------------------------------------------------------

/// The `"SCP-ACCESS-KEY-REQUEST-V1:"` preimage of the request fields, the
/// §9.5.2 `AccessKeyRequest` field table in its order:
/// `"SCP-ACCESS-KEY-REQUEST-V1:" || BE32(len(context_id)) || context_id || BE32(len(requester_did)) || requester_did || timestamp_BE || wrapping_pubkey || nonce`
///
/// `wrapping_pubkey` (1,665 bytes, a validated MLKEM1024-P384 key) and the
/// nonce (`ACCESS_KEY_NONCE_SIZE` = 16 bytes) are fixed-width and carry no
/// length prefix; their types make that width a compile-time fact.
///
/// The composite request signs these bytes whole (§9.5); the Ed25519 path
/// signs and verifies their SHA-256, [`compute_request_hash`].
pub(crate) fn request_preimage(
    context_id: &str,
    requester_did: &str,
    timestamp: u64,
    wrapping_pubkey: &MlKem1024P384PublicKey,
    nonce: &[u8; ACCESS_KEY_NONCE_SIZE],
) -> Result<SignedPreimage, AccessKeyError> {
    use scp_protocol::crypto::family_digests::{AccessKeyRequestFields, access_key_request_digest};

    access_key_request_digest(&AccessKeyRequestFields {
        context_id,
        requester_did,
        timestamp,
        wrapping_pubkey,
        nonce,
    })
    .map_err(|e| AccessKeyError::VerificationFailed(format!("canonical hash failed: {e}")))
}

/// Computes the canonical hash for an `AccessKeyRequest`: the SHA-256 of
/// [`request_preimage`], the digest the Ed25519 path signs and verifies.
pub(crate) fn compute_request_hash(
    context_id: &str,
    requester_did: &str,
    timestamp: u64,
    wrapping_pubkey: &MlKem1024P384PublicKey,
    nonce: &[u8; ACCESS_KEY_NONCE_SIZE],
) -> Result<[u8; 32], AccessKeyError> {
    Ok(request_preimage(context_id, requester_did, timestamp, wrapping_pubkey, nonce)?.digest())
}

/// Verifies an Ed25519 signature, delegating to the canonical
/// [`scp_crypto::verify_ed25519_signature`].
///
/// Returns `Ok(true)` if the signature is valid, `Ok(false)` if it is
/// well-formed but invalid, or `Err` if the inputs are malformed.
fn verify_ed25519_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, AccessKeyError> {
    match scp_crypto::verify_ed25519_signature(public_key, message, signature) {
        Ok(()) => Ok(true),
        Err(reason) => {
            if reason.starts_with("signature verification failed") {
                Ok(false)
            } else {
                Err(AccessKeyError::VerificationFailed(reason))
            }
        }
    }
}

#[cfg(test)]
mod tests;
