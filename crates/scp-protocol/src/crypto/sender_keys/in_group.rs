//! The sender-key protocol's direct-route signatures under the tree-key arm
//! (`09-security-model.md` §9.7.1, "Sent directly"; §9.16 steps 1 and 3,
//! and the block notification's step 6).
//!
//! For `"SCP-EPOCH-ADVANCE-V1:"`, `"SCP-KEY-REQUEST-V1:"` and
//! `"SCP-BLOCK-NOTIFICATION-V1:"`: the P-256 digest a sender signs, built
//! from the §9.5.2 preimage over the receiver's `context_id`, and the
//! verifier that reads the leaf map entry of the MLS sender leaf. The
//! verifiers take the map and the message, and nothing else: they resolve
//! no fragment and read no key-event log
//! (`context/tree_key/tests/structural.rs` pins it).

use scp_did::SigningKeyId;

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, verify_in_group};
use crate::crypto::canonical::{CanonicalField, PreimageDigest};
use crate::crypto::hpke::p256::P256Point;
use crate::crypto::sender_keys::SenderKeyError;
use crate::crypto::sender_keys::key_protocol_verify::{
    BlockNotification, REQUEST_NONCE_SIZE, SenderKeyEpochAdvance, SenderKeyRequest,
    compute_block_notification_hash, compute_epoch_advance_hash,
};

/// The fields of the `SenderKeyEpochAdvance` preimage (§9.5.2).
#[derive(Debug, Clone, Copy)]
pub struct EpochAdvancePreimage<'a> {
    /// The receiver's context, field 1.
    pub context_id: &'a str,
    /// The sender's identifier, field 2.
    pub sender_did: &'a str,
    /// The new sender-key epoch, field 4.
    pub epoch: u64,
    /// The signing role, field 5.
    pub signer_key_ref: SigningKeyId,
}

/// The fields of the `SenderKeyRequest` preimage (§9.5.2), whose field 1 is
/// `context_id`.
#[derive(Debug, Clone, Copy)]
pub struct KeyRequestPreimage<'a> {
    /// The receiver's context, field 1.
    pub context_id: &'a str,
    /// The requester's identifier, field 2.
    pub requester_did: &'a str,
    /// The identifier whose key is requested, field 3.
    pub sender_did: &'a str,
    /// The requested sender-key epoch, field 4.
    pub epoch: u64,
    /// The fresh DHKEM(P-256) wrapping key, field 5.
    pub wrapping_pubkey: &'a P256Point,
    /// The replay nonce, field 6.
    pub nonce: &'a [u8; REQUEST_NONCE_SIZE],
    /// The request's Unix timestamp in seconds, field 7.
    pub timestamp: u64,
}

/// The fields of the `BlockNotification` preimage (§9.5.2).
#[derive(Debug, Clone, Copy)]
pub struct BlockNotificationPreimage<'a> {
    /// The receiver's context, field 1.
    pub context_id: &'a str,
    /// The blocking member's identifier, field 2.
    pub blocker: &'a str,
    /// The blocked member's identifier, field 3.
    pub blocked: &'a str,
    /// The signing role, field 4.
    pub signing_key_id: SigningKeyId,
    /// The notification's Unix timestamp in milliseconds, field 5.
    pub timestamp: u64,
}

/// The digest of a 32-byte canonical hash the existing preimage function
/// returned as a vector.
fn digest_of(hash: &[u8]) -> Result<PreimageDigest, SenderKeyError> {
    let hash: [u8; 32] = hash.try_into().map_err(|_| {
        SenderKeyError::VerificationFailed(
            ["canonical hash of ", &hash.len().to_string(), " bytes"].concat(),
        )
    })?;
    Ok(PreimageDigest::from_canonical_hash(hash))
}

/// The canonical hash of an epoch advance (§9.5.2,
/// `"SCP-EPOCH-ADVANCE-V1:"`): the digest a P-256 sender signs.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when a field exceeds the canonical
/// hash's length-prefix ceiling.
pub fn epoch_advance_digest(
    preimage: &EpochAdvancePreimage<'_>,
) -> Result<PreimageDigest, SenderKeyError> {
    digest_of(&compute_epoch_advance_hash(
        preimage.context_id,
        preimage.sender_did,
        preimage.epoch,
        preimage.signer_key_ref,
    )?)
}

/// The canonical hash of a sender-key request over the seven fields of
/// §9.5.2, `context_id` first (`"SCP-KEY-REQUEST-V1:"`): the digest a P-256
/// requester signs.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when a field exceeds the canonical
/// hash's length-prefix ceiling.
pub fn key_request_digest(
    preimage: &KeyRequestPreimage<'_>,
) -> Result<PreimageDigest, SenderKeyError> {
    PreimageDigest::canonical(
        "SCP-KEY-REQUEST-V1:",
        &[
            CanonicalField::VarBytes(preimage.context_id.as_bytes()),
            CanonicalField::VarBytes(preimage.requester_did.as_bytes()),
            CanonicalField::VarBytes(preimage.sender_did.as_bytes()),
            CanonicalField::U64(preimage.epoch),
            CanonicalField::VarBytes(preimage.wrapping_pubkey.as_bytes()),
            CanonicalField::RawBytes(preimage.nonce),
            CanonicalField::U64(preimage.timestamp),
        ],
    )
    .map_err(|e| SenderKeyError::VerificationFailed(e.to_string()))
}

/// The canonical hash of a block notification (§9.5.2,
/// `"SCP-BLOCK-NOTIFICATION-V1:"`): the digest a P-256 blocker signs.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when a field exceeds the canonical
/// hash's length-prefix ceiling.
pub fn block_notification_digest(
    preimage: &BlockNotificationPreimage<'_>,
) -> Result<PreimageDigest, SenderKeyError> {
    digest_of(&compute_block_notification_hash(
        preimage.context_id,
        preimage.blocker,
        preimage.blocked,
        preimage.signing_key_id,
        preimage.timestamp,
    )?)
}

/// Verifies an epoch advance under the tree-key arm (§9.7.1; §9.16 step 1).
///
/// `at` names the epoch whose secrets decrypted the carrying MLS message and
/// the MLS sender's leaf; `context_id` is the receiver's context. The
/// signer is `advance.sender_did` under `advance.signer_key_ref`.
///
/// # Errors
///
/// [`TreeKeyError::PreimageUnencodable`] when the preimage cannot be built,
/// and every error of [`verify_in_group`].
pub fn verify_epoch_advance_in_group(
    advance: &SenderKeyEpochAdvance,
    maps: &LeafMaps,
    at: HeldRef,
    context_id: &str,
) -> Result<(), TreeKeyError> {
    let digest = epoch_advance_digest(&EpochAdvancePreimage {
        context_id,
        sender_did: &advance.sender_did,
        epoch: advance.epoch,
        signer_key_ref: advance.signer_key_ref,
    })
    .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_in_group(
        maps,
        at,
        &advance.sender_did,
        advance.signer_key_ref,
        digest.as_bytes(),
        &advance.signature,
    )
}

/// Verifies a sender-key request under the tree-key arm (§9.7.1; §9.16
/// step 3).
///
/// The signer is `request.requester_did`. The request carries no
/// `signing_key_id`, so the signature is checked as `#active`, the only
/// role the arm accepts.
///
/// # Errors
///
/// [`TreeKeyError::PreimageUnencodable`] when the preimage cannot be built,
/// and every error of [`verify_in_group`].
pub fn verify_key_request_in_group(
    request: &SenderKeyRequest,
    maps: &LeafMaps,
    at: HeldRef,
    context_id: &str,
) -> Result<(), TreeKeyError> {
    let digest = key_request_digest(&KeyRequestPreimage {
        context_id,
        requester_did: &request.requester_did,
        sender_did: &request.sender_did,
        epoch: request.epoch,
        wrapping_pubkey: &request.wrapping_pubkey,
        nonce: &request.nonce,
        timestamp: request.timestamp,
    })
    .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_in_group(
        maps,
        at,
        &request.requester_did,
        SigningKeyId::Active,
        digest.as_bytes(),
        &request.signature,
    )
}

/// Verifies a block notification under the tree-key arm on the blocker's
/// sending leaf (§9.7.1; §9.16, block notification step 6).
///
/// The signer is `notification.blocker` under `notification.signing_key_id`.
///
/// # Errors
///
/// [`TreeKeyError::PreimageUnencodable`] when the preimage cannot be built,
/// and every error of [`verify_in_group`].
pub fn verify_block_notification_in_group(
    notification: &BlockNotification,
    maps: &LeafMaps,
    at: HeldRef,
    context_id: &str,
) -> Result<(), TreeKeyError> {
    let digest = block_notification_digest(&BlockNotificationPreimage {
        context_id,
        blocker: &notification.blocker,
        blocked: &notification.blocked,
        signing_key_id: notification.signing_key_id,
        timestamp: notification.timestamp,
    })
    .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_in_group(
        maps,
        at,
        &notification.blocker,
        notification.signing_key_id,
        digest.as_bytes(),
        &notification.signature,
    )
}

#[cfg(test)]
pub(crate) mod tests;
