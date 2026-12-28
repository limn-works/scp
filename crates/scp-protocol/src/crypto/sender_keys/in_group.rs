//! The sender-key protocol's direct-route signatures under the tree-key arm
//! (`09-security-model.md` §9.7.1, "Sent directly"; §9.16 steps 1 and 3,
//! and the block notification's step 6).
//!
//! For `"SCP-EPOCH-ADVANCE-V1:"`, `"SCP-KEY-REQUEST-V1:"` and
//! `"SCP-BLOCK-NOTIFICATION-V1:"`: the §9.5.2 preimage a sender signs whole
//! (§9.5: no SHA-256 step), over the receiver's `context_id`, and the
//! verifier that reads the leaf map entry of the MLS sender leaf. The
//! verifiers take the map and the message, and nothing else: they resolve
//! no fragment and read no key-event log
//! (`context/tree_key/tests/structural.rs` pins it).
//!
//! The verifiers read the composite forms [`CompositeEpochAdvance`],
//! [`CompositeKeyRequest`] and [`CompositeBlockNotification`]. Each sits
//! beside the production wire type, whose Ed25519 signature
//! `key_protocol_verify` checks, and no production path sends or reads it.

use scp_did::SigningKeyId;

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, verify_in_group};
use crate::crypto::canonical::{CanonicalField, SignedPreimage};
use crate::crypto::sender_keys::SenderKeyError;
use crate::crypto::sender_keys::key_protocol_verify::REQUEST_NONCE_SIZE;
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::ScpSignature;

/// An epoch advance signed by a composite key.
///
/// It holds the fields of
/// [`crate::crypto::sender_keys::SenderKeyEpochAdvance`], with the
/// signature of `signer_key_ref` over the whole [`epoch_advance_digest`]
/// preimage (§9.5.2), checked by [`verify_epoch_advance_in_group`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompositeEpochAdvance {
    /// The DID of the sender who rotated their key.
    pub sender_did: String,
    /// The new epoch number for this sender's key.
    pub epoch: u64,
    /// The DID verification method that produced the signature.
    pub signer_key_ref: SigningKeyId,
    /// The 4,732-byte composite signature (§9.5).
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
}

/// A sender-key request signed by a composite key.
///
/// It holds the fields of
/// [`crate::crypto::sender_keys::SenderKeyRequest`], with the requester's
/// `#active` signature over the whole seven-field [`key_request_digest`]
/// preimage (§9.5.2), checked by [`verify_key_request_in_group`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompositeKeyRequest {
    /// The DID of the member requesting the key.
    pub requester_did: String,
    /// The DID of the sender whose key is being requested.
    pub sender_did: String,
    /// The epoch number being requested.
    pub epoch: u64,
    /// The fresh 1,665-byte MLKEM1024-P384 wrapping key (§9.16.2).
    #[serde(with = "crate::crypto::hpke::mlkem1024p384::serde_public_key")]
    pub wrapping_pubkey: MlKem1024P384PublicKey,
    /// The 16-byte replay nonce.
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; REQUEST_NONCE_SIZE],
    /// Unix timestamp in seconds when the request was created.
    pub timestamp: u64,
    /// The 4,732-byte composite signature (§9.5).
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
}

/// A block notification signed by a composite key.
///
/// It holds the fields of
/// [`crate::crypto::sender_keys::BlockNotification`], with the signature of
/// `signing_key_id` over the whole [`block_notification_digest`] preimage
/// (§9.5.2), checked by [`verify_block_notification_in_group`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompositeBlockNotification {
    /// The type discriminator for deserialization.
    #[serde(rename = "type")]
    pub notification_type: String,
    /// The DID of the member who initiated the block.
    pub blocker: String,
    /// The DID of the member being blocked.
    pub blocked: String,
    /// The DID verification method that produced the signature.
    pub signing_key_id: SigningKeyId,
    /// Unix timestamp in milliseconds when the block was issued.
    pub timestamp: u64,
    /// The 4,732-byte composite signature (§9.5).
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
}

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
    /// The fresh 1,665-byte MLKEM1024-P384 wrapping key, field 5.
    pub wrapping_pubkey: &'a MlKem1024P384PublicKey,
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

/// The `"SCP-EPOCH-ADVANCE-V1:"` preimage of an epoch advance (§9.5.2):
/// `context_id`, `sender_did`, the literal `"key_epoch"`, `epoch`,
/// `signer_key_ref`. The sender's key signs it whole.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when a field exceeds the canonical
/// preimage's length-prefix ceiling.
pub fn epoch_advance_digest(
    preimage: &EpochAdvancePreimage<'_>,
) -> Result<SignedPreimage, SenderKeyError> {
    SignedPreimage::canonical(
        "SCP-EPOCH-ADVANCE-V1:",
        &[
            CanonicalField::VarBytes(preimage.context_id.as_bytes()),
            CanonicalField::VarBytes(preimage.sender_did.as_bytes()),
            CanonicalField::RawBytes(b"key_epoch"),
            CanonicalField::U64(preimage.epoch),
            CanonicalField::VarBytes(preimage.signer_key_ref.as_bytes()),
        ],
    )
    .map_err(|e| SenderKeyError::VerificationFailed(e.to_string()))
}

/// The `"SCP-KEY-REQUEST-V1:"` preimage of a sender-key request over the
/// seven fields of §9.5.2, `context_id` first. The requester's `#active` key
/// signs it whole.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when a field exceeds the canonical
/// preimage's length-prefix ceiling.
pub fn key_request_digest(
    preimage: &KeyRequestPreimage<'_>,
) -> Result<SignedPreimage, SenderKeyError> {
    SignedPreimage::canonical(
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

/// The `"SCP-BLOCK-NOTIFICATION-V1:"` preimage of a block notification
/// (§9.5.2): `context_id`, `blocker`, `blocked`, `signing_key_id`,
/// `timestamp`. The blocker's key signs it whole.
///
/// # Errors
///
/// [`SenderKeyError::VerificationFailed`] when a field exceeds the canonical
/// preimage's length-prefix ceiling.
pub fn block_notification_digest(
    preimage: &BlockNotificationPreimage<'_>,
) -> Result<SignedPreimage, SenderKeyError> {
    SignedPreimage::canonical(
        "SCP-BLOCK-NOTIFICATION-V1:",
        &[
            CanonicalField::VarBytes(preimage.context_id.as_bytes()),
            CanonicalField::VarBytes(preimage.blocker.as_bytes()),
            CanonicalField::VarBytes(preimage.blocked.as_bytes()),
            CanonicalField::VarBytes(preimage.signing_key_id.as_bytes()),
            CanonicalField::U64(preimage.timestamp),
        ],
    )
    .map_err(|e| SenderKeyError::VerificationFailed(e.to_string()))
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
    advance: &CompositeEpochAdvance,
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
        &digest,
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
    request: &CompositeKeyRequest,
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
        &digest,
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
    notification: &CompositeBlockNotification,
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
        &digest,
        &notification.signature,
    )
}

#[cfg(test)]
pub mod tests;
