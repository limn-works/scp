//! P-256 signers of the sender-key protocol's direct-route messages
//! (`09-security-model.md` §9.7.1, "Sent directly"; §9.16).
//!
//! Each signer builds the message's §9.5.2 preimage digest over the sending
//! context's `context_id`, signs it under the sender's P-256 `#active` key
//! through the command's [`CommandSigner`] within the custody budget, and
//! returns the signed message. The receiver verifies it with the matching
//! `scp_protocol::crypto::sender_keys::in_group` verifier against the leaf
//! map entry of the MLS sender leaf. The tree-key arm accepts only
//! `#active` (§9.7.1, check 6), so each signer names `#active` and takes no
//! role.

use scp_did::SigningKeyId;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::hpke::p256::P256Point;
use scp_protocol::crypto::sender_keys::in_group::{
    BlockNotificationPreimage, EpochAdvancePreimage, KeyRequestPreimage, block_notification_digest,
    epoch_advance_digest, key_request_digest,
};
use scp_protocol::crypto::sender_keys::key_protocol_verify::{
    BlockNotification, REQUEST_NONCE_SIZE, SenderKeyEpochAdvance, SenderKeyRequest,
};

use crate::context::actor::signer::CommandSigner;

/// The wire `type` of a block notification (§9.16, block notification).
const BLOCK_NOTIFICATION_TYPE: &str = "block";

/// The fields of an epoch advance a sender signs (§9.5.2).
#[derive(Debug, Clone, Copy)]
pub struct EpochAdvanceFields<'a> {
    /// The sending context.
    pub context_id: &'a str,
    /// The sender's identifier.
    pub sender_did: &'a str,
    /// The new sender-key epoch.
    pub epoch: u64,
}

/// The fields of a sender-key request a requester signs (§9.5.2).
#[derive(Debug, Clone, Copy)]
pub struct KeyRequestFields<'a> {
    /// The sending context.
    pub context_id: &'a str,
    /// The requester's identifier.
    pub requester_did: &'a str,
    /// The identifier whose key is requested.
    pub sender_did: &'a str,
    /// The requested sender-key epoch.
    pub epoch: u64,
    /// The fresh DHKEM(P-256) wrapping key custody generated.
    pub wrapping_pubkey: &'a P256Point,
    /// The replay nonce.
    pub nonce: &'a [u8; REQUEST_NONCE_SIZE],
    /// The request's Unix timestamp in seconds.
    pub timestamp: u64,
}

/// The fields of a block notification a blocker signs (§9.5.2).
#[derive(Debug, Clone, Copy)]
pub struct BlockNotificationFields<'a> {
    /// The sending context.
    pub context_id: &'a str,
    /// The blocking member's identifier.
    pub blocker: &'a str,
    /// The blocked member's identifier.
    pub blocked: &'a str,
    /// The notification's Unix timestamp in milliseconds.
    pub timestamp: u64,
}

/// Signs an epoch advance under the sender's P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_epoch_advance_p256(
    fields: &EpochAdvanceFields<'_>,
    signer: &CommandSigner,
) -> Result<SenderKeyEpochAdvance, ContextError> {
    let digest = epoch_advance_digest(&EpochAdvancePreimage {
        context_id: fields.context_id,
        sender_did: fields.sender_did,
        epoch: fields.epoch,
        signer_key_ref: SigningKeyId::Active,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded_p256(&digest).await?;
    Ok(SenderKeyEpochAdvance {
        sender_did: fields.sender_did.to_owned(),
        epoch: fields.epoch,
        signer_key_ref: SigningKeyId::Active,
        signature,
    })
}

/// Signs a sender-key request under the requester's P-256 `#active` key,
/// over the seven-field preimage whose first field is `context_id`.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_key_request_p256(
    fields: &KeyRequestFields<'_>,
    signer: &CommandSigner,
) -> Result<SenderKeyRequest, ContextError> {
    let digest = key_request_digest(&KeyRequestPreimage {
        context_id: fields.context_id,
        requester_did: fields.requester_did,
        sender_did: fields.sender_did,
        epoch: fields.epoch,
        wrapping_pubkey: fields.wrapping_pubkey,
        nonce: fields.nonce,
        timestamp: fields.timestamp,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded_p256(&digest).await?;
    Ok(SenderKeyRequest {
        requester_did: fields.requester_did.to_owned(),
        sender_did: fields.sender_did.to_owned(),
        epoch: fields.epoch,
        wrapping_pubkey: *fields.wrapping_pubkey,
        nonce: *fields.nonce,
        timestamp: fields.timestamp,
        signature,
    })
}

/// Signs a block notification under the blocker's P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_block_notification_p256(
    fields: &BlockNotificationFields<'_>,
    signer: &CommandSigner,
) -> Result<BlockNotification, ContextError> {
    let digest = block_notification_digest(&BlockNotificationPreimage {
        context_id: fields.context_id,
        blocker: fields.blocker,
        blocked: fields.blocked,
        signing_key_id: SigningKeyId::Active,
        timestamp: fields.timestamp,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded_p256(&digest).await?;
    Ok(BlockNotification {
        notification_type: BLOCK_NOTIFICATION_TYPE.to_owned(),
        blocker: fields.blocker.to_owned(),
        blocked: fields.blocked.to_owned(),
        signing_key_id: SigningKeyId::Active,
        timestamp: fields.timestamp,
        signature,
    })
}

#[cfg(test)]
mod tests;
