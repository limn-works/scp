//! Composite signers of the sender-key protocol's direct-route messages
//! (`09-security-model.md` §9.7.1, "Sent directly"; §9.16).
//!
//! Each signer builds the message's §9.5.2 preimage over the sending
//! context's `context_id`, signs the whole preimage under the sender's
//! composite `#active` key and `SCP-ACTIVE-SIGNATURE-V1` (§9.5) through the
//! command's [`CompositeCommandSigner`] within the custody budget, and
//! returns the signed composite form. The composite forms sit beside the
//! production wire types, which `key_protocol` signs with Ed25519; no
//! production path calls these signers. The receiver verifies it with the matching
//! `scp_protocol::crypto::sender_keys::in_group` verifier against the leaf
//! map entry of the MLS sender leaf. The tree-key arm accepts only
//! `#active` (§9.7.1, check 6), so each signer names `#active` and takes no
//! role.

use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_did::SigningKeyId;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::sender_keys::in_group::{
    BlockNotificationPreimage, CompositeBlockNotification, CompositeEpochAdvance,
    CompositeKeyRequest, EpochAdvancePreimage, KeyRequestPreimage, block_notification_digest,
    epoch_advance_digest, key_request_digest,
};
use scp_protocol::crypto::sender_keys::key_protocol_verify::REQUEST_NONCE_SIZE;

use crate::context::actor::composite_signer::CompositeCommandSigner;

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
    /// The fresh MLKEM1024-P384 wrapping key custody generated.
    pub wrapping_pubkey: &'a MlKem1024P384PublicKey,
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

/// Signs an epoch advance under the sender's composite `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built;
/// [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_epoch_advance(
    fields: &EpochAdvanceFields<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeEpochAdvance, ContextError> {
    let preimage = epoch_advance_digest(&EpochAdvancePreimage {
        context_id: fields.context_id,
        sender_did: fields.sender_did,
        epoch: fields.epoch,
        signer_key_ref: SigningKeyId::Active,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeEpochAdvance {
        sender_did: fields.sender_did.to_owned(),
        epoch: fields.epoch,
        signer_key_ref: SigningKeyId::Active,
        signature,
    })
}

/// Signs a sender-key request under the requester's composite `#active` key,
/// over the seven-field preimage whose first field is `context_id`.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built;
/// [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_key_request(
    fields: &KeyRequestFields<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeKeyRequest, ContextError> {
    let preimage = key_request_digest(&KeyRequestPreimage {
        context_id: fields.context_id,
        requester_did: fields.requester_did,
        sender_did: fields.sender_did,
        epoch: fields.epoch,
        wrapping_pubkey: fields.wrapping_pubkey,
        nonce: fields.nonce,
        timestamp: fields.timestamp,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeKeyRequest {
        requester_did: fields.requester_did.to_owned(),
        sender_did: fields.sender_did.to_owned(),
        epoch: fields.epoch,
        wrapping_pubkey: fields.wrapping_pubkey.clone(),
        nonce: *fields.nonce,
        timestamp: fields.timestamp,
        signature,
    })
}

/// Signs a block notification under the blocker's composite `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built;
/// [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_block_notification(
    fields: &BlockNotificationFields<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeBlockNotification, ContextError> {
    let preimage = block_notification_digest(&BlockNotificationPreimage {
        context_id: fields.context_id,
        blocker: fields.blocker,
        blocked: fields.blocked,
        signing_key_id: SigningKeyId::Active,
        timestamp: fields.timestamp,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeBlockNotification {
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
