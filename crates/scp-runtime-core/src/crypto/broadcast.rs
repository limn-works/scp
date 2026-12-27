//! The P-256 signer of the broadcast envelope (`05-contexts.md` §5.14.5;
//! SCP-407 criterion 5).
//!
//! The author signs [`broadcast_envelope_digest`] over the ciphertext under
//! its `#active` key through the command's [`CommandSigner`] within the
//! custody budget. A subscriber verifies the result with
//! `scp_protocol::crypto::sender_keys::broadcast_arm::verify_broadcast_envelope_content`.

use scp_protocol::context::ContextError;
use scp_protocol::crypto::sender_keys::{SigningPayloadFields, broadcast_envelope_digest};

use crate::context::actor::signer::CommandSigner;

/// Signs the broadcast envelope fields `fields` names under the author's
/// P-256 `#active` key, returning the 64-byte signature
/// `SealBroadcastParams::signature` carries.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_broadcast_envelope_p256(
    fields: &SigningPayloadFields<'_>,
    signer: &CommandSigner,
) -> Result<[u8; 64], ContextError> {
    let digest =
        broadcast_envelope_digest(fields).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    signer.sign_bounded_p256(&digest).await
}

#[cfg(test)]
mod tests;
