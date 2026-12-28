//! The composite signer of the broadcast envelope (`05-contexts.md`
//! §5.14.5; `09-security-model.md` §9.5, PQ-014).
//!
//! The author signs the whole [`broadcast_envelope_preimage`] over the
//! ciphertext under its `#active` composite key and
//! `SCP-ACTIVE-SIGNATURE-V1` through the command's [`CompositeCommandSigner`]
//! within the custody budget. A subscriber verifies the result with
//! `scp_protocol::crypto::sender_keys::broadcast_arm::verify_broadcast_envelope`.
//! It has no production caller: the production envelope carries main's
//! Ed25519 signature until SCP-406 moves its call sites.

use scp_crypto::signature_field::ScpSignature;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::sender_keys::{SigningPayloadFields, broadcast_envelope_preimage};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs the broadcast envelope fields `fields` names under the author's
/// composite `#active` key, returning the 4,732-byte signature field.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer fails; [`ContextError::Custody`] when custody refuses the sign or
/// does not answer within the budget.
pub async fn sign_broadcast_envelope(
    fields: &SigningPayloadFields<'_>,
    signer: &CompositeCommandSigner,
) -> Result<ScpSignature, ContextError> {
    let preimage = broadcast_envelope_preimage(fields)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    signer.sign_bounded(&preimage).await
}

#[cfg(test)]
mod tests;
