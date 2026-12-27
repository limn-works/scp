//! The P-256 signer of a trust attestation (`07-trust-validation-and-capabilities.md`
//! §7.4.1; SCP-407 criterion 6).
//!
//! The issuer signs the attestation's `"SCP-ATTESTATION-V1:"` digest under
//! its `#active` key through the command's [`CommandSigner`]. A verifier
//! checks it with `scp_protocol::trust::attestation_p256::verify_attestation_p256`.

use scp_protocol::context::ContextError;
use scp_protocol::trust::Attestation;
use scp_protocol::trust::attestation_p256::attestation_digest;

use crate::context::actor::signer::CommandSigner;

/// Signs `unsigned` under the issuer's P-256 `#active` key and returns it
/// with the signature attached.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses the
/// sign or does not answer within the budget.
pub async fn sign_attestation_p256(
    mut unsigned: Attestation,
    signer: &CommandSigner,
) -> Result<Attestation, ContextError> {
    let digest =
        attestation_digest(&unsigned).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    unsigned.signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(unsigned)
}

#[cfg(test)]
mod tests;
