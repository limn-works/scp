//! The composite signer of a trust attestation
//! (`07-trust-validation-and-capabilities.md` §7.4.1; `09-security-model.md`
//! §9.5, PQ-014).
//!
//! The issuer signs the attestation's whole `"SCP-ATTESTATION-V1:"` preimage
//! under its `#active` key and `SCP-ACTIVE-SIGNATURE-V1` through the
//! command's [`CompositeCommandSigner`]. A verifier checks it with
//! `scp_protocol::trust::attestation_composite::verify_attestation_composite`.

use scp_protocol::context::ContextError;
use scp_protocol::trust::Attestation;
use scp_protocol::trust::attestation_composite::{CompositeAttestation, attestation_preimage};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs `unsigned` under the issuer's composite `#active` key.
///
/// It returns the [`CompositeAttestation`] carrying the 4,732-byte signature
/// field. It
/// has no production caller: the production attestation is main's Ed25519
/// `Attestation` until SCP-406 moves its call sites.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer fails; [`ContextError::Custody`] when custody refuses the sign or
/// does not answer within the budget.
pub async fn sign_attestation(
    unsigned: Attestation,
    signer: &CompositeCommandSigner,
) -> Result<CompositeAttestation, ContextError> {
    let preimage =
        attestation_preimage(&unsigned).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeAttestation::new(unsigned, signature))
}

#[cfg(test)]
mod tests;
