//! The composite signer of an identity link attestation,
//! `"SCP-IDENTITY-LINK-ATTESTATION-V1:"` (`03-identity.md` §3.5.2;
//! `09-security-model.md` §9.5, PQ-014).
//!
//! The issuer signs the attestation's whole preimage under its `#active` key
//! and `SCP-ACTIVE-SIGNATURE-V1` through the command's [`CompositeCommandSigner`]. A
//! verifier checks it with
//! `scp_protocol::identity::attestation_composite::verify_identity_link_composite`.

use scp_protocol::context::ContextError;
use scp_protocol::identity::attestation::IdentityLinkAttestation;
use scp_protocol::identity::attestation_composite::{
    CompositeIdentityLinkAttestation, identity_link_preimage,
};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs `unsigned` under the issuer's composite `#active` key.
///
/// It returns the [`CompositeIdentityLinkAttestation`] carrying the 4,732-byte
/// signature field. It has no production caller: the production attestation
/// is main's Ed25519 `IdentityLinkAttestation` until SCP-406 moves its call
/// sites.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer fails; [`ContextError::Custody`] when custody refuses or does not
/// answer within the budget.
pub async fn sign_identity_link(
    unsigned: IdentityLinkAttestation,
    signer: &CompositeCommandSigner,
) -> Result<CompositeIdentityLinkAttestation, ContextError> {
    let preimage =
        identity_link_preimage(&unsigned).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeIdentityLinkAttestation::new(unsigned, signature))
}

#[cfg(test)]
mod tests;
