//! The P-256 signer of an identity link attestation,
//! `"SCP-IDENTITY-LINK-ATTESTATION-V1:"` (`03-identity.md` §3.5.2; SCP-407
//! criterion 6).
//!
//! The issuer signs the attestation's digest under its `#active` key through
//! the command's [`CommandSigner`]. A verifier checks it with
//! `scp_protocol::identity::attestation_p256::verify_identity_link_p256`.

use scp_protocol::context::ContextError;
use scp_protocol::identity::attestation::IdentityLinkAttestation;
use scp_protocol::identity::attestation_p256::identity_link_digest;

use crate::context::actor::signer::CommandSigner;

/// Signs `unsigned`, whose `signature` the signature replaces, under the
/// issuer's P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses or
/// does not answer within the budget.
pub async fn sign_identity_link_p256(
    mut unsigned: IdentityLinkAttestation,
    signer: &CommandSigner,
) -> Result<IdentityLinkAttestation, ContextError> {
    let digest =
        identity_link_digest(&unsigned).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    unsigned.signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(unsigned)
}

#[cfg(test)]
mod tests;
