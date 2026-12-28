//! The challenger's composite signers of a challenge request and a
//! verification record (`07-trust-validation-and-capabilities.md` §7.3.4;
//! `09-security-model.md` §9.5, PQ-014).
//!
//! The challenger signs the whole `"SCP-CHALLENGE-REQ-V1:"` and
//! `"SCP-CHALLENGE-VERIFY-V1:"` preimages under its `#active` key and
//! `SCP-ACTIVE-SIGNATURE-V1` through the command's [`CompositeCommandSigner`]. A
//! verifier checks each with `scp_protocol::trust::challenge_composite`.

use scp_protocol::context::ContextError;
use scp_protocol::trust::challenge::{ChallengeRequest, ChallengeVerification};
use scp_protocol::trust::challenge_composite::{
    CompositeChallengeRequest, CompositeChallengeVerification, challenge_request_preimage,
    challenge_verification_preimage,
};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs `request` under the challenger's composite `#active` key.
///
/// The result is the beside-main [`CompositeChallengeRequest`], which holds
/// the 4,732-byte signature field; `request`'s own `verifier_signature` is not
/// part of the preimage and is dropped.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the request cannot be canonicalized
/// or the signer fails; [`ContextError::Custody`] when custody refuses or
/// does not answer within the budget.
pub async fn sign_challenge_request(
    request: ChallengeRequest,
    signer: &CompositeCommandSigner,
) -> Result<CompositeChallengeRequest, ContextError> {
    let preimage = challenge_request_preimage(&request)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeChallengeRequest::new(request, signature))
}

/// Signs `verification` under the challenger's composite `#active` key.
///
/// The result is the beside-main [`CompositeChallengeVerification`], as
/// [`sign_challenge_request`] builds a request.
///
/// # Errors
///
/// As [`sign_challenge_request`].
pub async fn sign_challenge_verification(
    verification: ChallengeVerification,
    signer: &CompositeCommandSigner,
) -> Result<CompositeChallengeVerification, ContextError> {
    let preimage = challenge_verification_preimage(&verification)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(CompositeChallengeVerification::new(verification, signature))
}

#[cfg(test)]
mod tests;
