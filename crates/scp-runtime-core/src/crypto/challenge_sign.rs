//! The challenger's P-256 signers of a challenge request and a verification
//! record (`07-trust-validation-and-capabilities.md` §7.3.4; SCP-407
//! criterion 6).
//!
//! The challenger signs `"SCP-CHALLENGE-REQ-V1:"` and
//! `"SCP-CHALLENGE-VERIFY-V1:"` under its `#active` key through the
//! command's [`CommandSigner`]. A verifier checks each with
//! `scp_protocol::trust::challenge_p256`. The subject's response signer is
//! the bridges' `respond_to_challenge_p256`.

use scp_protocol::context::ContextError;
use scp_protocol::trust::challenge::{ChallengeRequest, ChallengeVerification};
use scp_protocol::trust::challenge_p256::{request_digest, verification_digest};

use crate::context::actor::signer::CommandSigner;

/// Signs `request`, whose `verifier_signature` the signature replaces,
/// under the challenger's P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the request cannot be canonicalized
/// or the signer is not P-256; [`ContextError::Custody`] when custody
/// refuses or does not answer within the budget.
pub async fn sign_challenge_request_p256(
    mut request: ChallengeRequest,
    signer: &CommandSigner,
) -> Result<ChallengeRequest, ContextError> {
    let digest = request_digest(&request).map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    request.verifier_signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(request)
}

/// Signs `verification`, whose `verifier_signature` the signature replaces,
/// under the challenger's P-256 `#active` key.
///
/// # Errors
///
/// As [`sign_challenge_request_p256`].
pub async fn sign_challenge_verification_p256(
    mut verification: ChallengeVerification,
    signer: &CommandSigner,
) -> Result<ChallengeVerification, ContextError> {
    let digest = verification_digest(&verification)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    verification.verifier_signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(verification)
}

#[cfg(test)]
mod tests;
