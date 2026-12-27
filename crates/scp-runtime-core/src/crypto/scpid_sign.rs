//! The P-256 signer of an SCPID response, `"SCP-DID-AUTH-V1:"`
//! (`03-identity.md` §3.11.3; SCP-407 criterion 6).
//!
//! The identity answers a challenge under its `#active` key through the
//! command's [`CommandSigner`]. A relying party checks the response with
//! `scp_runtime_types::identity::scpid_p256::verify_scpid_response_p256`.

use scp_did::SigningKeyId;
use scp_protocol::context::ContextError;
use scp_runtime_types::identity::scpid::{
    SCPID_PROTOCOL_VERSION, ScpIdChallenge, ScpIdResponse, scpid_response_digest,
    scpid_signing_time,
};

use crate::context::actor::signer::CommandSigner;

/// Answers `challenge` as `did`, signed now under the P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when `did` is empty, the challenge has
/// expired or names another protocol, the preimage cannot be built, or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses or
/// does not answer within the budget.
pub async fn scpid_sign_p256(
    did: &str,
    challenge: &ScpIdChallenge,
    signer: &CommandSigner,
) -> Result<ScpIdResponse, ContextError> {
    let failed = |e: scp_runtime_types::identity::scpid::ScpIdError| {
        ContextError::CryptoFailed(e.to_string())
    };
    let signed_at = scpid_signing_time(did, challenge).map_err(failed)?;
    let digest = scpid_response_digest(
        did,
        SigningKeyId::Active,
        &challenge.nonce,
        &challenge.audience,
        signed_at,
    )
    .map_err(failed)?;
    Ok(ScpIdResponse {
        protocol: SCPID_PROTOCOL_VERSION.to_owned(),
        did: did.to_owned(),
        signing_key_id: SigningKeyId::Active,
        nonce: challenge.nonce,
        audience: challenge.audience.clone(),
        signed_at,
        signature: signer.sign_bounded_p256(&digest).await?,
    })
}

#[cfg(test)]
mod tests;
