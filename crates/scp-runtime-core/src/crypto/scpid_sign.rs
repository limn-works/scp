//! The composite signer of an SCPID response, `"SCP-DID-AUTH-V1:"`
//! (`03-identity.md` §3.11.3; `09-security-model.md` §9.5, PQ-014).
//!
//! The identity answers a challenge by signing the response's whole
//! preimage under its `#active` key and `SCP-ACTIVE-SIGNATURE-V1` through the
//! command's [`CompositeCommandSigner`]. The preimage is
//! `scp_protocol::crypto::family_digests::scpid_response_digest`'s, the one a
//! relying party rebuilds to verify.

use scp_did::SigningKeyId;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::family_digests::{ScpIdResponseFields, scpid_response_digest};
use scp_runtime_types::identity::scpid::{
    CompositeScpIdResponse, SCPID_PROTOCOL_VERSION, ScpIdChallenge, scpid_signing_time,
};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Answers `challenge` as `did`, signed now under the composite `#active`
/// key.
///
/// The response carries the 4,732-byte signature field. It has no
/// production caller: the production response is the Ed25519
/// `ScpIdResponse` until SCP-406 moves its call sites.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when `did` is empty, the challenge has
/// expired or names another protocol, the preimage cannot be built, or the
/// signer fails; [`ContextError::Custody`] when custody refuses or does not
/// answer within the budget.
pub async fn scpid_sign(
    did: &str,
    challenge: &ScpIdChallenge,
    signer: &CompositeCommandSigner,
) -> Result<CompositeScpIdResponse, ContextError> {
    let signed_at = scpid_signing_time(did, challenge)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let preimage = scpid_response_digest(&ScpIdResponseFields {
        did,
        signing_key_id: SigningKeyId::Active,
        nonce: &challenge.nonce,
        audience: &challenge.audience,
        signed_at,
    })
    .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    Ok(CompositeScpIdResponse {
        protocol: SCPID_PROTOCOL_VERSION.to_owned(),
        did: did.to_owned(),
        signing_key_id: SigningKeyId::Active,
        nonce: challenge.nonce,
        audience: challenge.audience.clone(),
        signed_at,
        signature: signer.sign_bounded(&preimage).await?,
    })
}

#[cfg(test)]
mod tests;
