//! The relying party's verification of an SCPID response (`03-identity.md`
//! §3.11.4, PQ-014).
//!
//! `09-security-model.md` §9.7.1 signs `"SCP-DID-AUTH-V1:"` "by `#active`
//! (attestation class, the class table's default)". A relying party runs the
//! binding checks (protocol, nonce, audience, timestamp window) and then
//! verifies the composite signature over the response's whole §3.11.3
//! preimage under `SCP-ACTIVE-SIGNATURE-V1` and the identity's current
//! `#active` key, read from its [`ResolvedState`] (`09-security-model.md`
//! §9.5).

use std::str::FromStr;
use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::ResolvedState;
use scp_protocol::crypto::class_arm::{ClassArmError, verify_attestation_arm};

use super::scpid::{
    CompositeScpIdResponse, ResponseBinding, ScpIdAuthentication, ScpIdChallenge, ScpIdError,
    check_response_binding, scpid_response_digest,
};

/// Verifies `response` to `challenge` under the attestation arm, against
/// `subject`, the responding identity's resolved key state, fresh at `now`.
///
/// # Errors
///
/// The binding errors ([`ScpIdError::InvalidInput`],
/// [`ScpIdError::ChallengeExpired`], [`ScpIdError::AudienceMismatch`],
/// [`ScpIdError::TimestampInvalid`]); [`ScpIdError::KeyNotAuthorized`] when
/// its `did` is not an identifier, or
/// when `subject` is not that identifier's state or lists no single
/// composite `#active` key; [`ScpIdError::DidDocumentStale`] when `subject`
/// is not fresh at `now`; [`ScpIdError::SignatureInvalid`] when the
/// signature does not verify over the preimage under the current `#active`
/// key and `SCP-ACTIVE-SIGNATURE-V1`.
pub fn verify_scpid_response(
    response: &CompositeScpIdResponse,
    challenge: &ScpIdChallenge,
    subject: &ResolvedState,
    now: SystemTime,
) -> Result<ScpIdAuthentication, ScpIdError> {
    check_response_binding(
        &ResponseBinding {
            protocol: &response.protocol,
            nonce: &response.nonce,
            audience: &response.audience,
            signed_at: response.signed_at,
        },
        challenge,
    )?;
    let named = Identifier::from_str(&response.did).map_err(|_| ScpIdError::KeyNotAuthorized)?;
    let preimage = scpid_response_digest(
        &response.did,
        response.signing_key_id,
        &response.nonce,
        &response.audience,
        response.signed_at,
    )?;
    verify_attestation_arm(&named, subject, now, &preimage, &response.signature).map_err(
        |error| match error {
            ClassArmError::Key(_) | ClassArmError::KeyNotHeld => ScpIdError::KeyNotAuthorized,
            ClassArmError::StaleKeyState => ScpIdError::DidDocumentStale,
            ClassArmError::SignatureInvalid
            | ClassArmError::CompromisedWithoutFirstSeen { .. }
            | ClassArmError::AfterBoundary
            | ClassArmError::PreimageUnencodable => ScpIdError::SignatureInvalid,
        },
    )?;
    Ok(ScpIdAuthentication {
        did: response.did.clone(),
        signing_key_id: response.signing_key_id,
        signed_at: response.signed_at,
    })
}

#[cfg(test)]
mod tests;
