//! The SCPID response under the attestation arm (SCP-407 criterion 6).
//!
//! `03-identity.md` §3.11.4; `09-security-model.md` §9.7.1, where
//! `"SCP-DID-AUTH-V1:"` is signed "by `#active` (attestation class, the
//! class table's default)".
//!
//! A relying party runs the binding checks of `scpid_verify` (protocol,
//! nonce, audience, timestamp window) and then verifies the signature under
//! the identity's current `#active` key, read from its [`ResolvedState`].
//! Under ADR-063 an identity has no agent key, so a response that names
//! `#agent` is refused.

use std::str::FromStr;
use std::time::SystemTime;

use scp_did::{Identifier, SigningKeyId};
use scp_kel::ResolvedState;
use scp_protocol::crypto::class_arm::{ClassArmError, verify_attestation_arm};

use super::scpid::{
    ScpIdAuthentication, ScpIdChallenge, ScpIdError, ScpIdResponse, check_response_binding,
    scpid_response_digest,
};

/// Verifies `response` to `challenge` under the attestation arm, against
/// `subject`, the responding identity's resolved key state, fresh at `now`.
///
/// # Errors
///
/// The binding errors of `scpid_verify` ([`ScpIdError::InvalidInput`],
/// [`ScpIdError::ChallengeExpired`], [`ScpIdError::AudienceMismatch`],
/// [`ScpIdError::TimestampInvalid`]); [`ScpIdError::KeyNotAuthorized`] when
/// the response names `#agent`, when its `did` is not an identifier, or
/// when `subject` is not that identifier's state or lists no single P-256
/// `#active` key; [`ScpIdError::DidDocumentStale`] when `subject` is not
/// fresh at `now`; [`ScpIdError::SignatureInvalid`] when the signature does
/// not verify under the current `#active` key.
pub fn verify_scpid_response_p256(
    response: &ScpIdResponse,
    challenge: &ScpIdChallenge,
    subject: &ResolvedState,
    now: SystemTime,
) -> Result<ScpIdAuthentication, ScpIdError> {
    check_response_binding(response, challenge)?;
    if response.signing_key_id != SigningKeyId::Active {
        return Err(ScpIdError::KeyNotAuthorized);
    }
    let named = Identifier::from_str(&response.did).map_err(|_| ScpIdError::KeyNotAuthorized)?;
    let digest = scpid_response_digest(
        &response.did,
        response.signing_key_id,
        &response.nonce,
        &response.audience,
        response.signed_at,
    )?;
    verify_attestation_arm(&named, subject, now, &digest, &response.signature).map_err(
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
