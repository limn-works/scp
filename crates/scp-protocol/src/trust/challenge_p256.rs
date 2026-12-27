//! Challenge requests, responses and verification records under the
//! attestation arm (`07-trust-validation-and-capabilities.md` §7.3.4;
//! `09-security-model.md` §9.7.1; SCP-407 criterion 6).
//!
//! The challenger's `#active` key signs a request (`"SCP-CHALLENGE-REQ-V1:"`)
//! and a verification record (`"SCP-CHALLENGE-VERIFY-V1:"`); the subject's
//! signs a response (`"SCP-CHALLENGE-RESP-V1:"`). Each digest is the
//! existing signing digest of its separator, and each verifier checks the
//! signature only: the other checks of `authenticate_challenge_response` and
//! `verify_challenge_verification` stay where they are.

use std::str::FromStr;
use std::time::SystemTime;

use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;

use scp_clock::Clock;

use super::TrustError;
use super::challenge::{
    ChallengeRequest, ChallengeResponse, ChallengeVerification, TestOutput,
    UnsignedChallengeResponse, challenge_request_signing_digest, challenge_response_signing_digest,
    challenge_verification_signing_digest, response_unsigned_for,
};
use super::identifier::CanonicalIdentifier;
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::PreimageDigest;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// The request digest `D` a challenger signs.
///
/// # Errors
///
/// The [`challenge_request_signing_digest`] errors.
pub fn request_digest(request: &ChallengeRequest) -> Result<PreimageDigest, TrustError> {
    challenge_request_signing_digest(request).map(PreimageDigest::from_canonical_hash)
}

/// The response digest `D_r` a subject signs.
///
/// # Errors
///
/// The [`challenge_response_signing_digest`] errors.
pub fn response_digest(response: &ChallengeResponse) -> Result<PreimageDigest, TrustError> {
    challenge_response_signing_digest(response).map(PreimageDigest::from_canonical_hash)
}

/// The record digest `D_v` a challenger signs.
///
/// # Errors
///
/// The [`challenge_verification_signing_digest`] errors.
pub fn verification_digest(
    verification: &ChallengeVerification,
) -> Result<PreimageDigest, TrustError> {
    challenge_verification_signing_digest(verification).map(PreimageDigest::from_canonical_hash)
}

/// Verifies `signature` over `digest` under the current `#active` key of
/// `named`, read from `state`, fresh at `now`.
fn verify(
    named: &DID,
    state: &ResolvedState,
    now: SystemTime,
    digest: Result<PreimageDigest, TrustError>,
    signature: &[u8],
) -> Result<(), ClassArmError> {
    let signer = Identifier::from_str(named.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let digest = digest.map_err(|_| ClassArmError::PreimageUnencodable)?;
    let signature: &[u8; 64] = signature
        .try_into()
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    verify_attestation_arm(&signer, state, now, &digest, signature)
}

/// Verifies the request's P-256 signature under the challenger's current
/// `#active` key, read from `verifier`, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `verifier` is not the
/// identity the request names; [`ClassArmError::PreimageUnencodable`];
/// [`ClassArmError::SignatureInvalid`] for a signature that is not 64
/// bytes; the [`verify_attestation_arm`] errors.
pub fn verify_challenge_request_p256(
    request: &ChallengeRequest,
    verifier: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    verify(
        &request.verifier,
        verifier,
        now,
        request_digest(request),
        &request.verifier_signature,
    )
}

/// Verifies the response's P-256 signature under the subject's current
/// `#active` key, read from `subject`, fresh at `now`.
///
/// # Errors
///
/// As [`verify_challenge_request_p256`], for the subject.
pub fn verify_challenge_response_p256(
    response: &ChallengeResponse,
    subject: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    verify(
        &response.subject,
        subject,
        now,
        response_digest(response),
        &response.subject_signature,
    )
}

/// Verifies the record's P-256 signature under the challenger's current
/// `#active` key, read from `verifier`, fresh at `now`.
///
/// # Errors
///
/// As [`verify_challenge_request_p256`].
pub fn verify_challenge_verification_p256(
    verification: &ChallengeVerification,
    verifier: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    verify(
        &verification.verifier,
        verifier,
        now,
        verification_digest(verification),
        &verification.verifier_signature,
    )
}

/// The subject's response to `request` for signing, the P-256 counterpart of
/// `challenge_response_unsigned`.
///
/// The request's signature verifies under the challenger's current `#active`
/// key, read from `verifier` and fresh at `now`, and then the same checks 2
/// to 6 run.
///
/// # Errors
///
/// [`TrustError::ChallengeRequestSignatureInvalid`] when the request's
/// signature is refused under the attestation arm, with the arm's reason;
/// every other error of `challenge_response_unsigned`.
pub fn challenge_response_unsigned_p256(
    request: &ChallengeRequest,
    own_identifier: &str,
    attempt: u32,
    outputs: Vec<TestOutput>,
    verifier: &ResolvedState,
    now: SystemTime,
    clock: &dyn Clock,
) -> Result<UnsignedChallengeResponse, TrustError> {
    let own = CanonicalIdentifier::parse(own_identifier)?;
    CanonicalIdentifier::parse(&request.verifier)?;
    verify_challenge_request_p256(request, verifier, now).map_err(|e| {
        TrustError::ChallengeRequestSignatureInvalid {
            reason: e.to_string(),
        }
    })?;
    let request_digest = challenge_request_signing_digest(request)?;
    response_unsigned_for(
        request,
        request_digest,
        &own,
        own_identifier,
        attempt,
        outputs,
        clock,
    )
}

#[cfg(test)]
mod tests;
