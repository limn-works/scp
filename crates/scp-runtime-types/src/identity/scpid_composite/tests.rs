//! An SCPID response verifies under the identity's current composite
//! `#active` key over its whole preimage, and not under a retired key, over
//! the preimage's digest, under another context string, or with its P-384
//! part alone (PQ-014 criterion 1).

use std::time::{Duration, SystemTime};

use scp_crypto::SignatureContext;
use scp_did::SigningKeyId;
use scp_protocol::test_kel::{Identity, TestResult, incept, key};

use super::*;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::identity::scpid::{SCPID_PROTOCOL_VERSION, scpid_challenge};

fn subject() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

/// A response to `challenge` as `subject`, signed by `sign` over its
/// preimage.
fn response_signed_by(
    subject: &Identity,
    challenge: &ScpIdChallenge,
    signing_key_id: SigningKeyId,
    sign: impl FnOnce(&[u8]) -> TestResult<scp_crypto::signature_field::ScpSignature>,
) -> TestResult<CompositeScpIdResponse> {
    let did = subject.identifier.to_string();
    let signed_at = challenge.issued_at;
    let preimage = scpid_response_digest(
        &did,
        signing_key_id,
        &challenge.nonce,
        &challenge.audience,
        signed_at,
    )?;
    Ok(CompositeScpIdResponse {
        protocol: SCPID_PROTOCOL_VERSION.to_owned(),
        did,
        signing_key_id,
        nonce: challenge.nonce,
        audience: challenge.audience.clone(),
        signed_at,
        signature: sign(preimage.as_bytes())?,
    })
}

fn response(
    subject: &Identity,
    challenge: &ScpIdChallenge,
    signing_key_id: SigningKeyId,
    seed: u8,
) -> TestResult<CompositeScpIdResponse> {
    response_signed_by(subject, challenge, signing_key_id, |preimage| {
        Ok(sign_active(&key(seed)?, preimage).map_err(|e| e.to_string())?)
    })
}

fn challenge() -> TestResult<ScpIdChallenge> {
    Ok(scpid_challenge(
        "https://example.com",
        Duration::from_mins(1),
    )?)
}

fn verify(
    response: &CompositeScpIdResponse,
    challenge: &ScpIdChallenge,
    subject: &Identity,
) -> TestResult<Result<ScpIdAuthentication, ScpIdError>> {
    Ok(verify_scpid_response(
        response,
        challenge,
        &subject.resolved()?,
        SystemTime::now(),
    ))
}

#[test]
fn scpid_current_key_accepted() -> TestResult {
    let subject = subject()?;
    let challenge = challenge()?;
    let response = response(&subject, &challenge, SigningKeyId::Active, 4)?;
    let authentication = verify(&response, &challenge, &subject)??;
    assert_eq!(authentication.did, subject.identifier.to_string());
    Ok(())
}

#[test]
fn scpid_retired_key_rejected() -> TestResult {
    let subject = subject()?;
    let challenge = challenge()?;
    let response = response(&subject, &challenge, SigningKeyId::Active, 2)?;
    assert!(matches!(
        verify(&response, &challenge, &subject)?,
        Err(ScpIdError::SignatureInvalid)
    ));
    Ok(())
}

/// One test per forgery: the current `#active` key signs the response's
/// preimage's digest, the preimage under `SCP-HOST-SIGNATURE-V1`, or a
/// signature whose P-384 part alone verifies, and the verifier refuses each
/// as `SignatureInvalid`.
fn forgery_refused(forgery: Forgery) -> TestResult {
    let subject = subject()?;
    let challenge = challenge()?;
    let response = response_signed_by(&subject, &challenge, SigningKeyId::Active, |preimage| {
        Ok(forgery
            .sign(&key(4)?, preimage, SignatureContext::Active)
            .map_err(|e| e.to_string())?)
    })?;
    let verdict = verify(&response, &challenge, &subject)?;
    assert!(
        matches!(verdict, Err(ScpIdError::SignatureInvalid)),
        "{forgery:?} must be refused, got {verdict:?}"
    );
    Ok(())
}

#[test]
fn scpid_signature_over_the_digest_refused() -> TestResult {
    forgery_refused(Forgery::OverDigest)
}

#[test]
fn scpid_signature_under_another_context_refused() -> TestResult {
    forgery_refused(Forgery::OtherContext)
}

#[test]
fn scpid_signature_with_only_its_p384_part_valid_refused() -> TestResult {
    forgery_refused(Forgery::P384Only)
}

#[test]
fn scpid_response_to_another_challenge_refused() -> TestResult {
    let subject = subject()?;
    let answered = challenge()?;
    let other = challenge()?;
    let response = response(&subject, &answered, SigningKeyId::Active, 4)?;
    assert!(matches!(
        verify(&response, &other, &subject)?,
        Err(ScpIdError::ChallengeExpired)
    ));
    Ok(())
}

#[test]
fn scpid_under_another_identity_state_refused() -> TestResult {
    let subject = subject()?;
    let other = incept(5, 6, 7)?;
    let challenge = challenge()?;
    let response = response(&subject, &challenge, SigningKeyId::Active, 4)?;
    assert!(matches!(
        verify(&response, &challenge, &other)?,
        Err(ScpIdError::KeyNotAuthorized)
    ));
    Ok(())
}
