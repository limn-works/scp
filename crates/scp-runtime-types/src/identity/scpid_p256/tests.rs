//! SCP-407 criterion 6: an SCPID response verifies under the identity's
//! current key and not under a retired one.

use std::time::{Duration, SystemTime};

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_protocol::test_kel::{Identity, TestResult, incept, key};

use super::*;
use crate::identity::scpid::{SCPID_PROTOCOL_VERSION, scpid_challenge};

fn subject() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn response(
    subject: &Identity,
    challenge: &ScpIdChallenge,
    signing_key_id: SigningKeyId,
    seed: u8,
) -> TestResult<ScpIdResponse> {
    let did = subject.identifier.to_string();
    let signed_at = challenge.issued_at;
    let digest = scpid_response_digest(
        &did,
        signing_key_id,
        &challenge.nonce,
        &challenge.audience,
        signed_at,
    )?;
    Ok(ScpIdResponse {
        protocol: SCPID_PROTOCOL_VERSION.to_owned(),
        did,
        signing_key_id,
        nonce: challenge.nonce,
        audience: challenge.audience.clone(),
        signed_at,
        signature: sign_prehash_rfc6979(&key(seed), digest.as_bytes())?,
    })
}

fn challenge() -> TestResult<ScpIdChallenge> {
    Ok(scpid_challenge(
        "https://example.com",
        Duration::from_mins(1),
    )?)
}

#[test]
fn scpid_current_key_accepted() -> TestResult {
    let subject = subject()?;
    let challenge = challenge()?;
    let response = response(&subject, &challenge, SigningKeyId::Active, 4)?;
    let authentication = verify_scpid_response_p256(
        &response,
        &challenge,
        &subject.resolved()?,
        SystemTime::now(),
    )?;
    assert_eq!(authentication.did, subject.identifier.to_string());
    Ok(())
}

#[test]
fn scpid_retired_key_rejected() -> TestResult {
    let subject = subject()?;
    let challenge = challenge()?;
    let response = response(&subject, &challenge, SigningKeyId::Active, 2)?;
    assert!(matches!(
        verify_scpid_response_p256(
            &response,
            &challenge,
            &subject.resolved()?,
            SystemTime::now()
        ),
        Err(ScpIdError::SignatureInvalid)
    ));
    Ok(())
}

#[test]
fn scpid_agent_key_refused() -> TestResult {
    let subject = subject()?;
    let challenge = challenge()?;
    let response = response(&subject, &challenge, SigningKeyId::Agent, 4)?;
    assert!(matches!(
        verify_scpid_response_p256(
            &response,
            &challenge,
            &subject.resolved()?,
            SystemTime::now()
        ),
        Err(ScpIdError::KeyNotAuthorized)
    ));
    Ok(())
}

#[test]
fn scpid_response_to_another_challenge_refused() -> TestResult {
    let subject = subject()?;
    let answered = challenge()?;
    let other = challenge()?;
    let response = response(&subject, &answered, SigningKeyId::Active, 4)?;
    assert!(matches!(
        verify_scpid_response_p256(&response, &other, &subject.resolved()?, SystemTime::now()),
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
        verify_scpid_response_p256(&response, &challenge, &other.resolved()?, SystemTime::now()),
        Err(ScpIdError::KeyNotAuthorized)
    ));
    Ok(())
}
