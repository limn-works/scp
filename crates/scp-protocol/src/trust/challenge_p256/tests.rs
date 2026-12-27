//! SCP-407 criterion 6: each challenge signature verifies under its signer's
//! current key and not under a retired one, over a chain whose `KeyState`
//! at sequence 1 lists key 2 `Superseded` and installs key 4.

use std::time::SystemTime;

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::challenge::{ChallengeCase, TestOutput};

fn party() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn did(identity: &Identity) -> DID {
    DID::from(identity.identifier.to_string())
}

fn signed(seed: u8, digest: PreimageDigest) -> TestResult<Vec<u8>> {
    Ok(sign_prehash_rfc6979(&key(seed), digest.as_bytes())?.to_vec())
}

fn request(verifier: &Identity, seed: u8) -> TestResult<ChallengeRequest> {
    let mut request = ChallengeRequest {
        challenge_id: [0x31; 32],
        capability_uri: "scp:capability:schema-validation/v1".to_owned(),
        definition_digest: [0x32; 32],
        test_cases: vec![ChallengeCase {
            test_id: "t1".to_owned(),
            input: serde_json::json!({"q": 1}),
            category: "schema".to_owned(),
            weight: 10_000,
        }],
        created_at: 1_700_000_000,
        expires_at: 1_700_003_600,
        max_retries: 2,
        cooldown_secs: 300,
        pass_threshold_bps: 9500,
        context_id: "ctx-1".to_owned(),
        verifier: did(verifier),
        subject: DID::from("scp:subject".to_owned()),
        verifier_signature: Vec::new(),
    };
    request.verifier_signature = signed(seed, request_digest(&request)?)?;
    Ok(request)
}

fn response(subject: &Identity, seed: u8) -> TestResult<ChallengeResponse> {
    let mut response = ChallengeResponse {
        challenge_id: [0x31; 32],
        request_digest: [0x33; 32],
        subject: did(subject),
        attempt: 1,
        outputs: vec![TestOutput {
            test_id: "t1".to_owned(),
            output: serde_json::json!({"a": 1}),
        }],
        subject_signature: Vec::new(),
    };
    response.subject_signature = signed(seed, response_digest(&response)?)?;
    Ok(response)
}

fn verification(verifier: &Identity, seed: u8) -> TestResult<ChallengeVerification> {
    let mut verification = ChallengeVerification {
        verification_id: [0x34; 32],
        verifier: did(verifier),
        subject: DID::from("scp:subject".to_owned()),
        capability_uri: "scp:capability:schema-validation/v1".to_owned(),
        definition_digest: [0x32; 32],
        suite_digest: [0x35; 32],
        challenge_id: [0x31; 32],
        attempt: 1,
        response_digest: [0x36; 32],
        max_retries: 2,
        cooldown_secs: 300,
        pass_threshold_bps: 9500,
        min_category_cases: 1,
        passed: true,
        score: 10_000,
        test_count: 1,
        pass_count: 1,
        challenge_created_at: 1_700_000_000,
        challenge_expires_at: 1_700_003_600,
        timestamp: 1_700_000_100,
        expires_at: 1_700_100_000,
        context_id: "ctx-1".to_owned(),
        verifier_signature: Vec::new(),
    };
    verification.verifier_signature = signed(seed, verification_digest(&verification)?)?;
    Ok(verification)
}

/// The three records signed by key `seed` of `party`, each judged against
/// `party`'s state.
fn verdicts(party: &Identity, seed: u8) -> TestResult<[Result<(), ClassArmError>; 3]> {
    let state = party.resolved()?;
    let now = SystemTime::now();
    Ok([
        verify_challenge_request_p256(&request(party, seed)?, &state, now),
        verify_challenge_response_p256(&response(party, seed)?, &state, now),
        verify_challenge_verification_p256(&verification(party, seed)?, &state, now),
    ])
}

#[test]
fn challenge_current_key_accepted() -> TestResult {
    assert_eq!(verdicts(&party()?, 4)?, [Ok(()), Ok(()), Ok(())]);
    Ok(())
}

#[test]
fn challenge_retired_key_rejected() -> TestResult {
    let refused = Err(ClassArmError::SignatureInvalid);
    assert_eq!(verdicts(&party()?, 2)?, [refused, refused, refused]);
    Ok(())
}

#[test]
fn challenge_request_under_another_identity_refused() -> TestResult {
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_challenge_request_p256(
            &request(&party()?, 4)?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

#[test]
fn challenge_response_altered_output_rejected() -> TestResult {
    let subject = party()?;
    let mut altered = response(&subject, 4)?;
    altered.outputs = vec![TestOutput {
        test_id: "t1".to_owned(),
        output: serde_json::json!({"a": 2}),
    }];
    assert_eq!(
        verify_challenge_response_p256(&altered, &subject.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}
