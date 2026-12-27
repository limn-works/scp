//! SCP-407 criterion 6: the bridges' P-256 challenge response. The request
//! verifies under the challenger's current key, and the response, signed
//! through a custody-backed P-256 signer, verifies under the subject's.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::crypto::class_arm::ClassArmError;
use scp_protocol::test_kel::{Identity, TestResult, incept, key};
use scp_protocol::trust::ChallengeCase;
use scp_protocol::trust::challenge_p256::{request_digest, verify_challenge_response_p256};

use super::*;
use crate::signer::identity_command_signer_p256;

/// A request from `challenger` to `subject`, open now, signed by key `seed`.
fn request_json(challenger: &Identity, subject: &Identity, seed: u8) -> TestResult<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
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
        created_at: now - 10,
        expires_at: now + 3600,
        max_retries: 2,
        cooldown_secs: 300,
        pass_threshold_bps: 9500,
        context_id: "ctx-1".to_owned(),
        verifier: DID::from(challenger.identifier.to_string()),
        subject: DID::from(subject.identifier.to_string()),
        verifier_signature: Vec::new(),
    };
    request.verifier_signature =
        sign_prehash_rfc6979(&key(seed), request_digest(&request)?.as_bytes())?.to_vec();
    Ok(serde_json::to_string(&request)?)
}

/// A subject whose `Current` `#active` key sits in custody, and its signer.
async fn subject() -> TestResult<(Identity, CommandSigner)> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::P256Signing).await?;
    let public_key = custody.public_key(&handle).await?;
    let active = scp_crypto::p256::P256PublicKey::from_sec1(public_key.as_bytes())?.to_compressed();
    let identity = incept(5, 6, 7)?.rotate_to(active, scp_did::KeyCondition::Superseded)?;
    Ok((
        identity,
        identity_command_signer_p256(custody, handle).await?,
    ))
}

const OUTPUTS: &str = r#"[{"test_id":"t1","output":{"a":1}}]"#;

#[tokio::test]
async fn challenge_response_p256_signer_round_trips() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let response = respond_to_challenge_p256(
        &signer,
        &challenger.resolved()?,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 4)?,
        OUTPUTS,
        1,
    )
    .await?;
    assert_eq!(
        verify_challenge_response_p256(&response, &subject.resolved()?, SystemTime::now()),
        Ok(())
    );
    Ok(())
}

#[tokio::test]
async fn challenge_request_under_a_retired_key_is_not_answered() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let refused = respond_to_challenge_p256(
        &signer,
        &challenger.resolved()?,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 2)?,
        OUTPUTS,
        1,
    )
    .await;
    assert!(matches!(
        refused,
        Err(ChallengeOpError::Trust(
            TrustError::ChallengeRequestClassArm(ClassArmError::SignatureInvalid)
        ))
    ));
    Ok(())
}

/// A request read under a key state older than the freshness bound is
/// refused with the arm's typed `StaleKeyState`, which every bridge reports
/// as `SCP-CRYPTO-4074` through the one shared trust-error mapping.
#[tokio::test]
async fn challenge_request_under_a_stale_key_state_reports_4074() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let stale = challenger.resolved_at(SystemTime::now() - std::time::Duration::from_secs(3600))?;
    let refused = respond_to_challenge_p256(
        &signer,
        &stale,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 4)?,
        OUTPUTS,
        1,
    )
    .await;
    let Err(ChallengeOpError::Trust(trust)) = refused else {
        return Err(format!("expected a trust refusal, got {refused:?}").into());
    };
    assert!(matches!(
        trust,
        TrustError::ChallengeRequestClassArm(ClassArmError::StaleKeyState)
    ));
    assert_eq!(
        crate::error_codes::trust_error_code(&trust),
        crate::error_codes::CRYPTO_4074
    );
    Ok(())
}
