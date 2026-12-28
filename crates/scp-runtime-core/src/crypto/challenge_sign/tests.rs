//! A challenge request and a verification record signed through a
//! custody-backed composite [`CompositeCommandSigner`] verify under the challenger's
//! current key (PQ-014 criterion 1).

use std::time::SystemTime;

use scp_did::DID;
use scp_protocol::test_kel::TestResult;
use scp_protocol::trust::ChallengeCase;
use scp_protocol::trust::challenge_composite::{
    verify_challenge_request_composite, verify_challenge_verification_composite,
};

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn challenge_composite_signer_round_trips() -> TestResult {
    let challenger = custody_identity().await?;
    let state = challenger.identity.resolved()?;
    let verifier = DID::from(challenger.identity.identifier.to_string());
    let request = sign_challenge_request(
        ChallengeRequest {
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
            verifier: verifier.clone(),
            subject: DID::from("scp:subject".to_owned()),
            verifier_signature: Vec::new(),
        },
        &challenger.signer,
    )
    .await?;
    assert_eq!(
        verify_challenge_request_composite(&request, &state, SystemTime::now()),
        Ok(())
    );
    let mut altered = request.clone();
    altered.challenge_id[0] ^= 1;
    assert!(verify_challenge_request_composite(&altered, &state, SystemTime::now()).is_err());
    let verification = sign_challenge_verification(
        ChallengeVerification {
            verification_id: [0x34; 32],
            verifier,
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
        },
        &challenger.signer,
    )
    .await?;
    assert_eq!(
        verify_challenge_verification_composite(&verification, &state, SystemTime::now()),
        Ok(())
    );
    let mut altered = verification;
    altered.score -= 1;
    assert!(verify_challenge_verification_composite(&altered, &state, SystemTime::now()).is_err());
    Ok(())
}
