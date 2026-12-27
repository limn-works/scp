//! SCP-407 criterion 6: a challenge request and a verification record signed
//! through a custody-backed P-256 [`CommandSigner`] verify under the
//! challenger's current key.

use std::time::SystemTime;

use scp_did::DID;
use scp_protocol::test_kel::TestResult;
use scp_protocol::trust::ChallengeCase;
use scp_protocol::trust::challenge_p256::{
    verify_challenge_request_p256, verify_challenge_verification_p256,
};

use super::*;
use crate::test_signer::custody_identity;

#[tokio::test]
async fn challenge_p256_signer_round_trips() -> TestResult {
    let challenger = custody_identity().await?;
    let state = challenger.identity.resolved()?;
    let verifier = DID::from(challenger.identity.identifier.to_string());
    let request = sign_challenge_request_p256(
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
        verify_challenge_request_p256(&request, &state, SystemTime::now()),
        Ok(())
    );
    let verification = sign_challenge_verification_p256(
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
        verify_challenge_verification_p256(&verification, &state, SystemTime::now()),
        Ok(())
    );
    Ok(())
}
