//! The bridges' composite challenge response, beside the Ed25519 one. The
//! request verifies under the challenger's current composite `#active` key,
//! and the response, signed through a custody-backed composite signer,
//! verifies under the subject's (`09-security-model.md` §9.5, §9.7.1).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use scp_core::context::actor::composite_signer::CompositeCommandSigner;
use scp_crypto::SignatureContext;
use scp_crypto::composite::CompositePublicKey;
use scp_crypto::signature_field::ScpSignature;
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{KeyCustody, KeyType};
use scp_protocol::crypto::class_arm::ClassArmError;
use scp_protocol::test_kel::{Identity, TestResult, incept, key};
use scp_protocol::trust::ChallengeCase;
use scp_protocol::trust::challenge_composite::{
    CompositeChallengeRequest, CompositeChallengeResponse, challenge_request_preimage,
    verify_challenge_response_composite,
};

use super::*;
use crate::signer::identity_command_signer_composite;

/// A request from `challenger` to `subject`, open now, signed whole by key
/// `seed` under `context`.
fn request_json(
    challenger: &Identity,
    subject: &Identity,
    seed: u8,
    context: SignatureContext,
) -> TestResult<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let request = ChallengeRequest {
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
    let preimage = challenge_request_preimage(&request)?;
    let signature = key(seed)?.sign(preimage.as_bytes(), context)?;
    Ok(serde_json::to_string(&CompositeChallengeRequest::new(
        request,
        ScpSignature::from_composite(&signature)?,
    ))?)
}

/// A subject whose `Current` `#active` key sits in custody, and its signer.
async fn subject() -> TestResult<(Identity, CompositeCommandSigner)> {
    let custody = Arc::new(InMemoryKeyCustody::new());
    let handle = custody.generate_keypair(KeyType::CompositeSigning).await?;
    let active = CompositePublicKey::from_bytes(custody.public_key(&handle).await?.as_bytes())?;
    let identity = incept(5, 6, 7)?.rotate_to(active, scp_did::KeyCondition::Superseded)?;
    Ok((
        identity,
        identity_command_signer_composite(custody, handle).await?,
    ))
}

const OUTPUTS: &str = r#"[{"test_id":"t1","output":{"a":1}}]"#;

/// The response carries the 4,732-byte field and verifies under the
/// subject's key state.
#[tokio::test]
async fn challenge_response_composite_signer_round_trips() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let response = respond_to_challenge_composite(
        &signer,
        &challenger.resolved()?,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 4, SignatureContext::Active)?,
        OUTPUTS,
        1,
    )
    .await?;
    assert_eq!(
        response.subject_signature.as_bytes().len(),
        scp_crypto::signature_field::SCP_SIGNATURE_BYTES
    );
    assert_eq!(
        verify_challenge_response_composite(&response, &subject.resolved()?, SystemTime::now()),
        Ok(())
    );
    // The record survives its wire form, and a changed output breaks it.
    let decoded: CompositeChallengeResponse =
        serde_json::from_str(&serde_json::to_string(&response)?)?;
    assert_eq!(decoded, response);
    let mut changed = response;
    changed.attempt = 2;
    assert_eq!(
        verify_challenge_response_composite(&changed, &subject.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

/// A request signed by the challenger's retired key is not answered.
#[tokio::test]
async fn challenge_request_under_a_retired_key_is_not_answered() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let refused = respond_to_challenge_composite(
        &signer,
        &challenger.resolved()?,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 2, SignatureContext::Active)?,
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

/// A request the challenger's current key signed under another context
/// string than `SCP-ACTIVE-SIGNATURE-V1` is not answered (PQ-014 criterion 1).
#[tokio::test]
async fn challenge_request_under_another_context_is_not_answered() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let refused = respond_to_challenge_composite(
        &signer,
        &challenger.resolved()?,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 4, SignatureContext::Host)?,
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

/// Main's Ed25519 request form is not a composite request: its 64-byte
/// field decodes as no 4,732-byte signature, so the bridge names the
/// malformed argument and answers nothing.
#[tokio::test]
async fn an_ed25519_request_form_is_not_a_composite_request() -> TestResult {
    let challenger = incept(1, 2, 3)?.rotate(4)?;
    let (subject, signer) = subject().await?;
    let mut request: serde_json::Value = serde_json::from_str(&request_json(
        &challenger,
        &subject,
        4,
        SignatureContext::Active,
    )?)?;
    request["verifier_signature"] = serde_json::json!(vec![0u8; 64]);
    let refused = respond_to_challenge_composite(
        &signer,
        &challenger.resolved()?,
        &subject.identifier.to_string(),
        &request.to_string(),
        OUTPUTS,
        1,
    )
    .await;
    assert!(matches!(
        refused,
        Err(ChallengeOpError::MalformedJson {
            input: JsonInput::Challenge,
            ..
        })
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
    let refused = respond_to_challenge_composite(
        &signer,
        &stale,
        &subject.identifier.to_string(),
        &request_json(&challenger, &subject, 4, SignatureContext::Active)?,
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
