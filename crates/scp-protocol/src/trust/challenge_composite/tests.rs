//! PQ-014 criterion 1 and SCP-407 criterion 6: each challenge signature and
//! the capability definition verify under the signer's current key and not
//! under a retired one, over a chain whose `KeyState` at sequence 1 lists key
//! 2 `Superseded` and installs key 4, and each refuses the three forgeries
//! of `crate::crypto::forgeries`.

use std::time::SystemTime;

use scp_crypto::SignatureContext;

use super::*;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::capability_registry::MinCases;
use crate::trust::challenge::{ChallengeCase, TestOutput};

fn party() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn did(identity: &Identity) -> DID {
    DID::from(identity.identifier.to_string())
}

/// How a record's signature is made: the genuine `#active` signature of key
/// `seed`, or one of the three forgeries of key 4.
#[derive(Clone, Copy)]
enum Signing {
    Genuine(u8),
    Forged(Forgery),
}

fn signed(signing: Signing, preimage: &SignedPreimage) -> TestResult<ScpSignature> {
    let signature = match signing {
        Signing::Genuine(seed) => sign_active(&key(seed)?, preimage.as_bytes())?,
        Signing::Forged(forgery) => {
            forgery.sign(&key(4)?, preimage.as_bytes(), SignatureContext::Active)?
        }
    };
    Ok(signature)
}

fn unsigned_request(verifier: &Identity) -> ChallengeRequest {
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
        verifier: did(verifier),
        subject: DID::from("scp:subject".to_owned()),
        verifier_signature: Vec::new(),
    }
}

fn request(verifier: &Identity, signing: Signing) -> TestResult<CompositeChallengeRequest> {
    let unsigned = unsigned_request(verifier);
    let signature = signed(signing, &challenge_request_preimage(&unsigned)?)?;
    Ok(CompositeChallengeRequest::new(unsigned, signature))
}

fn unsigned_response(subject: &Identity) -> ChallengeResponse {
    ChallengeResponse {
        challenge_id: [0x31; 32],
        request_digest: [0x33; 32],
        subject: did(subject),
        attempt: 1,
        outputs: vec![TestOutput {
            test_id: "t1".to_owned(),
            output: serde_json::json!({"a": 1}),
        }],
        subject_signature: Vec::new(),
    }
}

fn response(subject: &Identity, signing: Signing) -> TestResult<CompositeChallengeResponse> {
    let unsigned = unsigned_response(subject);
    let signature = signed(signing, &challenge_response_preimage(&unsigned)?)?;
    Ok(CompositeChallengeResponse::new(unsigned, signature))
}

fn unsigned_verification(verifier: &Identity) -> ChallengeVerification {
    ChallengeVerification {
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
    }
}

fn verification(
    verifier: &Identity,
    signing: Signing,
) -> TestResult<CompositeChallengeVerification> {
    let unsigned = unsigned_verification(verifier);
    let signature = signed(signing, &challenge_verification_preimage(&unsigned)?)?;
    Ok(CompositeChallengeVerification::new(unsigned, signature))
}

fn definition(
    definer: &Identity,
    signing: Signing,
) -> TestResult<CompositeSignedCapabilityDefinition> {
    let definition = CapabilityDefinition {
        capability_uri: format!("{}:capability:summarize/v1", definer.identifier),
        min_cases: MinCases::Total(3),
        pass_threshold_bps: 9000,
        max_retries: 2,
        cooldown_secs: 60,
        description: "summarizes".to_owned(),
    };
    let definer_signature = signed(signing, &capability_definition_preimage(&definition)?)?;
    Ok(CompositeSignedCapabilityDefinition::new(
        definition,
        definer_signature,
    ))
}

/// The four records signed as `signing` says by `party`, each judged against
/// `party`'s state.
fn verdicts(party: &Identity, signing: Signing) -> TestResult<[Result<(), ClassArmError>; 4]> {
    let state = party.resolved()?;
    let now = SystemTime::now();
    Ok([
        verify_challenge_request_composite(&request(party, signing)?, &state, now),
        verify_challenge_response_composite(&response(party, signing)?, &state, now),
        verify_challenge_verification_composite(&verification(party, signing)?, &state, now),
        verify_capability_definition_composite(&definition(party, signing)?, &state, now),
    ])
}

const REFUSED: Result<(), ClassArmError> = Err(ClassArmError::SignatureInvalid);

#[test]
fn challenge_current_key_accepted() -> TestResult {
    assert_eq!(
        verdicts(&party()?, Signing::Genuine(4))?,
        [Ok(()), Ok(()), Ok(()), Ok(())]
    );
    Ok(())
}

#[test]
fn challenge_retired_key_rejected() -> TestResult {
    assert_eq!(verdicts(&party()?, Signing::Genuine(2))?, [REFUSED; 4]);
    Ok(())
}

#[test]
fn challenge_signature_over_digest_rejected() -> TestResult {
    assert_eq!(
        verdicts(&party()?, Signing::Forged(Forgery::OverDigest))?,
        [REFUSED; 4]
    );
    Ok(())
}

#[test]
fn challenge_signature_under_other_context_rejected() -> TestResult {
    assert_eq!(
        verdicts(&party()?, Signing::Forged(Forgery::OtherContext))?,
        [REFUSED; 4]
    );
    Ok(())
}

#[test]
fn challenge_p384_part_alone_rejected() -> TestResult {
    assert_eq!(
        verdicts(&party()?, Signing::Forged(Forgery::P384Only))?,
        [REFUSED; 4]
    );
    Ok(())
}

#[test]
fn challenge_request_under_another_identity_refused() -> TestResult {
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_challenge_request_composite(
            &request(&party()?, Signing::Genuine(4))?,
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
    let mut altered = response(&subject, Signing::Genuine(4))?;
    altered.outputs = vec![TestOutput {
        test_id: "t1".to_owned(),
        output: serde_json::json!({"a": 2}),
    }];
    assert_eq!(
        verify_challenge_response_composite(&altered, &subject.resolved()?, SystemTime::now()),
        REFUSED
    );
    Ok(())
}

/// A protocol URI names no definer, so no definition under it verifies.
#[test]
fn capability_definition_under_protocol_uri_refused() -> TestResult {
    let definer = party()?;
    let mut signed = definition(&definer, Signing::Genuine(4))?;
    signed.definition.capability_uri = "scp:capability:schema-validation/v1".to_owned();
    assert_eq!(
        verify_capability_definition_composite(&signed, &definer.resolved()?, SystemTime::now()),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// The composite signed definition decodes only a 4,732-byte signature
/// field.
#[test]
fn capability_definition_64_byte_signature_refused_on_decode() -> TestResult {
    let signed = definition(&party()?, Signing::Genuine(4))?;
    refuses_a_64_byte_signature(&signed, "definer_signature")
}

/// The composite form signs the bytes whose SHA-256 is the production
/// form's [`CapabilityDefinition::digest`], so both forms share one
/// preimage builder.
#[test]
fn capability_definition_preimage_is_the_production_digest_preimage() -> TestResult {
    use sha2::Digest as _;
    let signed = definition(&party()?, Signing::Genuine(4))?;
    let preimage = capability_definition_preimage(&signed.definition)?;
    let digest: [u8; 32] = sha2::Sha256::digest(preimage.as_bytes()).into();
    assert_eq!(digest, signed.definition.digest()?);
    Ok(())
}

/// `signed` round-trips through JSON, and the same JSON with `field` set to
/// a 64-byte signature, the production Ed25519 length, in either the text
/// form or the byte-array form main writes, is refused on decode.
fn refuses_a_64_byte_signature<T>(signed: &T, field: &str) -> TestResult
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    use base64::Engine as _;
    let json = serde_json::to_value(signed)?;
    assert_eq!(&serde_json::from_value::<T>(json.clone())?, signed);
    let short_text = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x5a; 64]);
    for short in [
        serde_json::Value::String(short_text),
        serde_json::Value::Array(vec![serde_json::json!(0x5a); 64]),
    ] {
        let mut bad = json.clone();
        bad[field] = short;
        assert!(serde_json::from_value::<T>(bad).is_err(), "{field}");
    }
    Ok(())
}

/// Each composite challenge record decodes only a 4,732-byte signature
/// field.
#[test]
fn challenge_records_refuse_a_64_byte_signature_on_decode() -> TestResult {
    let party = party()?;
    refuses_a_64_byte_signature(&request(&party, Signing::Genuine(4))?, "verifier_signature")?;
    refuses_a_64_byte_signature(&response(&party, Signing::Genuine(4))?, "subject_signature")?;
    refuses_a_64_byte_signature(
        &verification(&party, Signing::Genuine(4))?,
        "verifier_signature",
    )
}

/// Each composite record signs main's preimage of the same fields: the
/// field moves in `new` and back in `unsigned` lose and alter nothing, so
/// the preimage's SHA-256 is main's digest `D`, `D_r` or `D_v`.
#[test]
fn challenge_records_sign_the_production_preimages() -> TestResult {
    use sha2::Digest as _;
    let party = party()?;
    let digest =
        |preimage: SignedPreimage| -> [u8; 32] { sha2::Sha256::digest(preimage.as_bytes()).into() };
    let request = request(&party, Signing::Genuine(4))?;
    assert_eq!(request.unsigned(), unsigned_request(&party));
    assert_eq!(
        digest(request.signing_preimage()?),
        crate::trust::challenge::challenge_request_signing_digest(&unsigned_request(&party))?
    );
    let response = response(&party, Signing::Genuine(4))?;
    assert_eq!(response.unsigned(), unsigned_response(&party));
    assert_eq!(
        response.signing_preimage()?.as_bytes(),
        challenge_response_preimage(&unsigned_response(&party))?.as_bytes()
    );
    let verification = verification(&party, Signing::Genuine(4))?;
    assert_eq!(verification.unsigned(), unsigned_verification(&party));
    assert_eq!(
        verification.signing_preimage()?.as_bytes(),
        challenge_verification_preimage(&unsigned_verification(&party))?.as_bytes()
    );
    Ok(())
}
