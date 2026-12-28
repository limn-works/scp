//! PQ-014 criterion 1 and SCP-407 criterion 6: a trust attestation verifies
//! under the issuer's current key and not under a retired one, and refuses
//! the three forgeries of `crate::crypto::forgeries`.

use std::time::SystemTime;

use scp_crypto::SignatureContext;

use super::*;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::{AttestationType, RevocationStatus};

fn issuer() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn unsigned(issuer: &Identity) -> Attestation {
    Attestation {
        id: "att-composite".to_owned(),
        attestation_type: AttestationType::Endorsement,
        issuer: issuer.identifier.to_string().into(),
        subject: "scp:subject".into(),
        claim: serde_json::json!({"skill": "rust"}),
        evidence: None,
        issued_at: 1_000,
        expires_at: None,
        renewal_interval: None,
        renewed_at: None,
        revocation_status: RevocationStatus::Active,
        signature: Vec::new(),
    }
}

fn attestation(issuer: &Identity, seed: u8) -> TestResult<CompositeAttestation> {
    let unsigned = unsigned(issuer);
    let signature = sign_active(&key(seed)?, attestation_preimage(&unsigned)?.as_bytes())?;
    Ok(CompositeAttestation::new(unsigned, signature))
}

/// `forgery` of the current key's signature over the attestation.
fn forged(issuer: &Identity, forgery: Forgery) -> TestResult<ClassArmResult> {
    let unsigned = unsigned(issuer);
    let signature = forgery.sign(
        &key(4)?,
        attestation_preimage(&unsigned)?.as_bytes(),
        SignatureContext::Active,
    )?;
    let attestation = CompositeAttestation::new(unsigned, signature);
    Ok(verify_attestation_composite(
        &attestation,
        &issuer.resolved()?,
        SystemTime::now(),
    ))
}

type ClassArmResult = Result<(), ClassArmError>;

#[test]
fn attestation_current_key_accepted() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        verify_attestation_composite(
            &attestation(&issuer, 4)?,
            &issuer.resolved()?,
            SystemTime::now()
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn attestation_retired_key_rejected() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        verify_attestation_composite(
            &attestation(&issuer, 2)?,
            &issuer.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn attestation_altered_claim_rejected() -> TestResult {
    let issuer = issuer()?;
    let mut altered = attestation(&issuer, 4)?;
    altered.claim = serde_json::json!({"skill": "go"});
    assert_eq!(
        verify_attestation_composite(&altered, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn attestation_from_another_issuer_state_refused() -> TestResult {
    let issuer = issuer()?;
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_attestation_composite(
            &attestation(&issuer, 4)?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// The composite envelope decodes only a 4,732-byte signature field: a
/// 64-byte signature, the Ed25519 and retired P-256 length, is refused on
/// decode, and the signed envelope round-trips.
#[test]
fn attestation_64_byte_signature_refused_on_decode() -> TestResult {
    let signed = attestation(&issuer()?, 4)?;
    let json = serde_json::to_value(&signed)?;
    let decoded: CompositeAttestation = serde_json::from_value(json.clone())?;
    assert_eq!(decoded.signature, signed.signature);
    let mut short = json;
    short["signature"] = serde_json::Value::Array(vec![serde_json::json!(0); 64]);
    assert!(serde_json::from_value::<CompositeAttestation>(short).is_err());
    Ok(())
}

/// The composite envelope signs the production envelope's preimage, so
/// the two forms of one attestation name the same bytes.
#[test]
fn composite_attestation_signs_the_production_preimage() -> TestResult {
    let issuer = issuer()?;
    let signed = attestation(&issuer, 4)?;
    assert_eq!(
        signed.signing_preimage()?.as_bytes(),
        attestation_preimage(&unsigned(&issuer))?.as_bytes()
    );
    Ok(())
}

#[test]
fn attestation_signature_over_digest_rejected() -> TestResult {
    assert_eq!(
        forged(&issuer()?, Forgery::OverDigest)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn attestation_signature_under_other_context_rejected() -> TestResult {
    assert_eq!(
        forged(&issuer()?, Forgery::OtherContext)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn attestation_p384_part_alone_rejected() -> TestResult {
    assert_eq!(
        forged(&issuer()?, Forgery::P384Only)?,
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}
