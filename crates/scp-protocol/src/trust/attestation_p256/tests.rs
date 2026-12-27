//! SCP-407 criterion 6: a trust attestation verifies under the issuer's
//! current key and not under a retired one.

use std::time::SystemTime;

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::{AttestationType, RevocationStatus};

fn issuer() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn attestation(issuer: &Identity, seed: u8) -> TestResult<Attestation> {
    let mut attestation = Attestation {
        id: "att-p256".to_owned(),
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
    };
    attestation.signature =
        sign_prehash_rfc6979(&key(seed), attestation_digest(&attestation)?.as_bytes())?.to_vec();
    Ok(attestation)
}

#[test]
fn attestation_current_key_accepted() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        verify_attestation_p256(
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
        verify_attestation_p256(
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
        verify_attestation_p256(&altered, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn attestation_from_another_issuer_state_refused() -> TestResult {
    let issuer = issuer()?;
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_attestation_p256(
            &attestation(&issuer, 4)?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}
