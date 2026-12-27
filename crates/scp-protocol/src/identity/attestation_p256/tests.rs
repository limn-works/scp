//! SCP-407 criterion 6: an identity link attestation verifies under the
//! issuer's current key and not under a retired one.

use std::borrow::Cow;
use std::time::SystemTime;

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::DID;

use super::*;
use crate::identity::attestation::{
    ATTESTATION_TYPE_IDENTITY_LINK, AttestationClaim, AttestationEvidence, VerificationMethod,
};
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::attestation::RevocationStatus;

fn issuer() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn attestation(issuer: &Identity, seed: u8) -> TestResult<IdentityLinkAttestation> {
    let did = DID::from(issuer.identifier.to_string());
    let mut attestation = IdentityLinkAttestation {
        id: IdentityLinkAttestation::compute_id(&did, "github", "octocat", 1_000),
        attestation_type: Cow::Borrowed(ATTESTATION_TYPE_IDENTITY_LINK),
        issuer: did.clone(),
        subject: did,
        issued_at: 1_000,
        expires_at: None,
        claim: AttestationClaim::new("github".to_owned(), "octocat".to_owned(), None),
        evidence: AttestationEvidence {
            method: VerificationMethod::Oauth,
            proof: "proof".to_owned(),
            verified_at: 1_000,
            verifier_did: None,
        },
        revocation_status: RevocationStatus::Active,
        signature: Vec::new(),
    };
    attestation.signature =
        sign_prehash_rfc6979(&key(seed), identity_link_digest(&attestation)?.as_bytes())?.to_vec();
    Ok(attestation)
}

#[test]
fn identity_link_current_key_accepted() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        verify_identity_link_p256(
            &attestation(&issuer, 4)?,
            &issuer.resolved()?,
            SystemTime::now()
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn identity_link_retired_key_rejected() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        verify_identity_link_p256(
            &attestation(&issuer, 2)?,
            &issuer.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn identity_link_altered_handle_rejected() -> TestResult {
    let issuer = issuer()?;
    let mut altered = attestation(&issuer, 4)?;
    altered.claim.platform_handle = "mallory".to_owned();
    assert_eq!(
        verify_identity_link_p256(&altered, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn identity_link_under_another_issuer_state_refused() -> TestResult {
    let issuer = issuer()?;
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_identity_link_p256(
            &attestation(&issuer, 4)?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}
