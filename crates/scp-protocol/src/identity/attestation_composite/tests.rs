//! SCP-407 criterion 6: an identity link attestation verifies under the
//! issuer's current key and not under a retired one; PQ-014 criterion 1:
//! it refuses each of the three forgeries.

use std::borrow::Cow;
use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_did::DID;

use super::*;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::identity::attestation::{
    ATTESTATION_TYPE_IDENTITY_LINK, AttestationClaim, AttestationEvidence, VerificationMethod,
};
use crate::test_kel::{Identity, TestResult, incept, key};
use crate::trust::attestation::RevocationStatus;

fn issuer() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(4)
}

fn unsigned(issuer: &Identity) -> IdentityLinkAttestation {
    let did = DID::from(issuer.identifier.to_string());
    IdentityLinkAttestation {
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
    }
}

fn attestation(issuer: &Identity, seed: u8) -> TestResult<CompositeIdentityLinkAttestation> {
    let unsigned = unsigned(issuer);
    let signature = sign_active(&key(seed)?, identity_link_preimage(&unsigned)?.as_bytes())?;
    Ok(CompositeIdentityLinkAttestation::new(unsigned, signature))
}

#[test]
fn identity_link_current_key_accepted() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        verify_identity_link_composite(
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
        verify_identity_link_composite(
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
        verify_identity_link_composite(&altered, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn identity_link_under_another_issuer_state_refused() -> TestResult {
    let issuer = issuer()?;
    let other = incept(5, 6, 7)?;
    assert_eq!(
        verify_identity_link_composite(
            &attestation(&issuer, 4)?,
            &other.resolved()?,
            SystemTime::now()
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

fn refuses(forgery: Forgery) -> TestResult {
    let issuer = issuer()?;
    let unsigned = unsigned(&issuer);
    let preimage = identity_link_preimage(&unsigned)?;
    let forged = CompositeIdentityLinkAttestation::new(
        unsigned,
        forgery.sign(&key(4)?, preimage.as_bytes(), SignatureContext::Active)?,
    );
    assert_eq!(
        verify_identity_link_composite(&forged, &issuer.resolved()?, SystemTime::now()),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn identity_link_signature_over_digest_rejected() -> TestResult {
    refuses(Forgery::OverDigest)
}

#[test]
fn identity_link_signature_under_other_context_rejected() -> TestResult {
    refuses(Forgery::OtherContext)
}

#[test]
fn identity_link_p384_part_alone_rejected() -> TestResult {
    refuses(Forgery::P384Only)
}

/// The composite attestation decodes only a 4,732-byte signature field: a
/// 64-byte signature, the production Ed25519 length, is refused on decode,
/// and the signed attestation round-trips through `MessagePack`.
#[test]
fn identity_link_64_byte_signature_refused_on_decode() -> TestResult {
    let signed = attestation(&issuer()?, 4)?;
    let bytes = rmp_serde::to_vec_named(&signed)?;
    let decoded: CompositeIdentityLinkAttestation = rmp_serde::from_slice(&bytes)?;
    assert_eq!(decoded, signed);
    let mut json = serde_json::to_value(&signed)?;
    json["signature"] = serde_json::Value::Array(vec![serde_json::json!(0); 64]);
    assert!(serde_json::from_value::<CompositeIdentityLinkAttestation>(json).is_err());
    Ok(())
}

/// The composite form signs the production form's preimage, so the two
/// forms of one link name the same bytes.
#[test]
fn composite_identity_link_signs_the_production_preimage() -> TestResult {
    let issuer = issuer()?;
    assert_eq!(
        attestation(&issuer, 4)?.signing_preimage()?.as_bytes(),
        identity_link_preimage(&unsigned(&issuer))?.as_bytes()
    );
    Ok(())
}
