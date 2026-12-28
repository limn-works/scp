//! SCP-407: the `"SCP-KEY-DESTRUCTION-V1:"` signature covers the six fields
//! of `09-security-model.md` §9.5.2 and verifies under the log-anchored arm.

use std::time::SystemTime;

use scp_crypto::SignatureContext;

use super::{DestructionMethod, PlatformAttestation, PublishableKeyDestructionAttestation};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::class_arm::{ClassArmError, FirstSeen};
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::test_kel::{Identity, TestResult, incept, key};

fn proof(data: u8) -> PlatformAttestation {
    PlatformAttestation {
        attestation_data: vec![data; 16],
        platform: "android-keystore".to_owned(),
    }
}

/// Alice's record anchored at her inception, signed by key 2, her `#active`
/// key there, and the rotated identity whose state verifies it.
fn signed(
    method: DestructionMethod,
    platform: Option<PlatformAttestation>,
) -> TestResult<(Identity, PublishableKeyDestructionAttestation)> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    let alice = before.rotate(4)?;
    let mut record = PublishableKeyDestructionAttestation::new(
        "ctx:destroyed".to_owned(),
        alice.identifier.to_string(),
        1_700_000_000,
        inception,
        platform,
        method,
        Vec::new(),
    );
    record.signature = sign_active(&key(2)?, record.signing_digest()?.as_bytes())?
        .as_bytes()
        .to_vec();
    Ok((alice, record))
}

#[test]
fn a_signed_record_verifies_at_its_key_state_head() -> TestResult {
    let (alice, record) = signed(DestructionMethod::HardwareBacked, Some(proof(0xCD)))?;
    assert_eq!(
        record.verify_log_anchored(
            &alice.identifier,
            &alice.resolved()?,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn altering_the_platform_attestation_fails_the_signature() -> TestResult {
    let (alice, record) = signed(DestructionMethod::HardwareBacked, Some(proof(0xCD)))?;
    let state = alice.resolved()?;
    for altered in [None, Some(proof(0xCE))] {
        let mut forged = record.clone();
        forged.platform_attestation = altered;
        assert_eq!(
            forged.verify_log_anchored(
                &alice.identifier,
                &state,
                SystemTime::now(),
                FirstSeen::NOT_RECORDED
            ),
            Err(ClassArmError::SignatureInvalid)
        );
    }
    let (_, bare) = signed(DestructionMethod::HardwareBacked, None)?;
    let mut attached = bare;
    attached.platform_attestation = Some(proof(0xCD));
    assert_eq!(
        attached.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn altering_the_method_or_the_head_fails_the_signature() -> TestResult {
    let (alice, record) = signed(DestructionMethod::SoftwareOnly, None)?;
    let state = alice.resolved()?;
    let mut method = record.clone();
    method.method = DestructionMethod::HardwareBacked;
    assert_eq!(
        method.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    // Anchored at the rotation's head, where key 4 is `#active`: the record
    // signed by key 2 over that head fails, and signed by key 4 verifies, so
    // the verifier reads the key at the head the record names.
    let mut head = record;
    head.key_state_head = alice.head;
    head.signature = sign_active(&key(2)?, head.signing_digest()?.as_bytes())?
        .as_bytes()
        .to_vec();
    assert_eq!(
        head.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    head.signature = sign_active(&key(4)?, head.signing_digest()?.as_bytes())?
        .as_bytes()
        .to_vec();
    assert_eq!(
        head.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn a_record_naming_another_member_is_refused() -> TestResult {
    let (alice, mut record) = signed(DestructionMethod::SoftwareOnly, None)?;
    record.member_did = incept(5, 6, 7)?.identifier.to_string();
    assert_eq!(
        record.verify_log_anchored(
            &alice.identifier,
            &alice.resolved()?,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// PQ-014 criterion 1: `forgery` of key 2's signature over the record's
/// preimage fails the log-anchored arm.
fn a_record_under_forgery_fails_the_signature(forgery: Forgery) -> TestResult {
    let (alice, mut record) = signed(DestructionMethod::SoftwareOnly, None)?;
    let state = alice.resolved()?;
    let preimage = record.signing_digest()?;
    record.signature = forgery
        .sign(&key(2)?, preimage.as_bytes(), SignatureContext::Active)?
        .as_bytes()
        .to_vec();
    assert_eq!(
        record.verify_log_anchored(
            &alice.identifier,
            &state,
            SystemTime::now(),
            FirstSeen::NOT_RECORDED
        ),
        Err(ClassArmError::SignatureInvalid),
        "{forgery:?}"
    );
    Ok(())
}

/// A record signed over its preimage's SHA-256 fails the signature.
#[test]
fn a_record_signed_over_the_digest_fails_the_signature() -> TestResult {
    a_record_under_forgery_fails_the_signature(Forgery::OverDigest)
}

/// A record signed under another context string fails the signature.
#[test]
fn a_record_signed_under_another_context_string_fails_the_signature() -> TestResult {
    a_record_under_forgery_fails_the_signature(Forgery::OtherContext)
}

/// A record whose signature's P-384 part alone verifies fails the signature.
#[test]
fn a_record_whose_p384_part_alone_verifies_fails_the_signature() -> TestResult {
    a_record_under_forgery_fails_the_signature(Forgery::P384Only)
}
