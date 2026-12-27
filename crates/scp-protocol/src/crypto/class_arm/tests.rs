//! SCP-407 criterion 11: each class arm under a chain whose `KeyState` at
//! sequence 1 lists key 2 `Superseded` and installs key 4 as `#active`
//! (`crate::test_kel`: `incept(1, 2, 3)?.rotate(4)?`).

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
use crate::crypto::canonical::CanonicalField;
use crate::test_kel::{Identity, TestResult, incept, key, point};

/// The digest every test signs.
fn digest() -> TestResult<PreimageDigest> {
    Ok(PreimageDigest::canonical(
        "SCP-CLASS-ARM-TEST:",
        &[CanonicalField::VarBytes(b"artifact")],
    )?)
}

/// `digest` signed by the key `seed` names.
fn signed_by(seed: u8) -> TestResult<[u8; 64]> {
    Ok(sign_prehash_rfc6979(&key(seed), digest()?.as_bytes())?)
}

/// The identity before the rotation, and its inception digest.
fn rotated() -> TestResult<(Identity, [u8; 32])> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    Ok((before.rotate(4)?, inception))
}

fn watched(attested_at: [u8; 32], boundary: Option<u64>) -> Vec<WatchedKey> {
    vec![WatchedKey {
        key: point(2),
        attested_at,
        boundary,
    }]
}

#[test]
fn attestation_arm_rejects_superseded_key() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_attestation_arm(
            &alice.identifier,
            &alice.resolved()?,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn attestation_arm_accepts_current_key() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_attestation_arm(
            &alice.identifier,
            &alice.resolved()?,
            &digest()?,
            &signed_by(4)?
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn content_arm_accepts_superseded_key_before_boundary() -> TestResult {
    let (alice, inception) = rotated()?;
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &alice.resolved()?,
            &watched(inception, Some(7)),
            6,
            &digest()?,
            &signed_by(2)?
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

#[test]
fn content_arm_rejects_superseded_key_at_boundary() -> TestResult {
    let (alice, inception) = rotated()?;
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &alice.resolved()?,
            &watched(inception, Some(7)),
            7,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

/// A watched key the history never saw retired admits its content, and the
/// current key verifies whatever the watched set holds.
#[test]
fn content_arm_watched_key_without_boundary_and_current_key_are_valid() -> TestResult {
    let (alice, inception) = rotated()?;
    let state = alice.resolved()?;
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &state,
            &watched(inception, None),
            1_000,
            &digest()?,
            &signed_by(2)?
        ),
        Ok(ContentVerdict::Valid)
    );
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &state,
            &[],
            1_000,
            &digest()?,
            &signed_by(4)?
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

#[test]
fn content_arm_unwatched_key_has_no_boundary() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &alice.resolved()?,
            &[],
            6,
            &digest()?,
            &signed_by(2)?
        ),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        })
    );
    Ok(())
}

/// A watched key named at the rotation's position, where the chain lists it
/// `Superseded` and not `#active`, is refused as not held.
#[test]
fn content_arm_refuses_a_watched_key_not_active_at_its_position() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &alice.resolved()?,
            &[WatchedKey {
                key: point(2),
                attested_at: alice.head,
                boundary: None,
            }],
            6,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::KeyNotHeld)
    );
    Ok(())
}

#[test]
fn log_anchored_accepts_before_rotation() -> TestResult {
    let (alice, inception) = rotated()?;
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &alice.resolved()?,
            &inception,
            FirstSeen::NotRecorded,
            &digest()?,
            &signed_by(2)?
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn log_anchored_rejects_at_rotation() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &alice.resolved()?,
            &alice.head,
            FirstSeen::NotRecorded,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn log_anchored_rejects_off_chain() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &alice.resolved()?,
            &[9; 32],
            FirstSeen::NotRecorded,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::Key(AnchoredKeyError::HeadNotOnChain))
    );
    Ok(())
}

#[test]
fn log_anchored_compromised_needs_first_seen() -> TestResult {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    let alice = before.rotate_dropping(4, KeyCondition::Compromised)?;
    let state = alice.resolved()?;
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            &inception,
            FirstSeen::NotRecorded,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::CompromisedWithoutFirstSeen { from: 1 })
    );
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            &inception,
            FirstSeen::RecordedBeforeCompromise,
            &digest()?,
            &signed_by(2)?
        ),
        Ok(())
    );
    Ok(())
}

#[test]
fn arms_refuse_another_identity() -> TestResult {
    let (alice, inception) = rotated()?;
    let bob = incept(5, 6, 7)?;
    let state = bob.resolved()?;
    let mismatch = Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch));
    assert_eq!(
        verify_attestation_arm(&alice.identifier, &state, &digest()?, &signed_by(4)?),
        mismatch
    );
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            &inception,
            FirstSeen::NotRecorded,
            &digest()?,
            &signed_by(2)?
        ),
        mismatch
    );
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &state,
            &[],
            0,
            &digest()?,
            &signed_by(4)?
        ),
        mismatch.map(|()| ContentVerdict::Valid)
    );
    Ok(())
}
