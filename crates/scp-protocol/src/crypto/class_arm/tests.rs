//! SCP-407 criterion 11: each class arm under a chain whose `KeyState` at
//! sequence 1 lists key 2 `Superseded` and installs key 4 as `#active`
//! (`crate::test_kel`: `incept(1, 2, 3)?.rotate(4)?`).

use std::time::{Duration, SystemTime};

use super::*;
use crate::crypto::canonical::CanonicalField;
use crate::crypto::forgeries::{Forgery, sign_active};
use crate::test_kel::{Identity, TestResult, incept, key};

/// The preimage every test signs.
fn digest() -> TestResult<SignedPreimage> {
    Ok(SignedPreimage::canonical(
        "SCP-CLASS-ARM-TEST:",
        &[CanonicalField::VarBytes(b"artifact")],
    )?)
}

/// The preimage signed by the key `seed` names, as an `#active` key.
fn signed_by(seed: u8) -> TestResult<ScpSignature> {
    sign_active(&key(seed)?, digest()?.as_bytes())
}

/// PQ-014 criterion 1: every arm refuses `forgery`, made by the key the arm
/// reads (`09-security-model.md` §9.5). The first verdicts are the genuine
/// signatures'.
fn arms_refuse_by_the_key_they_read(forgery: Forgery) -> TestResult {
    let (alice, inception) = rotated()?;
    let state = alice.resolved()?;
    let preimage = digest()?;
    let attestation = |signature: &ScpSignature| {
        verify_attestation_arm(&alice.identifier, &state, now(), &preimage, signature)
    };
    let anchored = |signature: &ScpSignature| {
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            now(),
            &inception,
            FirstSeen::NOT_RECORDED,
            &preimage,
            signature,
        )
    };
    let content = |signature: &ScpSignature| {
        verify_content_arm(
            &alice.identifier,
            &state,
            now(),
            &[],
            0,
            &preimage,
            signature,
        )
    };
    assert_eq!(attestation(&signed_by(4)?), Ok(()));
    assert_eq!(anchored(&signed_by(2)?), Ok(()));
    assert_eq!(content(&signed_by(4)?), Ok(ContentVerdict::Valid));
    let current = forgery.sign(&key(4)?, preimage.as_bytes(), SignatureContext::Active)?;
    let first = forgery.sign(&key(2)?, preimage.as_bytes(), SignatureContext::Active)?;
    assert_eq!(
        attestation(&current),
        Err(ClassArmError::SignatureInvalid),
        "{forgery:?}"
    );
    assert_eq!(
        anchored(&first),
        Err(ClassArmError::SignatureInvalid),
        "{forgery:?}"
    );
    assert_eq!(
        content(&current),
        Ok(ContentVerdict::Invalid {
            cause: ContentInvalidCause::NoBoundary
        }),
        "{forgery:?}"
    );
    Ok(())
}

/// Every arm refuses a signature over the preimage's SHA-256.
#[test]
fn arms_refuse_signature_over_digest() -> TestResult {
    arms_refuse_by_the_key_they_read(Forgery::OverDigest)
}

/// Every arm refuses a signature under another context string.
#[test]
fn arms_refuse_signature_under_other_context_string() -> TestResult {
    arms_refuse_by_the_key_they_read(Forgery::OtherContext)
}

/// Every arm refuses a signature whose P-384 part alone verifies.
#[test]
fn arms_refuse_signature_p384_part_only() -> TestResult {
    arms_refuse_by_the_key_they_read(Forgery::P384Only)
}

/// The identity before the rotation, and its inception digest.
fn rotated() -> TestResult<(Identity, [u8; 32])> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    Ok((before.rotate(4)?, inception))
}

/// The verification instant: every state `Identity::resolved` builds is
/// fresh at it.
fn now() -> SystemTime {
    SystemTime::now()
}

/// An instant at which a state resolved now is no longer fresh (§9.18.7,
/// 300 s).
fn stale() -> SystemTime {
    SystemTime::now() + Duration::from_secs(301)
}

fn watched(attested_at: [u8; 32], boundary: Option<u64>) -> TestResult<Vec<WatchedKey>> {
    Ok(vec![WatchedKey {
        key: key(2)?.public_key(),
        attested_at,
        boundary,
    }])
}

#[test]
fn attestation_arm_rejects_superseded_key() -> TestResult {
    let (alice, _) = rotated()?;
    assert_eq!(
        verify_attestation_arm(
            &alice.identifier,
            &alice.resolved()?,
            now(),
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
            now(),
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
            now(),
            &watched(inception, Some(7))?,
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
            now(),
            &watched(inception, Some(7))?,
            7,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

/// Content outside the group under a watched key the history recorded no
/// boundary for is `Invalid{NoBoundary}`, whether the state lists the key
/// `Superseded` or `Compromised`; the current key verifies whatever the
/// watched set holds.
#[test]
fn content_arm_watched_key_without_boundary_has_no_boundary() -> TestResult {
    let no_boundary = Ok(ContentVerdict::Invalid {
        cause: ContentInvalidCause::NoBoundary,
    });
    let (superseded, inception) = rotated()?;
    let before = incept(1, 2, 3)?;
    let compromised_inception = before.head;
    let compromised = before.rotate_dropping(4, KeyCondition::Compromised)?;
    for (alice, inception) in [
        (&superseded, inception),
        (&compromised, compromised_inception),
    ] {
        let state = alice.resolved()?;
        assert_eq!(
            verify_content_arm(
                &alice.identifier,
                &state,
                now(),
                &watched(inception, None)?,
                1_000,
                &digest()?,
                &signed_by(2)?
            ),
            no_boundary
        );
        assert_eq!(
            verify_content_arm(
                &alice.identifier,
                &state,
                now(),
                &watched(inception, None)?,
                1_000,
                &digest()?,
                &signed_by(4)?
            ),
            Ok(ContentVerdict::Valid)
        );
    }
    Ok(())
}

/// A watched entry that verifies but is not `#active` at its position, or
/// names a position off the chain, is skipped for a later entry that is.
#[test]
fn content_arm_skips_an_unheld_entry_for_a_held_one() -> TestResult {
    let (alice, inception) = rotated()?;
    let state = alice.resolved()?;
    for unheld in [alice.head, [9; 32]] {
        let entries = [
            WatchedKey {
                key: key(2)?.public_key(),
                attested_at: unheld,
                boundary: Some(7),
            },
            WatchedKey {
                key: key(2)?.public_key(),
                attested_at: inception,
                boundary: Some(7),
            },
        ];
        assert_eq!(
            verify_content_arm(
                &alice.identifier,
                &state,
                now(),
                &entries,
                6,
                &digest()?,
                &signed_by(2)?
            ),
            Ok(ContentVerdict::Valid)
        );
    }
    Ok(())
}

/// A head that lists no `Current` `#active` key verifies nothing under the
/// current-key check, so the arm goes on to the watched keys. A resolved
/// state always lists one (§9.7.4.2 R3), so the check is tested on its key
/// list.
#[test]
fn a_key_list_with_no_current_active_key_verifies_nothing() -> TestResult {
    let (alice, inception) = rotated()?;
    let signature = signed_by(2)?;
    assert!(!current_active_verifies(&[], &digest()?, &signature));
    let at_inception = alice.resolved()?.keys_at(&inception)?;
    assert!(current_active_verifies(
        &at_inception,
        &digest()?,
        &signature
    ));
    let superseded: Vec<KeyEntry> = at_inception
        .into_iter()
        .map(|entry| KeyEntry {
            condition: KeyCondition::Superseded,
            ..entry
        })
        .collect();
    assert!(!current_active_verifies(
        &superseded,
        &digest()?,
        &signature
    ));
    Ok(())
}

/// Each arm checks the state's freshness itself: the attestation and the
/// log-anchored arms reject a state older than §9.18.7's bound, and the
/// content arm reports it `Unverified{NoFreshKeyState}`.
#[test]
fn arms_refuse_a_stale_state() -> TestResult {
    let (alice, inception) = rotated()?;
    let state = alice.resolved()?;
    assert_eq!(
        verify_attestation_arm(
            &alice.identifier,
            &state,
            stale(),
            &digest()?,
            &signed_by(4)?
        ),
        Err(ClassArmError::StaleKeyState)
    );
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            stale(),
            &inception,
            FirstSeen::NOT_RECORDED,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::StaleKeyState)
    );
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &state,
            stale(),
            &[],
            0,
            &digest()?,
            &signed_by(4)?
        ),
        Ok(ContentVerdict::Unverified {
            reason: UnverifiedReason::NoFreshKeyState
        })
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
            now(),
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
            now(),
            &[WatchedKey {
                key: key(2)?.public_key(),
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
            now(),
            &inception,
            FirstSeen::NOT_RECORDED,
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
            now(),
            &alice.head,
            FirstSeen::NOT_RECORDED,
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
            now(),
            &[9; 32],
            FirstSeen::NOT_RECORDED,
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
            now(),
            &inception,
            FirstSeen::NOT_RECORDED,
            &digest()?,
            &signed_by(2)?
        ),
        Err(ClassArmError::CompromisedWithoutFirstSeen { from: 1 })
    );
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            now(),
            &inception,
            FirstSeen::recorded_before_compromise(),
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
        verify_attestation_arm(&alice.identifier, &state, now(), &digest()?, &signed_by(4)?),
        mismatch
    );
    assert_eq!(
        verify_log_anchored_arm(
            &alice.identifier,
            &state,
            now(),
            &inception,
            FirstSeen::NOT_RECORDED,
            &digest()?,
            &signed_by(2)?
        ),
        mismatch
    );
    assert_eq!(
        verify_content_arm(
            &alice.identifier,
            &state,
            now(),
            &[],
            0,
            &digest()?,
            &signed_by(4)?
        ),
        mismatch.map(|()| ContentVerdict::Valid)
    );
    Ok(())
}
