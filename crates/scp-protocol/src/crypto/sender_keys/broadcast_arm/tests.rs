//! SCP-407 criterion 5: a broadcast envelope signed under P-256 verifies
//! under the broadcast arm (`09-security-model.md` §9.7.1, "The boundary in
//! a broadcast context"), and the content binding holds under it.

use std::time::{Duration, SystemTime};

use scp_crypto::p256::sign_prehash_rfc6979;

use super::*;
use crate::crypto::sender_keys::broadcast::{
    BroadcastKey, SealBroadcastParams, encrypt_broadcast, generate_broadcast_key,
    generate_broadcast_nonce, seal_broadcast,
};
use crate::test_kel::{Identity, TestResult, incept, key, point};

const CONTEXT: &str = "ctx:broadcast-arm";

/// Alice after one rotation: key 2 `Superseded`, key 4 her `#active`.
fn alice() -> TestResult<(Identity, [u8; 32])> {
    let before = incept(1, 2, 3)?;
    let inception = before.head;
    Ok((before.rotate(4)?, inception))
}

/// An envelope from `author` encrypted under `broadcast` and signed by the
/// key `seed` names, as the send path of `05-contexts.md` §5.14.5 orders it.
fn envelope(broadcast: &BroadcastKey, seed: u8, payload: &[u8]) -> TestResult<BroadcastEnvelope> {
    let nonce = generate_broadcast_nonce();
    let encrypted_content = encrypt_broadcast(broadcast, payload, &nonce, CONTEXT, 1)?;
    let digest = broadcast_envelope_digest(&SigningPayloadFields {
        version: crate::envelope::SCP_PROTOCOL_VERSION,
        context_id: CONTEXT,
        author_did: broadcast.author_did(),
        sequence: 1,
        key_epoch: broadcast.epoch(),
        timestamp: 1_700_000_000_000,
        nonce: &nonce,
        encrypted_content: &encrypted_content,
        provenance: None,
    })?;
    let signature = sign_prehash_rfc6979(&key(seed), digest.as_bytes())?;
    Ok(seal_broadcast(
        broadcast,
        encrypted_content,
        &nonce,
        &SealBroadcastParams {
            context_id: CONTEXT,
            sequence: 1,
            timestamp: 1_700_000_000_000,
            provenance: None,
            signature,
        },
    )?)
}

fn now() -> SystemTime {
    SystemTime::now()
}

const NO_BOUNDARY: Result<ContentVerdict, ClassArmError> = Ok(ContentVerdict::Invalid {
    cause: ContentInvalidCause::NoBoundary,
});

/// The step an advance of `author` for `context` records, signed by the
/// key `seed` names and verified under the attestation arm.
fn signed_step(
    author: &Identity,
    seed: u8,
    context: &str,
    epoch: u64,
    last_sequence: u64,
    drop_event: Option<&[u8; 32]>,
) -> TestResult<BroadcastStep> {
    let author_did = author.identifier.to_string();
    let fields = BroadcastEpochAdvanceFields {
        context_id: context,
        author_did: &author_did,
        epoch,
        bound_epoch: 3,
        last_sequence,
        drop_event,
    };
    let signature = sign_prehash_rfc6979(
        &key(seed),
        broadcast_epoch_advance_digest(&fields)?.as_bytes(),
    )?;
    Ok(verify_broadcast_epoch_advance(
        &fields,
        &signature,
        &author.identifier,
        &author.resolved()?,
        now(),
    )?)
}

/// The step of Alice's advance at her rotation: signed by her current key 4,
/// naming her rotation event, the event that dropped key 2.
fn step(
    alice: &Identity,
    context: &str,
    epoch: u64,
    last_sequence: u64,
) -> TestResult<BroadcastStep> {
    signed_step(alice, 4, context, epoch, last_sequence, Some(&alice.head))
}

/// Key 2, `#active` at Alice's inception.
fn retired(inception: [u8; 32]) -> [RetiredAuthorKey; 1] {
    [RetiredAuthorKey {
        key: point(2),
        held_at: inception,
    }]
}

#[test]
fn an_envelope_under_the_current_key_is_valid() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &alice.resolved()?,
            now(),
            &[],
            &[]
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

/// A broadcast-key holder re-encrypts chosen plaintext under the author's
/// nonce and AAD; the author's P-256 signature no longer covers it.
#[test]
fn swapped_content_under_the_current_key_has_no_boundary() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let mut sealed = envelope(&broadcast, 4, b"author's words")?;
    sealed.encrypted_content =
        encrypt_broadcast(&broadcast, b"holder's words", &sealed.nonce, CONTEXT, 1)?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &alice.resolved()?,
            now(),
            &[],
            &[]
        ),
        NO_BOUNDARY
    );
    Ok(())
}

/// The envelope carries sequence 1 under `key_epoch` E. Below a step at
/// E + 1 it is accepted when the advance records sequence 1 or more, and
/// rejected when the advance records sequence 0, as a holder of the retired
/// key minting a later chunk would produce it.
#[test]
fn a_retired_key_is_ordered_against_the_recorded_sequence() -> TestResult {
    let (alice, inception) = alice()?;
    let state = alice.resolved()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let above = broadcast.epoch() + 1;
    for recorded in [1, 2] {
        assert_eq!(
            verify_broadcast_envelope(
                &sealed,
                &alice.identifier,
                &state,
                now(),
                &retired(inception),
                &[step(&alice, CONTEXT, above, recorded)?],
            ),
            Ok(ContentVerdict::Valid)
        );
    }
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &state,
            now(),
            &retired(inception),
            &[step(&alice, CONTEXT, above, 0)?],
        ),
        Err(ClassArmError::AfterBoundary)
    );
    // A chunk whose `key_epoch` is the step itself is not below it.
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &state,
            now(),
            &retired(inception),
            &[step(&alice, CONTEXT, broadcast.epoch(), 1)?],
        ),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

/// With no distribution recording the step, or only one for another
/// context, a retired key's chunk is `Invalid{NoBoundary}`, and so is a
/// chunk under a key the subscriber lists nowhere.
#[test]
fn a_retired_key_without_a_step_has_no_boundary() -> TestResult {
    let (alice, inception) = alice()?;
    let state = alice.resolved()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let elsewhere = step(&alice, "ctx:another", broadcast.epoch() + 1, 1)?;
    for (listed, steps) in [
        (retired(inception).to_vec(), Vec::new()),
        (retired(inception).to_vec(), vec![elsewhere.clone()]),
        (Vec::new(), vec![elsewhere]),
    ] {
        assert_eq!(
            verify_broadcast_envelope(&sealed, &alice.identifier, &state, now(), &listed, &steps),
            NO_BOUNDARY
        );
    }
    Ok(())
}

/// An advance signed by the retired key does not verify under the
/// attestation arm, so its holder cannot record a step of its own.
#[test]
fn an_advance_under_the_retired_key_is_refused() -> TestResult {
    let (alice, _) = alice()?;
    let author_did = alice.identifier.to_string();
    let fields = BroadcastEpochAdvanceFields {
        context_id: CONTEXT,
        author_did: &author_did,
        epoch: 9,
        bound_epoch: 3,
        last_sequence: 1_000,
        drop_event: Some(&alice.head),
    };
    let signature =
        sign_prehash_rfc6979(&key(2), broadcast_epoch_advance_digest(&fields)?.as_bytes())?;
    assert_eq!(
        verify_broadcast_epoch_advance(
            &fields,
            &signature,
            &alice.identifier,
            &alice.resolved()?,
            now()
        ),
        Err(ClassArmError::SignatureInvalid)
    );
    Ok(())
}

#[test]
fn a_stale_state_leaves_the_envelope_unverified() -> TestResult {
    let (alice, _) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &alice.resolved()?,
            now() + Duration::from_secs(301),
            &[],
            &[]
        ),
        Ok(ContentVerdict::Unverified {
            reason: UnverifiedReason::NoFreshKeyState
        })
    );
    Ok(())
}

#[test]
fn an_envelope_naming_another_author_is_refused() -> TestResult {
    let (alice, _) = alice()?;
    let bob = incept(5, 6, 7)?;
    let broadcast = generate_broadcast_key(&bob.identifier.to_string());
    let sealed = envelope(&broadcast, 4, b"post")?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &alice.resolved()?,
            now(),
            &[],
            &[]
        ),
        Err(ClassArmError::Key(AnchoredKeyError::IdentityMismatch))
    );
    Ok(())
}

/// A block's advance records no identity-key rotation, so it names no drop
/// event: paired with nothing, key 2's chunk has no boundary, and beside the
/// rotation's own advance the narrower rotation step still governs. Check
/// N1's input: retired at step 5 with sequence 100, a later block advance at
/// step 9 with sequence 300, and a chunk at `key_epoch` 1, sequence 1 that
/// only the block step would admit once the rotation recorded sequence 0.
#[test]
fn a_later_advance_is_not_paired_with_an_earlier_key() -> TestResult {
    let (alice, inception) = alice()?;
    let state = alice.resolved()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let block = signed_step(&alice, 4, CONTEXT, 9, 300, None)?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &state,
            now(),
            &retired(inception),
            std::slice::from_ref(&block),
        ),
        NO_BOUNDARY
    );
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &state,
            now(),
            &retired(inception),
            &[block, step(&alice, CONTEXT, 5, 0)?],
        ),
        Err(ClassArmError::AfterBoundary)
    );
    Ok(())
}

/// The advance at Alice's rotation, naming the event that dropped key 2,
/// orders key 2's chunk.
#[test]
fn the_rotations_own_advance_is_accepted() -> TestResult {
    let (alice, inception) = alice()?;
    let broadcast = generate_broadcast_key(&alice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    assert_eq!(
        verify_broadcast_envelope(
            &sealed,
            &alice.identifier,
            &alice.resolved()?,
            now(),
            &retired(inception),
            &[step(&alice, CONTEXT, 5, 100)?],
        ),
        Ok(ContentVerdict::Valid)
    );
    Ok(())
}

/// After a second rotation, an advance naming the event that dropped key 4,
/// or a digest on no event of the chain, is no step for key 2.
#[test]
fn an_advance_naming_another_drop_event_is_refused() -> TestResult {
    let (once, inception) = alice()?;
    let first_drop = once.head;
    let twice = once.rotate(5)?;
    let broadcast = generate_broadcast_key(&twice.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let state = twice.resolved()?;
    let verdict = |drop_event: &[u8; 32]| -> TestResult<Result<ContentVerdict, ClassArmError>> {
        Ok(verify_broadcast_envelope(
            &sealed,
            &twice.identifier,
            &state,
            now(),
            &retired(inception),
            &[signed_step(&twice, 5, CONTEXT, 5, 100, Some(drop_event))?],
        ))
    };
    assert_eq!(verdict(&first_drop)?, Ok(ContentVerdict::Valid));
    assert_eq!(verdict(&twice.head)?, NO_BOUNDARY);
    assert_eq!(verdict(&[0x42; 32])?, NO_BOUNDARY);
    Ok(())
}

/// A `CommitmentRollover` after the rotation carries no key list, so its
/// position's snapshot is the rotation's and still lists key 2
/// `Superseded`; it drops no key, so an advance naming it is no step for
/// key 2, while the advance naming the rotation still orders key 2's chunk.
#[test]
fn an_advance_naming_a_commitment_rollover_has_no_boundary() -> TestResult {
    let (rotated, inception) = alice()?;
    let rotation = rotated.head;
    let rolled = rotated.rollover(9)?;
    let broadcast = generate_broadcast_key(&rolled.identifier.to_string());
    let sealed = envelope(&broadcast, 2, b"before rotation")?;
    let state = rolled.resolved()?;
    assert!(
        state
            .keys_at(&rolled.head)?
            .iter()
            .any(|entry| entry.key == point(2) && entry.condition != KeyCondition::Current)
    );
    let verdict = |drop_event: &[u8; 32]| -> TestResult<Result<ContentVerdict, ClassArmError>> {
        Ok(verify_broadcast_envelope(
            &sealed,
            &rolled.identifier,
            &state,
            now(),
            &retired(inception),
            &[signed_step(&rolled, 4, CONTEXT, 5, 100, Some(drop_event))?],
        ))
    };
    assert_eq!(verdict(&rolled.head)?, NO_BOUNDARY);
    assert_eq!(verdict(&rotation)?, Ok(ContentVerdict::Valid));
    Ok(())
}
