//! `KeyHistoryAdvance` verification: the body codec, Inception, Attach,
//! ranking, status and the Commit bounds (§9.7.1; SCP-401 AC1).

use scp_kel::CheckStep;

use super::super::{MAX_KEY_ADVANCE_BYTES_PER_COMMIT, MAX_KEY_ADVANCES_PER_COMMIT, PositionShape};
use super::{
    Commit, Identity, KeyAdvanceError, KeyHistoryAdvance, Receivers, TestResult, body, committer,
    head_of, identity_x, incept, member, tail,
};
use crate::node::key_events::{KeyEventFrameError, encode_key_event_frame};

/// X's log to event 5, the fork point of every branch below.
fn prefix() -> TestResult<Identity> {
    identity_x(5)
}

/// A branch of `KeyState`s at 6, 7 and 8: it reveals nothing, so R6 ranks it
/// 3 against any branch from the prefix.
fn branch_t(prefix: &Identity) -> TestResult<Identity> {
    prefix.clone().rotate(20)?.rotate(21)?.rotate(22)
}

/// A `KeyState` at 6, then a `CommitmentRollover` at 7 that reveals the
/// commitment standing at 5 with a root signature: rank 1.
fn branch_h(prefix: &Identity) -> TestResult<Identity> {
    prefix.clone().rotate(30)?.rollover(31)
}

/// One `KeyState` at 6 installing `seed`'s key: rank 3.
fn branch_k(prefix: &Identity, seed: u8) -> TestResult<Identity> {
    prefix.clone().rotate(seed)
}

/// Receivers that hold `identity`'s log as X's position, X holding a leaf,
/// recorded by a Commit at epoch 1.
fn holding(identity: &Identity) -> TestResult<Receivers> {
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(
        1,
        &[identity.identifier],
        vec![tail(identity, 0)?],
    ))?;
    Ok(receivers)
}

/// The Commit at `epoch` carrying `advances`, X holding a leaf.
fn on_x(identity: &Identity, epoch: u64, advances: Vec<Vec<u8>>) -> Commit {
    Commit::at(epoch, &[identity.identifier], advances)
}

// ---------------------------------------------------------------------------
// The body
// ---------------------------------------------------------------------------

#[test]
fn advance_body_round_trips_and_refuses_bad_lengths() -> TestResult {
    let x = prefix()?;
    let body = body(&x, 0, 2)?;
    let advance = KeyHistoryAdvance::decode(&body)?;
    assert_eq!(advance.identifier(), x.identifier);
    assert_eq!(advance.frame().events().len(), 2);
    let frame = body.get(4..).ok_or("a body holds its prefix")?;
    assert_eq!(KeyHistoryAdvance::encode(frame)?, body);

    assert_eq!(
        KeyHistoryAdvance::decode(&body[..3]),
        Err(KeyAdvanceError::BodyTruncated { len: 3 })
    );
    let declared = u32::try_from(frame.len())?;
    let mut trailing = body.clone();
    trailing.push(0);
    assert_eq!(
        KeyHistoryAdvance::decode(&trailing),
        Err(KeyAdvanceError::BodyLength {
            declared,
            actual: frame.len() + 1,
        })
    );
    assert_eq!(
        KeyHistoryAdvance::decode(&body[..body.len() - 1]),
        Err(KeyAdvanceError::BodyLength {
            declared,
            actual: frame.len() - 1,
        })
    );
    let oversized = vec![0; MAX_KEY_ADVANCE_BYTES_PER_COMMIT + 1];
    assert_eq!(
        KeyHistoryAdvance::decode(&oversized),
        Err(KeyAdvanceError::AdvanceBytes {
            total: MAX_KEY_ADVANCE_BYTES_PER_COMMIT + 1,
        })
    );
    assert!(matches!(
        KeyHistoryAdvance::encode(&oversized),
        Err(KeyAdvanceError::AdvanceBytes { .. })
    ));
    Ok(())
}

/// "one non-empty key-event frame": a frame that declares no event is
/// refused by the §9.10.12 decoder, and so is one whose second unit repeats
/// the first, because its sequence is not the one the range puts there.
#[test]
fn empty_and_duplicated_frames_are_refused_by_the_decoder() -> TestResult {
    let x = prefix()?;
    let mut empty = vec![0x02];
    empty.extend_from_slice(x.identifier.as_bytes());
    empty.extend_from_slice(&[0; 20]);
    let mut receivers = Receivers::default();
    assert_eq!(
        receivers.commit(&on_x(&x, 1, vec![KeyHistoryAdvance::encode(&empty)?])),
        Err(KeyAdvanceError::Frame(KeyEventFrameError::NoEvents))
    );
    let unit = x.units().first().ok_or("an inception")?.as_slice();
    let frame = encode_key_event_frame(&x.identifier, 0, &[unit, unit])?;
    assert_eq!(
        receivers.commit(&on_x(&x, 1, vec![KeyHistoryAdvance::encode(&frame)?])),
        Err(KeyAdvanceError::Frame(
            KeyEventFrameError::SequenceMismatch {
                index: 1,
                expected: 1,
                found: 0,
            }
        ))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// AC1 tests 1 to 6
// ---------------------------------------------------------------------------

/// Test 1. Inception creates the position, Linear at the frame's last event,
/// staged at the sending epoch by the committer. Where X's position exists
/// and is held, a frame from 0 is refused as `ZeroSequenceOnHeld`, the
/// refusal §9.7.1 gives "a frame with `s` = 0 on a held position".
#[test]
fn inception_creates_a_position_and_a_held_one_refuses_sequence_zero() -> TestResult {
    let x = prefix()?;
    let mut receivers = Receivers::default();
    let leaves = receivers.commit(&on_x(&x, 3, vec![tail(&x, 0)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads(), [head_of(&x)?]);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert_eq!(position.contested_since(), None);
    assert!(position.presented().is_empty());
    assert_eq!(position.pending_since(), Some(3));
    assert_eq!(position.staged_by(), Some(&committer()));
    assert_eq!(leaves, vec![position.payload()?]);
    assert_eq!(
        receivers.commit(&on_x(&x, 4, vec![tail(&x, 0)?])),
        Err(KeyAdvanceError::ZeroSequenceOnHeld {
            identifier: x.identifier
        })
    );
    Ok(())
}

/// An inception frame served under another identifier recomputes to X's.
#[test]
fn inception_under_another_identifier_is_refused() -> TestResult {
    let x = prefix()?;
    let other = member(0x33);
    let unit = x.units().first().ok_or("an inception")?.as_slice();
    let frame = encode_key_event_frame(&other, 0, &[unit])?;
    let mut receivers = Receivers::default();
    assert_eq!(
        receivers.commit(&Commit::at(
            1,
            &[other],
            vec![KeyHistoryAdvance::encode(&frame)?]
        )),
        Err(KeyAdvanceError::IdentifierMismatch {
            identifier: other,
            recomputed: x.identifier,
        })
    );
    Ok(())
}

/// Test 2. An Extend of the head moves it to the frame's last event.
#[test]
fn extend_moves_the_head_to_the_frames_last_event() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let mut receivers = holding(&x)?;
    receivers.commit(&on_x(&x, 2, vec![body(&t, 6, 8)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads().len(), 1);
    assert_eq!(position.heads()[0].seq, 7);
    assert_eq!(position.shape(), PositionShape::Linear);
    receivers.commit(&on_x(&x, 3, vec![tail(&t, 8)?]))?;
    assert_eq!(receivers.position(&x.identifier)?.heads(), [head_of(&t)?]);
    Ok(())
}

/// Test 3. A frame past the head, and a frame for a position the context
/// does not hold, attach to no kept chain.
#[test]
fn a_frame_that_attaches_to_no_kept_chain_is_refused() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let mut receivers = holding(&x)?;
    assert_eq!(
        receivers.commit(&on_x(&x, 2, vec![tail(&t, 7)?])),
        Err(KeyAdvanceError::NoAttachment {
            identifier: x.identifier,
            seq: 7,
        })
    );
    let mut empty = Receivers::default();
    assert_eq!(
        empty.commit(&on_x(&x, 2, vec![tail(&t, 6)?])),
        Err(KeyAdvanceError::NoAttachment {
            identifier: x.identifier,
            seq: 6,
        })
    );
    Ok(())
}

/// Test 4. A signature that does not verify, a copy-level defect because
/// the event's digest does not bind it, refuses the advance; so does an
/// event whose predecessor is not the frame's previous event.
#[test]
fn an_event_that_fails_the_check_order_is_refused() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let h = branch_h(&x)?;
    let mut receivers = holding(&x)?;

    let mut forged = t.units().get(6).ok_or("event 6")?.clone();
    let last = forged.last_mut().ok_or("a signature")?;
    *last ^= 0x01;
    let frame = encode_key_event_frame(&x.identifier, 6, &[&forged])?;
    assert_eq!(
        receivers.commit(&on_x(&x, 2, vec![KeyHistoryAdvance::encode(&frame)?])),
        Err(KeyAdvanceError::EventInvalid {
            identifier: x.identifier,
            seq: 6,
            step: CheckStep::VerifiedCount,
        })
    );

    let t6 = t.units().get(6).ok_or("event 6")?.as_slice();
    let h7 = h.units().get(7).ok_or("event 7")?.as_slice();
    let frame = encode_key_event_frame(&x.identifier, 6, &[t6, h7])?;
    assert_eq!(
        receivers.commit(&on_x(&x, 2, vec![KeyHistoryAdvance::encode(&frame)?])),
        Err(KeyAdvanceError::EventInvalid {
            identifier: x.identifier,
            seq: 7,
            step: CheckStep::Header,
        })
    );
    assert_eq!(receivers.position(&x.identifier)?.heads(), [head_of(&x)?]);
    Ok(())
}

/// Test 5. X Linear at 9 takes its honest event 10 as an Extend, and no frame
/// built from event 10 afterwards makes the position Contested: as a
/// Divergence it equals the kept event, and as a re-presentation it starts
/// at 0 on a held position.
#[test]
fn no_frame_of_the_honest_event_contests_the_position() -> TestResult {
    let x9 = identity_x(9)?;
    let x10 = x9.clone().rotate(50)?;
    let mut receivers = holding(&x9)?;
    receivers.commit(&on_x(&x9, 2, vec![tail(&x10, 10)?]))?;
    let position = receivers.position(&x10.identifier)?;
    assert_eq!(position.heads(), [head_of(&x10)?]);
    assert_eq!(position.shape(), PositionShape::Linear);

    for from in 1..=10 {
        let refused = receivers.commit(&on_x(&x10, 3, vec![tail(&x10, from)?]));
        assert_eq!(
            refused,
            Err(KeyAdvanceError::FirstEventEqualsKept {
                identifier: x10.identifier,
                seq: u64::try_from(from)?,
            }),
            "frame from {from}"
        );
    }
    assert_eq!(
        receivers.commit(&on_x(&x10, 3, vec![tail(&x10, 0)?])),
        Err(KeyAdvanceError::ZeroSequenceOnHeld {
            identifier: x10.identifier
        })
    );
    assert_eq!(
        receivers.position(&x10.identifier)?.shape(),
        PositionShape::Linear
    );
    Ok(())
}

/// Test 6. A frame whose first event equals the held event at its sequence.
#[test]
fn a_first_event_equal_to_a_kept_event_is_refused() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let mut receivers = holding(&t)?;
    assert_eq!(
        receivers.commit(&on_x(&t, 2, vec![body(&t, 6, 9)?])),
        Err(KeyAdvanceError::FirstEventEqualsKept {
            identifier: t.identifier,
            seq: 6,
        })
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// AC1 tests 7 to 10 and 15: ranking and status
// ---------------------------------------------------------------------------

/// Test 7, the ranking trace. T (`KeyState`s at 6, 7, 8) reveals nothing,
/// and H (a `KeyState` at 6, a rollover at 7) reveals the commitment
/// standing at 5 with a root signature. Presenting H against held T records
/// H Linear, although T's head sequence is higher and both first events are
/// `KeyState`s; presenting T against held H proves nothing H lacks.
#[test]
fn ranking_trace_root_reveal_beats_a_longer_unrevealed_branch() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let h = branch_h(&x)?;

    let mut receivers = holding(&t)?;
    receivers.commit(&on_x(&t, 2, vec![tail(&h, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads(), [head_of(&h)?]);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert_eq!(position.contested_since(), None);

    let mut receivers = holding(&h)?;
    assert_eq!(
        receivers.commit(&on_x(&h, 2, vec![tail(&t, 6)?])),
        Err(KeyAdvanceError::NewHeadBeaten {
            identifier: x.identifier
        })
    );
    assert_eq!(receivers.position(&x.identifier)?.heads(), [head_of(&h)?]);
    Ok(())
}

/// Test 8. Two `KeyState`s at 6 tie at rank 3: the position records both
/// heads, in ascending digest order, Contested since the sending epoch.
#[test]
fn a_rank_three_tie_records_contested_since_the_sending_epoch() -> TestResult {
    let x = prefix()?;
    let a = branch_k(&x, 40)?;
    let b = branch_k(&x, 41)?;
    let mut receivers = holding(&a)?;
    let leaves = receivers.commit(&on_x(&a, 6, vec![tail(&b, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    let mut expected = vec![head_of(&a)?, head_of(&b)?];
    expected.sort_by_key(|pair| pair.event_digest);
    assert_eq!(position.heads(), expected);
    assert_eq!(position.shape(), PositionShape::Contested);
    assert_eq!(position.contested_since(), Some(6));
    assert_eq!(leaves, vec![position.payload()?]);

    // A third tied head keeps the epoch the contest began at.
    let c = branch_k(&x, 42)?;
    receivers.commit(&on_x(&a, 9, vec![tail(&c, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads().len(), 3);
    assert_eq!(position.contested_since(), Some(6));
    Ok(())
}

/// Test 9. A third branch that dominates both tied heads leaves one head,
/// Linear, and clears `contested_since`.
#[test]
fn a_dominating_branch_resolves_the_contest() -> TestResult {
    let x = prefix()?;
    let a = branch_k(&x, 40)?;
    let b = branch_k(&x, 41)?;
    let h = branch_h(&x)?;
    let mut receivers = holding(&a)?;
    receivers.commit(&on_x(&a, 6, vec![tail(&b, 6)?]))?;
    receivers.commit(&on_x(&a, 7, vec![tail(&h, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads(), [head_of(&h)?]);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert_eq!(position.contested_since(), None);
    Ok(())
}

/// Test 10. Eight tied heads are recorded; a ninth is refused; a branch
/// that dominates all eight is accepted and leaves one head.
#[test]
fn a_ninth_tied_head_is_refused_and_a_dominating_branch_is_not() -> TestResult {
    let x = prefix()?;
    let first = branch_k(&x, 40)?;
    let mut receivers = holding(&first)?;
    let others = (41..48)
        .map(|seed| tail(&branch_k(&x, seed)?, 6))
        .collect::<TestResult<Vec<_>>>()?;
    receivers.commit(&on_x(&x, 2, others))?;
    assert_eq!(receivers.position(&x.identifier)?.heads().len(), 8);

    assert_eq!(
        receivers.commit(&on_x(&x, 3, vec![tail(&branch_k(&x, 48)?, 6)?])),
        Err(KeyAdvanceError::TooManyHeads {
            identifier: x.identifier,
            count: 9,
        })
    );
    let h = branch_h(&x)?;
    receivers.commit(&on_x(&x, 3, vec![tail(&h, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads(), [head_of(&h)?]);
    assert_eq!(position.contested_since(), None);
    Ok(())
}

/// Test 15. An unadopted tie: member M, not X, commits the second branch,
/// and both receivers record X Contested.
#[test]
fn a_tie_another_member_commits_is_recorded_contested() -> TestResult {
    let x = prefix()?;
    let a = branch_k(&x, 40)?;
    let b = branch_k(&x, 41)?;
    let m = member(0x4D);
    let mut receivers = holding(&a)?;
    receivers.commit(&Commit {
        committer: m,
        invite: false,
        ..Commit::at(4, &[x.identifier, m], vec![tail(&b, 6)?])
    })?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.shape(), PositionShape::Contested);
    assert_eq!(position.contested_since(), Some(4));
    // X holds a leaf, so the advance stages nothing.
    assert_eq!(position.pending_since(), Some(1));
    Ok(())
}

// ---------------------------------------------------------------------------
// AC1 tests 11 to 14: the Commit
// ---------------------------------------------------------------------------

/// Test 11. Two advances for X apply in order, the second against the
/// position the first left, and derive one leaf; leaves follow each
/// identity's first advance.
#[test]
fn advances_apply_in_order_and_derive_one_leaf_per_identity() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let y = incept(4, 5, 6)?;
    let mut receivers = Receivers::default();
    let leaves = receivers.commit(&Commit::at(
        2,
        &[x.identifier, y.identifier],
        vec![body(&t, 0, 7)?, tail(&y, 0)?, tail(&t, 7)?],
    ))?;
    let x_position = receivers.position(&x.identifier)?;
    let y_position = receivers.position(&y.identifier)?;
    assert_eq!(x_position.heads(), [head_of(&t)?]);
    assert_eq!(leaves, vec![x_position.payload()?, y_position.payload()?]);

    // Out of order, the second frame attaches to nothing.
    let mut receivers = Receivers::default();
    assert!(matches!(
        receivers.commit(&Commit::at(
            2,
            &[x.identifier],
            vec![tail(&t, 7)?, body(&t, 0, 7)?],
        )),
        Err(KeyAdvanceError::NoAttachment { seq: 7, .. })
    ));
    Ok(())
}

/// Test 12. The count and the byte total are checked before any body is
/// decoded: these bodies are not frames, and the bounds refuse them first.
#[test]
fn the_commit_bounds_are_checked_before_any_body_is_decoded() {
    let mut receivers = Receivers::default();
    let fourteen = vec![vec![0xFF]; MAX_KEY_ADVANCES_PER_COMMIT + 1];
    assert_eq!(
        receivers.commit(&Commit::at(1, &[], fourteen)),
        Err(KeyAdvanceError::TooManyAdvances { count: 14 })
    );
    let half = MAX_KEY_ADVANCE_BYTES_PER_COMMIT / 2;
    let over = vec![vec![0xFF; half], vec![0xFF; half + 1]];
    assert_eq!(
        receivers.commit(&Commit::at(1, &[], over)),
        Err(KeyAdvanceError::AdvanceBytes { total: 131_073 })
    );
    // At the bounds the bodies are decoded, and the first is refused.
    let thirteen = vec![vec![0xFF]; MAX_KEY_ADVANCES_PER_COMMIT];
    assert_eq!(
        receivers.commit(&Commit::at(1, &[], thirteen)),
        Err(KeyAdvanceError::BodyTruncated { len: 1 })
    );
    let exact = vec![vec![0xFF; half], vec![0xFF; half]];
    assert!(matches!(
        receivers.commit(&Commit::at(1, &[], exact)),
        Err(KeyAdvanceError::BodyLength { .. })
    ));
}

/// Test 13. An advance for an identity that holds no leaf needs the
/// committer's role to grant `member:invite`; one for a leaf holder does not.
#[test]
fn an_advance_for_a_non_member_needs_member_invite() -> TestResult {
    let x = prefix()?;
    let mut receivers = Receivers::default();
    let without = Commit {
        invite: false,
        ..Commit::at(2, &[], vec![tail(&x, 0)?])
    };
    assert_eq!(
        receivers.commit(&without),
        Err(KeyAdvanceError::NeedsMemberInvite {
            identifier: x.identifier
        })
    );
    receivers.commit(&Commit::at(2, &[], vec![tail(&x, 0)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.pending_since(), Some(2));
    assert_eq!(position.staged_by(), Some(&committer()));

    let mut receivers = Receivers::default();
    receivers.commit(&Commit {
        invite: false,
        ..Commit::at(2, &[x.identifier], vec![tail(&x, 0)?])
    })?;
    Ok(())
}

/// Test 14. A 2,000-event history, staged over successive Commits each
/// within 13 advances and 131,072 bytes, leaves X pending and Linear at event
/// 1,999 when the Add's Commit is built, and the Add's seating clears the
/// staging.
#[test]
fn a_two_thousand_event_history_is_staged_over_successive_commits() -> TestResult {
    let mut x = incept(1, 2, 3)?;
    for index in 1..2_000u32 {
        x = x.rotate_to(
            crate::test_kel::wide_key(index)
                .public_key()
                .to_compressed(),
            scp_did::KeyCondition::Superseded,
        )?;
    }
    let mut receivers = Receivers::default();
    let mut from = 0usize;
    let mut epoch = 1u64;
    let mut commits = 0;
    while from < 2_000 {
        let mut advances = Vec::new();
        let mut bytes = 0usize;
        while from < 2_000 && advances.len() < MAX_KEY_ADVANCES_PER_COMMIT {
            let to = (from + 16).min(2_000);
            let advance = body(&x, from, to)?;
            if bytes + advance.len() > MAX_KEY_ADVANCE_BYTES_PER_COMMIT {
                break;
            }
            bytes += advance.len();
            advances.push(advance);
            from = to;
        }
        receivers.commit(&Commit::at(epoch, &[], advances))?;
        epoch += 1;
        commits += 1;
    }
    assert!(commits > 1, "the history fits one Commit");
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads(), [head_of(&x)?]);
    assert_eq!(position.heads()[0].seq, 1_999);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert!(
        receivers
            .first
            .is_held(&x.identifier, &super::LeafHolders::default(), epoch)
    );
    assert_eq!(position.pending_since(), Some(epoch - 1));

    receivers.seat(&x.identifier)?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.pending_since(), None);
    assert_eq!(position.staged_by(), None);
    assert_eq!(position.heads()[0].seq, 1_999);
    Ok(())
}
