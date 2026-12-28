//! `KeyHistoryAdvance` verification: the body codec, Inception, Attach,
//! ranking, status and the Commit bounds (§9.7.1; SCP-401 AC1).

use scp_crypto::signature_field::SCP_SIGNATURE_BYTES;
use scp_kel::CheckStep;

use super::super::{
    ADVANCE_LENGTH_PREFIX_BYTES, AdvanceDecodeError, MAX_KEY_ADVANCE_BYTES_PER_COMMIT,
    MAX_KEY_ADVANCES_PER_COMMIT, MAX_KEY_EVENT_FRAME_BYTES, PositionShape,
};
use super::{
    Commit, Grant, Identity, KeyAdvanceError, KeyHistoryAdvance, Receivers, TestResult, body,
    committer, head_of, identity_x, incept, member, tail,
};
use crate::node::key_events::{KeyEventFrameError, decode_key_event_frame, encode_key_event_frame};

/// The body carrying `frame`'s bytes, whether or not they decode.
fn raw_body(frame: &[u8]) -> TestResult<Vec<u8>> {
    let mut body = u32::try_from(frame.len())?.to_be_bytes().to_vec();
    body.extend_from_slice(frame);
    Ok(body)
}

/// The refusal of the advance at `index` that does not decode.
const fn undecodable(index: usize, source: AdvanceDecodeError) -> KeyAdvanceError {
    KeyAdvanceError::Decode { index, source }
}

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
    let mut receivers = Receivers::new()?;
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
    assert_eq!(advance.frame().event_count(), 2);
    assert_eq!(KeyHistoryAdvance::encode(advance.frame())?, body);
    let frame = body.get(4..).ok_or("a body holds its prefix")?;

    assert_eq!(
        KeyHistoryAdvance::decode(&body[..3]),
        Err(AdvanceDecodeError::BodyTruncated { len: 3 })
    );
    let declared = u32::try_from(frame.len())?;
    let mut trailing = body.clone();
    trailing.push(0);
    assert_eq!(
        KeyHistoryAdvance::decode(&trailing),
        Err(AdvanceDecodeError::BodyLength {
            declared,
            actual: frame.len() + 1,
        })
    );
    assert_eq!(
        KeyHistoryAdvance::decode(&body[..body.len() - 1]),
        Err(AdvanceDecodeError::BodyLength {
            declared,
            actual: frame.len() - 1,
        })
    );
    let oversized = vec![0; MAX_KEY_ADVANCE_BYTES_PER_COMMIT + 1];
    assert_eq!(
        KeyHistoryAdvance::decode(&oversized),
        Err(AdvanceDecodeError::TooLarge {
            len: MAX_KEY_ADVANCE_BYTES_PER_COMMIT + 1,
        })
    );
    Ok(())
}

/// A body of exactly `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` bytes passes the
/// size bound and is read: its prefix declares 0 and the bound less 4 bytes
/// follow, so it fails on its length.
#[test]
fn a_body_at_the_size_bound_is_read_past_the_bound() {
    let at_bound = vec![0; MAX_KEY_ADVANCE_BYTES_PER_COMMIT];
    assert_eq!(
        KeyHistoryAdvance::decode(&at_bound),
        Err(AdvanceDecodeError::BodyLength {
            declared: 0,
            actual: MAX_KEY_ADVANCE_BYTES_PER_COMMIT - 4,
        })
    );
}

/// `decode` of what `encode` returns gives the frame back, for a one-event
/// and a sixteen-event frame.
#[test]
fn encode_then_decode_returns_the_frame() -> TestResult {
    let x = identity_x(15)?;
    assert_eq!(x.units().len(), 16);
    for (from, to) in [(0, 1), (0, 16)] {
        let units: Vec<&[u8]> = x.units()[from..to].iter().map(Vec::as_slice).collect();
        let bytes = encode_key_event_frame(&x.identifier, u64::try_from(from)?, &units)?;
        let frame = decode_key_event_frame(&bytes)?;
        let body = KeyHistoryAdvance::encode(&frame)?;
        let advance = KeyHistoryAdvance::decode(&body)?;
        assert_eq!(advance.frame(), &frame, "events {from}..{to}");
        assert_eq!(advance.frame().event_count(), to - from);
    }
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
    let mut receivers = Receivers::new()?;
    assert_eq!(
        receivers.refuse(&on_x(&x, 1, vec![raw_body(&empty)?]))?,
        undecodable(0, AdvanceDecodeError::Frame(KeyEventFrameError::NoEvents))
    );
    let unit = x.units().first().ok_or("an inception")?.as_slice();
    let frame = encode_key_event_frame(&x.identifier, 0, &[unit, unit])?;
    assert_eq!(
        receivers.refuse(&on_x(&x, 1, vec![raw_body(&frame)?]))?,
        undecodable(
            0,
            AdvanceDecodeError::Frame(KeyEventFrameError::SequenceMismatch {
                index: 1,
                expected: 1,
                found: 0,
            })
        )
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
    let mut receivers = Receivers::new()?;
    let leaves = receivers.commit(&on_x(&x, 3, vec![tail(&x, 0)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads().pairs(), [head_of(&x)?]);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert_eq!(position.contested_since(), None);
    assert_eq!(position.presented(), []);
    assert_eq!(position.pending_since(), Some(3));
    assert_eq!(position.staged_by(), Some(&committer()));
    assert_eq!(leaves, vec![position.payload()?]);
    assert_eq!(
        receivers.refuse(&on_x(&x, 4, vec![tail(&x, 0)?]))?,
        KeyAdvanceError::ZeroSequenceOnHeld {
            identifier: x.identifier
        }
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
    let mut receivers = Receivers::new()?;
    assert_eq!(
        receivers.refuse(&Commit::at(1, &[other], vec![raw_body(&frame)?]))?,
        KeyAdvanceError::IdentifierMismatch {
            identifier: other,
            recomputed: x.identifier,
        }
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
    assert_eq!(position.heads().pairs().len(), 1);
    assert_eq!(position.heads().pairs()[0].seq, 7);
    assert_eq!(position.shape(), PositionShape::Linear);
    receivers.commit(&on_x(&x, 3, vec![tail(&t, 8)?]))?;
    assert_eq!(
        receivers.position(&x.identifier)?.heads().pairs(),
        [head_of(&t)?]
    );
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
        receivers.refuse(&on_x(&x, 2, vec![tail(&t, 7)?]))?,
        KeyAdvanceError::NoAttachment {
            identifier: x.identifier,
            seq: 7,
        }
    );
    let mut empty = Receivers::new()?;
    assert_eq!(
        empty.refuse(&on_x(&x, 2, vec![tail(&t, 6)?]))?,
        KeyAdvanceError::NoAttachment {
            identifier: x.identifier,
            seq: 6,
        }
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

    let forged = flip_last_signature(t.units().get(6).ok_or("event 6")?.clone())?;
    let frame = encode_key_event_frame(&x.identifier, 6, &[&forged])?;
    assert_eq!(
        receivers.refuse(&on_x(&x, 2, vec![raw_body(&frame)?]))?,
        KeyAdvanceError::EventInvalid {
            identifier: x.identifier,
            seq: 6,
            step: CheckStep::VerifiedCount,
        }
    );

    let t6 = t.units().get(6).ok_or("event 6")?.as_slice();
    let h7 = h.units().get(7).ok_or("event 7")?.as_slice();
    let frame = encode_key_event_frame(&x.identifier, 6, &[t6, h7])?;
    assert_eq!(
        receivers.refuse(&on_x(&x, 2, vec![raw_body(&frame)?]))?,
        KeyAdvanceError::EventInvalid {
            identifier: x.identifier,
            seq: 7,
            step: CheckStep::Header,
        }
    );
    assert_eq!(
        receivers.position(&x.identifier)?.heads().pairs(),
        [head_of(&x)?]
    );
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
    assert_eq!(position.heads().pairs(), [head_of(&x10)?]);
    assert_eq!(position.shape(), PositionShape::Linear);

    for from in 1..=10 {
        let refused = receivers.refuse(&on_x(&x10, 3, vec![tail(&x10, from)?]))?;
        assert_eq!(
            refused,
            KeyAdvanceError::FirstEventEqualsKept {
                identifier: x10.identifier,
                seq: u64::try_from(from)?,
            },
            "frame from {from}"
        );
    }
    assert_eq!(
        receivers.refuse(&on_x(&x10, 3, vec![tail(&x10, 0)?]))?,
        KeyAdvanceError::ZeroSequenceOnHeld {
            identifier: x10.identifier
        }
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
        receivers.refuse(&on_x(&t, 2, vec![body(&t, 6, 9)?]))?,
        KeyAdvanceError::FirstEventEqualsKept {
            identifier: t.identifier,
            seq: 6,
        }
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
    assert_eq!(position.heads().pairs(), [head_of(&h)?]);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert_eq!(position.contested_since(), None);

    let mut receivers = holding(&h)?;
    assert_eq!(
        receivers.refuse(&on_x(&h, 2, vec![tail(&t, 6)?]))?,
        KeyAdvanceError::NewHeadBeaten {
            identifier: x.identifier
        }
    );
    assert_eq!(
        receivers.position(&x.identifier)?.heads().pairs(),
        [head_of(&h)?]
    );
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
    assert_eq!(position.heads().pairs(), expected);
    assert_eq!(position.shape(), PositionShape::Contested);
    assert_eq!(position.contested_since(), Some(6));
    assert_eq!(leaves, vec![position.payload()?]);

    // A third tied head keeps the epoch the contest began at.
    let c = branch_k(&x, 42)?;
    receivers.commit(&on_x(&a, 9, vec![tail(&c, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads().pairs().len(), 3);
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
    assert_eq!(position.heads().pairs(), [head_of(&h)?]);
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
    assert_eq!(receivers.position(&x.identifier)?.heads().pairs().len(), 8);

    assert_eq!(
        receivers.refuse(&on_x(&x, 3, vec![tail(&branch_k(&x, 48)?, 6)?]))?,
        KeyAdvanceError::TooManyHeads {
            identifier: x.identifier,
            count: 9,
        }
    );
    let h = branch_h(&x)?;
    receivers.commit(&on_x(&x, 3, vec![tail(&h, 6)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads().pairs(), [head_of(&h)?]);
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
        grant: Grant::NoInvite,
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
/// identity's first advance. X is advanced first and its identifier sorts
/// after Y's, so a leaf order by identifier would put Y first.
#[test]
fn advances_apply_in_order_and_derive_one_leaf_per_identity() -> TestResult {
    let x = prefix()?;
    let t = branch_t(&x)?;
    let y = (0..32u8)
        .map(|seed| incept(4 + seed, 50 + seed, 90 + seed))
        .find(|y| {
            y.as_ref()
                .is_ok_and(|y| x.identifier.to_string() > y.identifier.to_string())
        })
        .ok_or("no Y sorts before X")??;
    assert!(x.identifier.to_string() > y.identifier.to_string());
    let mut receivers = Receivers::new()?;
    let leaves = receivers.commit(&Commit::at(
        2,
        &[x.identifier, y.identifier],
        vec![body(&t, 0, 7)?, tail(&y, 0)?, tail(&t, 7)?],
    ))?;
    let x_position = receivers.position(&x.identifier)?;
    let y_position = receivers.position(&y.identifier)?;
    assert_eq!(x_position.heads().pairs(), [head_of(&t)?]);
    assert_eq!(leaves, vec![x_position.payload()?, y_position.payload()?]);

    // Out of order, the second frame attaches to nothing.
    let mut receivers = Receivers::new()?;
    assert!(matches!(
        receivers.refuse(&Commit::at(
            2,
            &[x.identifier],
            vec![tail(&t, 7)?, body(&t, 0, 7)?],
        ))?,
        KeyAdvanceError::NoAttachment { seq: 7, .. }
    ));
    Ok(())
}

/// Test 12. The count and the byte total are checked before any body is
/// decoded: these bodies are not frames, and the bounds refuse them first.
/// The byte bound is two full-frame advances (§9.18.17
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`): two bodies of
/// `MAX_KEY_EVENT_FRAME_BYTES` plus the 4-byte length prefix each pass it
/// and reach the decoder, and one byte more is refused with `AdvanceBytes`.
#[test]
fn the_commit_bounds_are_checked_before_any_body_is_decoded() -> TestResult {
    let mut receivers = Receivers::new()?;
    let fourteen = vec![vec![0xFF]; MAX_KEY_ADVANCES_PER_COMMIT + 1];
    assert_eq!(
        receivers.refuse(&Commit::at(1, &[], fourteen))?,
        KeyAdvanceError::TooManyAdvances { count: 14 }
    );
    let full = MAX_KEY_EVENT_FRAME_BYTES + ADVANCE_LENGTH_PREFIX_BYTES;
    let over = vec![vec![0xFF; full], vec![0xFF; full + 1]];
    assert_eq!(
        receivers.refuse(&Commit::at(1, &[], over))?,
        KeyAdvanceError::AdvanceBytes {
            total: MAX_KEY_ADVANCE_BYTES_PER_COMMIT + 1
        }
    );
    // At the bounds the bodies are decoded, and the first is refused.
    let thirteen = vec![vec![0xFF]; MAX_KEY_ADVANCES_PER_COMMIT];
    assert_eq!(
        receivers.refuse(&Commit::at(1, &[], thirteen))?,
        undecodable(0, AdvanceDecodeError::BodyTruncated { len: 1 })
    );
    let exact = vec![vec![0xFF; full], vec![0xFF; full]];
    assert!(matches!(
        receivers.refuse(&Commit::at(1, &[], exact))?,
        KeyAdvanceError::Decode {
            index: 0,
            source: AdvanceDecodeError::BodyLength { .. }
        }
    ));
    Ok(())
}

/// Test 13. An advance for an identity that holds no leaf needs the
/// committer's role to grant `member:invite`; one for a leaf holder does not.
#[test]
fn an_advance_for_a_non_member_needs_member_invite() -> TestResult {
    let x = prefix()?;
    let mut receivers = Receivers::new()?;
    let without = Commit {
        grant: Grant::NoInvite,
        ..Commit::at(2, &[], vec![tail(&x, 0)?])
    };
    assert_eq!(
        receivers.refuse(&without)?,
        KeyAdvanceError::NeedsMemberInvite {
            identifier: x.identifier
        }
    );
    receivers.commit(&Commit::at(2, &[], vec![tail(&x, 0)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.pending_since(), Some(2));
    assert_eq!(position.staged_by(), Some(&committer()));

    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit {
        grant: Grant::NoInvite,
        ..Commit::at(2, &[x.identifier], vec![tail(&x, 0)?])
    })?;
    Ok(())
}

/// A staged position is held, and its identity still holds no leaf, so
/// advancing it again needs `member:invite` too.
#[test]
fn advancing_a_pending_position_needs_member_invite() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[], vec![body(&x, 0, 2)?]))?;
    assert_eq!(
        receivers.refuse(&Commit {
            grant: Grant::NoInvite,
            ..Commit::at(2, &[], vec![body(&x, 2, 4)?])
        })?,
        KeyAdvanceError::NeedsMemberInvite {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// The grant is read through suspension: a committer whose `admin` role
/// holds `member:invite`, with `member:invite` suspended, cannot stage.
#[test]
fn a_suspended_member_invite_grants_nothing() -> TestResult {
    let x = prefix()?;
    let mut receivers = Receivers::new()?;
    assert_eq!(
        receivers.refuse(&Commit {
            grant: Grant::Suspended,
            ..Commit::at(2, &[], vec![tail(&x, 0)?])
        })?,
        KeyAdvanceError::NeedsMemberInvite {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// The public key of a composite key for `index`, from a space wider than
/// [`crate::test_kel::key`]'s 256 seeds: the seed `0xA5` repeated, ending in
/// `index` big-endian, for a log that installs more keys than that names.
fn wide_key(index: u32) -> TestResult<scp_crypto::composite::CompositePublicKey> {
    let mut seed = zeroize::Zeroizing::new([0xA5; 32]);
    seed[28..].copy_from_slice(&index.to_be_bytes());
    Ok(scp_crypto::seed::CompositeSeed::from_bytes(&seed)?
        .signing_key()?
        .public_key())
}

/// Test 14. A 2,000-event history, staged over successive Commits each
/// within `MAX_KEY_ADVANCES_PER_COMMIT` advances and
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` bytes, leaves X pending and Linear at event
/// 1,999 when the Add's Commit is built, and the Add's seating clears the
/// staging.
#[test]
fn a_two_thousand_event_history_is_staged_over_successive_commits() -> TestResult {
    let mut x = incept(1, 2, 3)?;
    for index in 1..2_000u32 {
        x = x.rotate_to(wide_key(index)?, scp_did::KeyCondition::Superseded)?;
    }
    let mut receivers = Receivers::new()?;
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
    assert_eq!(position.heads().pairs(), [head_of(&x)?]);
    assert_eq!(position.heads().pairs()[0].seq, 1_999);
    assert_eq!(position.shape(), PositionShape::Linear);
    assert!(
        receivers
            .first
            .is_held(&x.identifier, &super::EpochTree::for_test(&[]), epoch)
    );
    assert_eq!(position.pending_since(), Some(epoch - 1));

    receivers.seat(&x.identifier)?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.pending_since(), None);
    assert_eq!(position.staged_by(), None);
    assert_eq!(position.heads().pairs()[0].seq, 1_999);
    Ok(())
}

/// "Status" reads the position before the Commit: X, Contested since 6,
/// takes two rank-1 rollovers in one Commit at 9. The first makes it Linear
/// within the Commit, the second ties it again, and `contested_since` stays
/// 6 because the position held more than one head before the Commit.
#[test]
fn status_reads_the_position_before_the_commit() -> TestResult {
    let fork = prefix()?;
    let first = branch_k(&fork, 40)?;
    let second = branch_k(&fork, 41)?;
    let rollover = fork.clone().rotate(30)?.rollover(31)?;
    let other_rollover = fork.clone().rotate(32)?.rollover(33)?;
    let mut receivers = holding(&first)?;
    receivers.commit(&on_x(&first, 6, vec![tail(&second, 6)?]))?;
    assert_eq!(
        receivers.position(&fork.identifier)?.contested_since(),
        Some(6)
    );
    receivers.commit(&on_x(
        &first,
        9,
        vec![tail(&rollover, 6)?, tail(&other_rollover, 6)?],
    ))?;
    let position = receivers.position(&fork.identifier)?;
    assert_eq!(position.shape(), PositionShape::Contested);
    assert_eq!(position.contested_since(), Some(6));
    Ok(())
}

// ---------------------------------------------------------------------------
// The committer and its grant, read from the tree and the governance state
// ---------------------------------------------------------------------------

use super::super::{
    EpochTree, EpochTreeError, EpochTreeFields, EpochTreeLeaf, IntegerField, KeyPositionCommit,
    KeyPositions,
};
use super::{governance, key_position_contents, no_proposal_block};

/// `positions.apply_commit` of `advances` at `epoch`, sent from leaf
/// `sender` of `tree`, by a governance state in which `committer` holds
/// `grant`.
fn apply_from(
    positions: &KeyPositions,
    tree: &EpochTree,
    sender: u32,
    grant: (scp_did::Identifier, Grant),
    epoch: u64,
    advances: &[&[u8]],
) -> TestResult<Result<Vec<scp_event_log::payload::KeyPositionRecordedPayload>, KeyAdvanceError>> {
    let governance = governance(grant.0, grant.1)?;
    let block = no_proposal_block();
    Ok(positions
        .apply_commit(KeyPositionCommit {
            sending_epoch: epoch,
            governance: &governance,
            tree,
            sender_leaf_index: sender,
            contents: key_position_contents(&block),
            advances,
        })
        .map(|applied| applied.derived_leaves().to_vec()))
}

/// The context leaf is no leaf of its operator: an advance for the operator
/// X, whose only leaf is the context leaf, needs `member:invite`, and the
/// tree's holder set leaves X out.
#[test]
fn the_context_leaf_holds_no_position() -> TestResult {
    let x = prefix()?;
    let a = member(0xA1);
    let tree = EpochTree::new(EpochTreeFields {
        leaves: &[
            EpochTreeLeaf {
                leaf_index: 0,
                identifier: x.identifier,
            },
            EpochTreeLeaf {
                leaf_index: 1,
                identifier: a,
            },
        ],
        context_leaf_index: 0,
    })?;
    assert!(!tree.holds(&x.identifier));
    assert!(tree.holds(&a));
    let advance = tail(&x, 0)?;
    assert_eq!(
        apply_from(
            &KeyPositions::default(),
            &tree,
            1,
            (a, Grant::NoInvite),
            3,
            &[&advance],
        )?,
        Err(KeyAdvanceError::NeedsMemberInvite {
            identifier: x.identifier
        })
    );
    Ok(())
}

/// The committer is the identity at the sender leaf index: the same advance
/// sent from leaf 1 and from leaf 2 is staged by two committers.
#[test]
fn the_committer_is_read_at_the_sender_leaf_index() -> TestResult {
    let x = prefix()?;
    let (a, b) = (member(0xA1), member(0xB2));
    let tree = EpochTree::for_test(&[a, b]);
    let advance = tail(&x, 0)?;
    for (sender, stager) in [(1, a), (2, b)] {
        let leaves = apply_from(
            &KeyPositions::default(),
            &tree,
            sender,
            (stager, Grant::Invite),
            3,
            &[&advance],
        )??;
        let [leaf] = leaves.as_slice() else {
            return Err("one derived leaf".into());
        };
        assert_eq!(leaf.staging().map(|staging| staging.by), Some(stager));
    }
    // The grant follows the committer: B holds it here and A does not.
    let governance_holder = apply_from(
        &KeyPositions::default(),
        &tree,
        1,
        (b, Grant::Invite),
        3,
        &[&advance],
    )?;
    assert_eq!(
        governance_holder,
        Err(KeyAdvanceError::NeedsMemberInvite {
            identifier: x.identifier
        })
    );
    Ok(())
}

/// A context-leaf sender carries no advance; with none it passes. A sender
/// index that holds no leaf is refused.
#[test]
fn a_context_leaf_sender_carries_no_advance_and_an_empty_index_sends_nothing() -> TestResult {
    let x = prefix()?;
    let a = member(0xA1);
    let tree = EpochTree::for_test(&[a]);
    let advance = tail(&x, 0)?;
    let none = KeyPositions::default();
    assert_eq!(
        apply_from(&none, &tree, 0, (a, Grant::Invite), 3, &[&advance])?,
        Err(KeyAdvanceError::ContextLeafCommitter)
    );
    assert_eq!(
        apply_from(&none, &tree, 0, (a, Grant::Invite), 3, &[])?,
        Ok(Vec::new())
    );
    assert_eq!(
        apply_from(&none, &tree, 9, (a, Grant::Invite), 3, &[])?,
        Err(KeyAdvanceError::NoSender { leaf_index: 9 })
    );
    Ok(())
}

#[test]
fn an_epoch_tree_refuses_a_repeated_index_and_a_missing_context_leaf() {
    let leaf = |leaf_index, byte| EpochTreeLeaf {
        leaf_index,
        identifier: member(byte),
    };
    assert_eq!(
        EpochTree::new(EpochTreeFields {
            leaves: &[leaf(0, 1), leaf(1, 2), leaf(1, 3)],
            context_leaf_index: 0,
        }),
        Err(EpochTreeError::RepeatedLeafIndex { leaf_index: 1 })
    );
    assert_eq!(
        EpochTree::new(EpochTreeFields {
            leaves: &[leaf(1, 2)],
            context_leaf_index: 0,
        }),
        Err(EpochTreeError::NoContextLeaf {
            context_leaf_index: 0
        })
    );
}

/// The tree built from a context leaf index and a map of leaves is the tree
/// `EpochTree::new` builds from the same leaves: the context leaf is left
/// out of the members, and every other leaf's identity holds a leaf.
#[test]
fn an_epoch_tree_from_its_context_leaf_matches_the_checked_constructor() -> TestResult {
    let leaf = |leaf_index, byte| EpochTreeLeaf {
        leaf_index,
        identifier: member(byte),
    };
    let leaves = [leaf(0, 1), leaf(1, 2), leaf(4, 3)];
    let checked = EpochTree::new(EpochTreeFields {
        leaves: &leaves,
        context_leaf_index: 0,
    })?;
    let built = EpochTree::from_context_leaf(
        0,
        leaves
            .iter()
            .map(|leaf| (leaf.leaf_index, leaf.identifier))
            .collect(),
    );
    assert_eq!(built, checked);
    assert!(!built.holds(&member(1)));
    assert!(built.holds(&member(2)) && built.holds(&member(3)));
    Ok(())
}

/// The epoch a Commit creates is at most 2^53 − 1: a Commit sent in
/// 2^53 − 2 is accepted, and one sent in 2^53 − 1 or in the last `u64` is
/// refused before any advance.
#[test]
fn the_created_epoch_is_at_most_two_to_the_fifty_third_minus_one() -> TestResult {
    const MAX: u64 = (1 << 53) - 1;
    let x = identity_x(1)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(MAX - 1, &[x.identifier], vec![tail(&x, 0)?]))?;
    let mut receivers = Receivers::new()?;
    for (epoch, value) in [(MAX, MAX + 1), (u64::MAX, u64::MAX)] {
        assert_eq!(
            receivers.refuse(&Commit::at(epoch, &[x.identifier], vec![tail(&x, 0)?]))?,
            KeyAdvanceError::UnsafeInteger {
                field: IntegerField::CreatedEpoch,
                value,
            }
        );
    }
    Ok(())
}

/// An advance copies no chain: after a Commit that advances X, every chain
/// of Y's position is the same allocation it was before.
#[test]
fn an_advance_shares_every_other_positions_chains() -> TestResult {
    let x = prefix()?;
    let y = incept(4, 5, 6)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(
        1,
        &[x.identifier, y.identifier],
        vec![tail(&x, 0)?, tail(&y, 0)?],
    ))?;
    let key = y.identifier.to_string();
    let chains =
        |positions: &KeyPositions| -> TestResult<Vec<std::sync::Arc<scp_kel::ValidatedChain>>> {
            Ok(positions
                .entries
                .get(&key)
                .and_then(|entry| entry.chains.clone())
                .ok_or("Y keeps its chain")?)
        };
    let before = chains(&receivers.first)?;
    receivers.commit(&on_x(&x, 2, vec![tail(&branch_t(&x)?, 6)?]))?;
    let after = chains(&receivers.first)?;
    assert_eq!(before.len(), after.len());
    assert!(
        before
            .iter()
            .zip(&after)
            .all(|(before, after)| std::sync::Arc::ptr_eq(before, after))
    );
    Ok(())
}

/// `unit` with `pad` zero bytes appended to its signed preimage: the frame
/// decoder reads each event's header and signature field and verifies no
/// signature, so the padded unit still decodes.
fn padded(unit: &[u8], pad: usize) -> TestResult<Vec<u8>> {
    let (prefix, rest) = unit.split_first_chunk::<4>().ok_or("a unit's length")?;
    let len = usize::try_from(u32::from_be_bytes(*prefix))?;
    let (preimage, signature) = rest.split_at_checked(len).ok_or("a unit's preimage")?;
    let mut padded = u32::try_from(len + pad)?.to_be_bytes().to_vec();
    padded.extend_from_slice(preimage);
    padded.resize(padded.len() + pad, 0);
    padded.extend_from_slice(signature);
    Ok(padded)
}

/// `encode` of a frame at the §9.10.12 frame bound,
/// `MAX_KEY_EVENT_FRAME_BYTES`, succeeds, and the body decodes back to the
/// frame; the frame encoder refuses one byte more. The body is the frame and
/// its 4-byte prefix, within `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`, so a frame
/// the encoder builds always fits [`KeyHistoryAdvance::encode`]'s bound.
#[test]
fn a_frame_at_the_frame_bound_encodes_as_an_advance() -> TestResult {
    let x = identity_x(2)?;
    let units = x.units();
    let plain: usize = units.iter().map(Vec::len).sum();
    let bare = encode_key_event_frame(
        &x.identifier,
        0,
        &units.iter().map(Vec::as_slice).collect::<Vec<_>>(),
    )?;
    let overhead = bare.len() - plain;
    let frame_of = |extra: usize| -> TestResult<Result<Vec<u8>, KeyEventFrameError>> {
        let pad = MAX_KEY_EVENT_FRAME_BYTES + extra - overhead - plain;
        let shares = [pad / 3, pad / 3, pad - 2 * (pad / 3)];
        let units = units
            .iter()
            .zip(shares)
            .map(|(unit, share)| padded(unit, share))
            .collect::<TestResult<Vec<_>>>()?;
        Ok(encode_key_event_frame(
            &x.identifier,
            0,
            &units.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        ))
    };
    let bytes = frame_of(0)??;
    assert_eq!(bytes.len(), MAX_KEY_EVENT_FRAME_BYTES);
    let frame = decode_key_event_frame(&bytes)?;
    let body = KeyHistoryAdvance::encode(&frame)?;
    assert_eq!(
        body.len(),
        MAX_KEY_EVENT_FRAME_BYTES + ADVANCE_LENGTH_PREFIX_BYTES
    );
    assert_eq!(body.len() * 2, MAX_KEY_ADVANCE_BYTES_PER_COMMIT);
    assert!(body.len() <= MAX_KEY_ADVANCE_BYTES_PER_COMMIT);
    assert_eq!(KeyHistoryAdvance::decode(&body)?.frame(), &frame);

    assert_eq!(
        frame_of(1)?,
        Err(KeyEventFrameError::Prefix(
            crate::node::frame::FramePrefixError::ValueTooLarge(
                crate::node::frame::MAX_RECORD_FRAME_VALUE_LEN + 1
            )
        ))
    );
    Ok(())
}

/// The two §9.18.17 bounds recomputed from their parts. A key-event frame
/// is its 33-byte prefix (`version` and `identifier`) and a `value` of at
/// most `Max blob size` − 33 bytes (§9.10.12), 262,144 bytes in all, and it
/// holds one event of `MAX_EVENT_BYTES` beside the 20-byte `value` header
/// and the event's 4-byte length prefix, which this test measures from the
/// encoder. `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` is two advance bodies each
/// carrying such a frame behind the body's 4-byte length prefix (§9.5.1),
/// 524,296 bytes (§9.7.1, "Where advances ride").
#[test]
fn the_advance_byte_bound_is_two_full_frame_advances() -> TestResult {
    let blob = crate::envelope::did_record::MAX_BLOB_SIZE;
    let prefix = 1 + 32;
    assert_eq!(MAX_KEY_EVENT_FRAME_BYTES, prefix + (blob - prefix));
    assert_eq!(MAX_KEY_EVENT_FRAME_BYTES, 262_144);
    assert_eq!(ADVANCE_LENGTH_PREFIX_BYTES, 4);
    assert_eq!(
        MAX_KEY_ADVANCE_BYTES_PER_COMMIT,
        2 * (MAX_KEY_EVENT_FRAME_BYTES + ADVANCE_LENGTH_PREFIX_BYTES)
    );
    assert_eq!(MAX_KEY_ADVANCE_BYTES_PER_COMMIT, 524_296);

    let x = identity_x(0)?;
    let unit = x.units().first().ok_or("the inception")?;
    let frame = encode_key_event_frame(&x.identifier, 0, &[unit.as_slice()])?;
    let frame_overhead = frame.len() - unit.len();
    assert_eq!(frame_overhead, prefix + 20);
    let unit_prefix = 4;
    let largest_event = usize::try_from(scp_kel::constants::MAX_EVENT_BYTES)?;
    assert!(frame_overhead + unit_prefix + largest_event <= MAX_KEY_EVENT_FRAME_BYTES);
    Ok(())
}

// ---------------------------------------------------------------------------
// SCP-403 criterion 1, "Recording": branches carried by value
// ---------------------------------------------------------------------------

/// `bytes` with one byte flipped inside the signature that ends them: the
/// byte 64 bytes into the signature that follows the last composite
/// signature field's `BE16(len)`. The last byte of a composite field is
/// zero fill, which the reader refuses as a malformed field before any
/// signature is checked, so a flip there tests the codec, not the
/// signature check.
fn flip_last_signature(mut bytes: Vec<u8>) -> TestResult<Vec<u8>> {
    let at = bytes
        .len()
        .checked_sub(SCP_SIGNATURE_BYTES)
        .ok_or("bytes shorter than a signature field")?
        + 2
        + 64;
    *bytes.get_mut(at).ok_or("no signature byte")? ^= 0x01;
    Ok(bytes)
}

/// `body` with a byte of its last signature changed: the frame's last
/// event's signature no longer verifies under the identity's keys at the
/// fork point.
fn fabricated(body: Vec<u8>) -> TestResult<Vec<u8>> {
    flip_last_signature(body)
}

/// The chain heads both receivers keep for `identifier`, asserting the two
/// keep the same chains.
fn kept_heads(
    receivers: &Receivers,
    identifier: &scp_did::Identifier,
) -> TestResult<Vec<[u8; 32]>> {
    let key = identifier.to_string();
    let first = receivers.first.entries.get(&key).ok_or("no position")?;
    let second = receivers.second.entries.get(&key).ok_or("no position")?;
    assert_eq!(
        first.chains, second.chains,
        "the receivers keep other chains"
    );
    Ok(first
        .chains
        .as_deref()
        .ok_or("no chain bytes")?
        .iter()
        .map(|chain| chain.head_digest())
        .collect())
}

/// An advance that would make X Contested with a branch whose event carries
/// no valid signature is rejected at both receivers, whether another member
/// commits it or the committer is the creator and X the only other identity
/// in the tree; X stays Linear at its honest head.
#[test]
fn a_fabricated_branch_is_rejected_at_two_receivers() -> TestResult {
    let x = prefix()?;
    let a = branch_k(&x, 40)?;
    let forged = fabricated(tail(&branch_k(&x, 41)?, 6)?)?;
    let mut receivers = holding(&a)?;
    let m = member(0x4D);
    let by_member = Commit {
        committer: m,
        grant: Grant::NoInvite,
        ..Commit::at(4, &[x.identifier, m], vec![forged.clone()])
    };
    let by_creator = on_x(&a, 4, vec![forged]);
    for commit in [by_member, by_creator] {
        let refused = receivers.refuse(&commit)?;
        assert!(
            matches!(
                refused,
                KeyAdvanceError::EventInvalid { identifier, seq: 6, .. }
                    if identifier == x.identifier
            ),
            "{refused:?}"
        );
    }
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.shape(), PositionShape::Linear);
    assert_eq!(position.heads().pairs(), [head_of(&a)?]);
    Ok(())
}

/// An advance carrying a real branch by value is accepted: X becomes
/// Contested at both receivers, and both keep the bytes of both branches.
#[test]
fn a_real_branch_by_value_is_accepted() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let mut receivers = holding(&a)?;
    receivers.commit(&on_x(&a, 6, vec![tail(&b, 6)?]))?;
    assert_eq!(
        receivers.position(&x.identifier)?.shape(),
        PositionShape::Contested
    );
    let mut expected = vec![a.head, b.head];
    expected.sort_unstable();
    assert_eq!(kept_heads(&receivers, &x.identifier)?, expected);
    Ok(())
}

/// A branch longer than one Commit's advance bytes is recorded across
/// successive Commits, each within `MAX_KEY_ADVANCES_PER_COMMIT` advances
/// and `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` bytes: the first
/// makes X Contested, the next extend that branch's tip, and both receivers
/// hold the same frames.
#[test]
fn a_long_branch_spans_two_commits() -> TestResult {
    let x = prefix()?;
    let a = branch_k(&x, 40)?;
    let mut b = x.clone();
    for index in 1..=800u32 {
        b = b.rotate_to(wide_key(index)?, scp_did::KeyCondition::Superseded)?;
    }
    let length = b.units().len();
    let total: usize = (6..length)
        .step_by(16)
        .map(|from| body(&b, from, (from + 16).min(length)).map(|body| body.len()))
        .sum::<TestResult<usize>>()?;
    assert!(
        total > MAX_KEY_ADVANCE_BYTES_PER_COMMIT,
        "the branch fits one Commit"
    );

    let mut receivers = holding(&a)?;
    let mut from = 6usize;
    let mut epoch = 2u64;
    let mut commits = 0;
    while from < length {
        let mut advances = Vec::new();
        let mut bytes = 0usize;
        while from < length && advances.len() < MAX_KEY_ADVANCES_PER_COMMIT {
            let to = (from + 16).min(length);
            let advance = body(&b, from, to)?;
            if bytes + advance.len() > MAX_KEY_ADVANCE_BYTES_PER_COMMIT {
                break;
            }
            bytes += advance.len();
            advances.push(advance);
            from = to;
        }
        receivers.commit(&on_x(&a, epoch, advances))?;
        epoch += 1;
        commits += 1;
    }
    assert!(commits >= 2, "the branch was recorded in one Commit");
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.shape(), PositionShape::Contested);
    let mut expected = vec![head_of(&a)?, head_of(&b)?];
    expected.sort_by_key(|pair| pair.event_digest);
    assert_eq!(position.heads().pairs(), expected);
    let mut heads = vec![a.head, b.head];
    heads.sort_unstable();
    assert_eq!(kept_heads(&receivers, &x.identifier)?, heads);
    Ok(())
}
