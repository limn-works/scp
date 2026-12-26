//! The held set, Re-presentation, the per-stager pending cap, seating and
//! `recovered_at` (§9.7.1; SCP-401 AC1 tests 18 and 19, AC3).

use scp_event_log::EventType;
use scp_event_log::payload::{HeadPair, Heads};

use super::super::{
    EpochTree, MAX_PENDING_POSITIONS, MAX_STAGED_EPOCHS, PositionShape, RecoveredAt, Reseat,
    SeatError,
};
use super::{
    Commit, Identity, KeyAdvanceError, Receivers, TestResult, body, committer, head_of, identity_x,
    incept, member, tail,
};

/// The tree of `holders`, for `is_held`.
fn tree(holders: &[scp_did::Identifier]) -> EpochTree {
    EpochTree::for_test(holders)
}

/// Stages 13 fresh identities, none of which holds a leaf, by `stager` at
/// `epoch`.
fn stage13(receivers: &mut Receivers, stager: scp_did::Identifier, epoch: u64) -> TestResult {
    receivers.commit(&staging(stager, epoch, &identities(13)?)?)?;
    Ok(())
}

/// `count` distinct identities, none of which any test seats.
fn identities(count: u8) -> TestResult<Vec<Identity>> {
    (0..count)
        .map(|index| incept(100 + index, 140 + index, 180 + index))
        .collect()
}

/// A Commit by `stager` at `epoch` staging each of `identities`, none of
/// which holds a leaf.
fn staging(stager: scp_did::Identifier, epoch: u64, identities: &[Identity]) -> TestResult<Commit> {
    Ok(Commit {
        committer: stager,
        ..Commit::at(
            epoch,
            &[stager],
            identities
                .iter()
                .map(|identity| tail(identity, 0))
                .collect::<TestResult<Vec<_>>>()?,
        )
    })
}

// ---------------------------------------------------------------------------
// AC1 test 18: the held set
// ---------------------------------------------------------------------------

/// After a `MemberLeft` Commit X holds no leaf and is not pending, so the
/// merge deletes X's chain bytes and keeps its digests: the hash after the
/// release equals the hash before it, and differs from the hash of a
/// position whose head digest differs.
#[test]
fn a_member_left_releases_the_chain_bytes_and_keeps_the_digests() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    receivers.seat(&x.identifier)?;
    assert!(receivers.keeps_bytes(&x.identifier)?);
    let before = receivers.position(&x.identifier)?;
    let hash_before = receivers.hash();

    receivers.membership(&[], 3)?;
    assert!(!receivers.keeps_bytes(&x.identifier)?);
    assert_eq!(receivers.position(&x.identifier)?, before);
    assert!(!receivers.first.is_held(&x.identifier, &tree(&[]), 3));
    assert_eq!(receivers.hash(), hash_before);

    let mut moved = receivers.first.clone();
    let entry = moved
        .entries
        .get_mut(&x.identifier.to_string())
        .ok_or("X's entry")?;
    let pair = HeadPair {
        event_digest: [0xEE; 32],
        ..head_of(&x)?
    };
    entry
        .position
        .write(Heads::Linear(pair), Vec::new(), None)
        .map_err(|_| "a safe head")?;
    assert_ne!(moved.hash(), hash_before);

    // A frame that would attach to the released chain is a re-presentation
    // case now, and a frame from 4 attaches to nothing.
    let x4 = x.clone().rotate(60)?;
    assert_eq!(
        receivers.refuse(&Commit::at(3, &[], vec![tail(&x4, 4)?]))?,
        KeyAdvanceError::NoAttachment {
            identifier: x.identifier,
            seq: 4,
        }
    );
    Ok(())
}

/// A staged position is pending from `pending_since` until
/// `pending_since` + 64, and the merge that creates `pending_since` + 64
/// deletes its bytes.
#[test]
fn a_staged_position_stops_pending_at_sixty_four_epochs() -> TestResult {
    let x = identity_x(2)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(10, &[], vec![tail(&x, 0)?]))?;
    let none = tree(&[]);
    let last = 10 + MAX_STAGED_EPOCHS - 1;
    assert!(receivers.first.is_held(&x.identifier, &none, last));
    assert!(!receivers.first.is_held(&x.identifier, &none, last + 1));
    receivers.membership(&[], last)?;
    assert!(receivers.keeps_bytes(&x.identifier)?);
    receivers.membership(&[], last + 1)?;
    assert!(!receivers.keeps_bytes(&x.identifier)?);
    // Holding a leaf keeps the position held whatever `pending_since` says.
    assert!(
        receivers
            .first
            .is_held(&x.identifier, &tree(&[x.identifier]), last + 1)
    );
    Ok(())
}

/// The held test reads the sending epoch: X staged at 10 is still held in a
/// Commit sent at 73, the last epoch below 10 + 64, so an Extend applies.
#[test]
fn the_held_test_reads_the_sending_epoch() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(10, &[], vec![body(&x, 0, 2)?]))?;
    receivers.commit(&Commit::at(73, &[], vec![body(&x, 2, 4)?]))?;
    assert_eq!(
        receivers.position(&x.identifier)?.heads().pairs(),
        [head_of(&x)?]
    );
    Ok(())
}

/// A 14th position pending with one `staged_by` refuses the Commit.
#[test]
fn a_fourteenth_pending_position_of_one_stager_is_refused() -> TestResult {
    let all = identities(14)?;
    let a = member(0xA1);
    let mut receivers = Receivers::new()?;
    receivers.commit(&staging(a, 1, &all[..13])?)?;
    assert_eq!(
        receivers.refuse(&staging(a, 2, &all[13..])?)?,
        KeyAdvanceError::PendingCap {
            staged_by: a,
            count: MAX_PENDING_POSITIONS + 1,
        }
    );
    Ok(())
}

/// The cap reads the sending epoch: 13 staged at 1 are still pending in a
/// Commit sent at 64, so a 14th is refused there.
#[test]
fn the_pending_cap_reads_the_sending_epoch() -> TestResult {
    let a = member(0xA1);
    let z = incept(200, 201, 202)?;
    let mut receivers = Receivers::new()?;
    stage13(&mut receivers, a, 1)?;
    assert_eq!(
        receivers.refuse(&staging(a, 64, std::slice::from_ref(&z))?)?,
        KeyAdvanceError::PendingCap {
            staged_by: a,
            count: MAX_PENDING_POSITIONS + 1,
        }
    );
    Ok(())
}

/// A leaf holder's inception stages its position, and the position is not
/// pending, so it does not count against the stager's cap.
#[test]
fn a_leaf_holders_inception_does_not_count_against_the_cap() -> TestResult {
    let a = member(0xA1);
    let y = incept(210, 211, 212)?;
    let mut receivers = Receivers::new()?;
    stage13(&mut receivers, a, 1)?;
    receivers.commit(&Commit {
        committer: a,
        ..Commit::at(2, &[a, y.identifier], vec![tail(&y, 0)?])
    })?;
    assert_eq!(receivers.position(&y.identifier)?.staged_by(), Some(&a));
    Ok(())
}

/// A Commit that stages nothing is never refused by the cap. E1: A stages
/// 13. E2: A incepts Y, which holds a leaf. E3: B's Remove of Y, with no
/// advance, is accepted, and Y is then pending with A as `staged_by`, so A
/// holds 14 pending. E4: A's own Commit with no advance is accepted, and so
/// is A's Add of a position A staged. A's next Commit that stages one more
/// is refused.
#[test]
fn a_remove_at_the_cap_does_not_refuse_later_commits() -> TestResult {
    let all = identities(14)?;
    let (a, b) = (member(0xA1), member(0xB2));
    let y = incept(210, 211, 212)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&staging(a, 1, &all[..13])?)?;
    receivers.commit(&Commit {
        committer: a,
        ..Commit::at(2, &[a, y.identifier], vec![tail(&y, 0)?])
    })?;
    receivers.commit(&Commit {
        committer: b,
        created: Some(vec![a]),
        ..Commit::at(3, &[a, y.identifier], Vec::new())
    })?;
    assert_eq!(receivers.position(&y.identifier)?.staged_by(), Some(&a));
    assert!(receivers.keeps_bytes(&y.identifier)?);
    receivers.commit(&Commit {
        committer: a,
        ..Commit::at(4, &[a], Vec::new())
    })?;
    let seated = all[0].identifier;
    let add = Commit {
        committer: a,
        ..receivers.seat_commit(&seated)
    };
    let joined = move |_: &[scp_event_log::payload::KeyPositionRecordedPayload], _| {
        Ok(vec![super::membership_leaf(
            EventType::MemberJoined,
            1,
            &seated,
            "plain",
        )?])
    };
    receivers
        .run(&add, &joined)?
        .map_err(|refusal| format!("A's Add is refused: {refusal:?}"))?;
    assert_eq!(receivers.position(&seated)?.staging(), None);
    assert_eq!(
        receivers.refuse(&staging(a, 6, &all[13..])?)?,
        KeyAdvanceError::PendingCap {
            staged_by: a,
            count: MAX_PENDING_POSITIONS + 1,
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// AC3: per-stager pending
// ---------------------------------------------------------------------------

/// A stages 13 and a 14th by A is refused; B stages 13 more and both
/// receivers accept; an Add by a committer other than A seats a position A
/// staged and clears both staging fields; A may then stage again.
#[test]
fn each_stager_has_its_own_pending_cap_and_any_add_seats() -> TestResult {
    let all = identities(28)?;
    let (a, b) = (member(0xA1), member(0xB2));
    let mut receivers = Receivers::new()?;
    receivers.commit(&staging(a, 1, &all[..13])?)?;
    assert!(matches!(
        receivers.refuse(&staging(a, 2, &all[26..27])?)?,
        KeyAdvanceError::PendingCap { count: 14, .. }
    ));
    receivers.commit(&staging(b, 2, &all[13..26])?)?;
    for identity in &all[..26] {
        let position = receivers.position(&identity.identifier)?;
        assert!(position.pending_since().is_some());
    }

    // B's Add of a position A staged.
    let seated = &all[0].identifier;
    assert_eq!(receivers.position(seated)?.staged_by(), Some(&a));
    receivers.seat(seated)?;
    let position = receivers.position(seated)?;
    assert_eq!(position.pending_since(), None);
    assert_eq!(position.staged_by(), None);
    assert_eq!(
        receivers.seat_refused(&member(0x77))?,
        SeatError::NoPosition {
            identifier: member(0x77)
        }
    );

    // The seated identity holds a leaf now, so A has room for one more.
    let holders = [a, *seated];
    receivers.commit(&Commit {
        committer: a,
        ..Commit::at(3, &holders, vec![tail(&all[26], 0)?])
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// AC1 test 19: Re-presentation
// ---------------------------------------------------------------------------

/// X, Contested between A and B at 6, leaves and its bytes go. Its history
/// is presented again over three Commits: A's chain from 0, then a rollover
/// branch R, then B. `presented` grows unranked, though R beats A; the
/// Commit whose `presented` holds both heads re-attaches and ranks, leaving
/// R alone. A frame from 0 on the now-held position is refused.
#[test]
fn re_presentation_grows_presented_and_re_attaches_when_it_holds_every_head() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.clone().rotate(41)?;
    let r = prefix.rollover(70)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.commit(&Commit::at(2, &[a.identifier], vec![tail(&b, 6)?]))?;
    receivers.membership(&[], 4)?;
    assert!(!receivers.keeps_bytes(&a.identifier)?);
    let mut heads = vec![head_of(&a)?, head_of(&b)?];
    heads.sort_by_key(|pair| pair.event_digest);

    receivers.commit(&Commit::at(5, &[], vec![tail(&a, 0)?]))?;
    let position = receivers.position(&a.identifier)?;
    assert_eq!(position.presented(), [head_of(&a)?]);
    assert_eq!(position.heads().pairs(), heads);
    assert_eq!(position.pending_since(), Some(5));
    assert_eq!(position.staged_by(), Some(&committer()));

    receivers.commit(&Commit::at(6, &[], vec![tail(&r, 6)?]))?;
    let position = receivers.position(&a.identifier)?;
    let mut presented = vec![head_of(&a)?, head_of(&r)?];
    presented.sort_by_key(|pair| pair.event_digest);
    assert_eq!(position.presented(), presented);
    assert_eq!(position.heads().pairs(), heads);
    assert_eq!(position.shape(), PositionShape::Contested);

    receivers.commit(&Commit::at(7, &[], vec![tail(&b, 6)?]))?;
    let position = receivers.position(&a.identifier)?;
    assert!(position.presented().is_empty());
    assert_eq!(position.heads().pairs(), [head_of(&r)?]);
    assert_eq!(position.contested_since(), None);

    assert_eq!(
        receivers.refuse(&Commit::at(8, &[], vec![tail(&a, 0)?]))?,
        KeyAdvanceError::ZeroSequenceOnHeld {
            identifier: a.identifier
        }
    );
    Ok(())
}

/// A second re-presentation of an unheld position replaces `presented`.
#[test]
fn a_new_re_presentation_replaces_presented() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.commit(&Commit::at(2, &[a.identifier], vec![tail(&b, 6)?]))?;
    receivers.membership(&[], 4)?;
    receivers.commit(&Commit::at(5, &[], vec![tail(&a, 0)?]))?;
    receivers.membership(&[], 5 + MAX_STAGED_EPOCHS)?;
    receivers.commit(&Commit::at(5 + MAX_STAGED_EPOCHS, &[], vec![tail(&b, 0)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.presented(),
        [head_of(&b)?]
    );
    Ok(())
}

/// A Re-presentation re-attaches in its own advance: X, Linear and released,
/// is presented again from 0, every head lies on the presented chain, and
/// the position is Linear at its head with `presented` empty.
#[test]
fn a_re_presentation_that_holds_every_head_re_attaches_at_once() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    receivers.seat(&x.identifier)?;
    receivers.membership(&[], 2)?;
    assert!(!receivers.keeps_bytes(&x.identifier)?);
    receivers.commit(&Commit::at(2, &[], vec![tail(&x, 0)?]))?;
    let position = receivers.position(&x.identifier)?;
    assert!(position.presented().is_empty());
    assert_eq!(position.heads().pairs(), [head_of(&x)?]);
    assert!(receivers.keeps_bytes(&x.identifier)?);
    Ok(())
}

/// An advance that extends a `presented` tip replaces that tip: one tip
/// remains, the extended one, and the unranked tips keep no prefix of it.
#[test]
fn extending_a_presented_tip_replaces_it() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.membership(&[], 2)?;
    receivers.commit(&Commit::at(2, &[], vec![tail(&b, 0)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.presented(),
        [head_of(&b)?]
    );
    let extended = b.rotate(42)?;
    receivers.commit(&Commit::at(3, &[], vec![tail(&extended, 7)?]))?;
    let position = receivers.position(&a.identifier)?;
    assert_eq!(position.presented(), [head_of(&extended)?]);
    assert_eq!(position.heads().pairs(), [head_of(&a)?]);
    Ok(())
}

// ---------------------------------------------------------------------------
// `recovered_at` (§9.7.1, "`recovered_at`")
// ---------------------------------------------------------------------------

/// A Linear advance onto a chain whose latest `RootRecovery` the position
/// does not name records it with the epoch the Commit creates; an Extend
/// past the same recovery keeps that epoch; and a dominating branch with no
/// recovery sets `recovered_at` to null; a later recovery on the head chain
/// replaces the earlier one. Each move of `recovered_at` nulls
/// `reseat`, and an advance that leaves it in place keeps `reseat`.
#[test]
fn recovered_at_follows_the_head_chains_latest_recovery() -> TestResult {
    let prefix = identity_x(2)?;
    let lost = prefix.clone().recover_lost(90, Some(91), 92)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(
        1,
        &[prefix.identifier],
        vec![tail(&prefix, 0)?],
    ))?;
    assert_eq!(receivers.position(&prefix.identifier)?.recovered_at(), None);

    receivers.commit(&Commit::at(4, &[prefix.identifier], vec![tail(&lost, 3)?]))?;
    let recovery = RecoveredAt::new(5, 3, lost.head)?;
    assert_eq!(
        receivers.position(&prefix.identifier)?.recovered_at(),
        Some(recovery)
    );

    let reseat = Reseat::new(7, 1, true)?;
    set_reseat(&mut receivers, &prefix, reseat)?;
    let extended = lost.rotate(93)?;
    receivers.commit(&Commit::at(
        8,
        &[prefix.identifier],
        vec![tail(&extended, 4)?],
    ))?;
    let position = receivers.position(&prefix.identifier)?;
    assert_eq!(position.recovered_at(), Some(recovery));
    assert_eq!(position.reseat(), Some(reseat));

    // A later recovery on the head chain is the one `recovered_at` names.
    let second = extended.recover(95, Some(96), 97)?;
    receivers.commit(&Commit::at(
        9,
        &[prefix.identifier],
        vec![tail(&second, 5)?],
    ))?;
    let position = receivers.position(&prefix.identifier)?;
    assert_eq!(
        position.recovered_at(),
        Some(RecoveredAt::new(10, 5, second.head)?)
    );
    assert_eq!(position.reseat(), None);
    set_reseat(&mut receivers, &prefix, reseat)?;

    // A rollover at 3 ranks 1 against the `{Lost}` recovery's 2.
    let rollover = prefix.clone().rollover(94)?;
    receivers.commit(&Commit::at(
        10,
        &[prefix.identifier],
        vec![tail(&rollover, 3)?],
    ))?;
    let position = receivers.position(&prefix.identifier)?;
    assert_eq!(position.heads().pairs(), [head_of(&rollover)?]);
    assert_eq!(position.recovered_at(), None);
    assert_eq!(position.reseat(), None);
    Ok(())
}

/// A Contested result leaves `recovered_at` as it was: a recovery on one
/// tied branch is not recorded until a Linear result names it.
#[test]
fn a_contested_result_leaves_recovered_at_unchanged() -> TestResult {
    let prefix = identity_x(2)?;
    let recovery = prefix.clone().recover(90, Some(91), 92)?;
    let rollover = prefix.clone().rollover(94)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(
        1,
        &[prefix.identifier],
        vec![tail(&rollover, 0)?],
    ))?;
    receivers.commit(&Commit::at(
        2,
        &[prefix.identifier],
        vec![tail(&recovery, 3)?],
    ))?;
    let position = receivers.position(&prefix.identifier)?;
    assert_eq!(position.shape(), PositionShape::Contested);
    assert_eq!(position.recovered_at(), None);
    Ok(())
}

/// Writes `reseat` into both receivers' position for `identity`: the field
/// a re-seat (SCP-403) sets, which no advance sets.
fn set_reseat(receivers: &mut Receivers, identity: &Identity, reseat: Reseat) -> TestResult {
    let key = identity.identifier.to_string();
    for positions in [&mut receivers.first, &mut receivers.second] {
        positions
            .entries
            .get_mut(&key)
            .ok_or("no position")?
            .position
            .set_reseat(Some(reseat));
    }
    Ok(())
}

/// Two `RootRecovery` branches at one `seq`: `{CoSigns}` (rank 1) beats the
/// held `{Lost}` (rank 2). `recovered_at` names the winner's digest with the
/// epoch the Commit creates, and `reseat` is null, because the recovery it
/// names is another event at the same `seq`.
#[test]
fn a_recovery_at_the_same_seq_with_another_digest_moves_recovered_at() -> TestResult {
    let prefix = identity_x(2)?;
    let lost = prefix.clone().recover_lost(90, Some(91), 92)?;
    let cosigned = prefix.clone().recover(95, Some(96), 97)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(
        1,
        &[prefix.identifier],
        vec![tail(&prefix, 0)?],
    ))?;
    receivers.commit(&Commit::at(4, &[prefix.identifier], vec![tail(&lost, 3)?]))?;
    assert_eq!(
        receivers.position(&prefix.identifier)?.recovered_at(),
        Some(RecoveredAt::new(5, 3, lost.head)?)
    );
    set_reseat(&mut receivers, &prefix, Reseat::new(7, 1, true)?)?;
    receivers.commit(&Commit::at(
        8,
        &[prefix.identifier],
        vec![tail(&cosigned, 3)?],
    ))?;
    let position = receivers.position(&prefix.identifier)?;
    assert_eq!(position.heads().pairs(), [head_of(&cosigned)?]);
    assert_eq!(
        position.recovered_at(),
        Some(RecoveredAt::new(9, 3, cosigned.head)?)
    );
    assert_eq!(position.reseat(), None);
    Ok(())
}

/// More than eight `presented` tips refuse the advance (§9.7.1, "For
/// `presented`").
#[test]
fn a_ninth_presented_tip_is_refused() -> TestResult {
    let prefix = identity_x(5)?;
    let held = prefix.clone().rotate(40)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[held.identifier], vec![tail(&held, 0)?]))?;
    receivers.seat(&held.identifier)?;
    receivers.membership(&[], 2)?;
    receivers.commit(&Commit::at(
        2,
        &[],
        vec![tail(&prefix.clone().rotate(41)?, 0)?],
    ))?;
    let seven = (42..49)
        .map(|seed| tail(&prefix.clone().rotate(seed)?, 6))
        .collect::<TestResult<Vec<_>>>()?;
    receivers.commit(&Commit::at(3, &[], seven))?;
    assert_eq!(receivers.position(&held.identifier)?.presented().len(), 8);
    assert_eq!(
        receivers.refuse(&Commit::at(4, &[], vec![tail(&prefix.rotate(49)?, 6)?]))?,
        KeyAdvanceError::TooManyPresented {
            identifier: held.identifier,
            count: 9,
        }
    );
    Ok(())
}

/// A held position whose bytes this member does not keep, here one whose
/// identity holds a leaf again with no re-presentation, refuses an advance
/// rather than reading the position as having no chain.
#[test]
fn a_held_position_without_its_chain_bytes_refuses_an_advance() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    receivers.seat(&x.identifier)?;
    receivers.membership(&[], 2)?;
    let x4 = x.rotate(60)?;
    assert_eq!(
        receivers.refuse(&Commit::at(2, &[x4.identifier], vec![tail(&x4, 4)?]))?,
        KeyAdvanceError::ChainBytesAbsent {
            identifier: x4.identifier
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Seating (§9.7.1, "Checks before the leaf check", "What an Add or reset
// re-add of X records")
// ---------------------------------------------------------------------------

/// The bugs reviewer's trace: X staged at 100, its bytes released by the
/// merge that creates 164, then an Add of X at 170. The position is not held
/// at 170, so the seat is refused and both receivers are unchanged.
#[test]
fn a_seat_of_a_position_released_after_sixty_four_epochs_is_refused() -> TestResult {
    let x = identity_x(2)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(100, &[], vec![tail(&x, 0)?]))?;
    receivers.membership(&[], 164)?;
    assert!(!receivers.keeps_bytes(&x.identifier)?);
    receivers.created_epoch = 170;
    assert_eq!(
        receivers.seat_refused(&x.identifier)?,
        SeatError::NotHeld {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// A Contested position cannot be seated.
#[test]
fn a_contested_position_is_not_seated() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[], vec![tail(&a, 0)?]))?;
    receivers.commit(&Commit::at(2, &[], vec![tail(&b, 6)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.shape(),
        PositionShape::Contested
    );
    assert_eq!(
        receivers.seat_refused(&a.identifier)?,
        SeatError::Contested {
            identifier: a.identifier
        }
    );
    Ok(())
}

/// A held position whose bytes this member does not keep is not seated: X
/// left and its bytes went, and a tree that holds X's leaf again sends the
/// Add.
#[test]
fn a_held_position_without_its_chain_bytes_is_not_seated() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    receivers.seat(&x.identifier)?;
    receivers.membership(&[], 2)?;
    receivers.created_holders = vec![x.identifier];
    assert_eq!(
        receivers.seat_refused(&x.identifier)?,
        SeatError::ChainBytesAbsent {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// Seating a position with a non-empty `presented` whose chain diverges
/// below the recorded head: `heads` becomes the `presented` tips, `presented`
/// is emptied, staging is cleared, and the chain through the new head is
/// kept, so the next advance extends it.
#[test]
fn seating_takes_the_presented_tips_as_heads() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.membership(&[], 2)?;
    receivers.commit(&Commit::at(2, &[], vec![tail(&b, 0)?]))?;
    let staged = receivers.position(&a.identifier)?;
    assert_eq!(staged.heads().pairs(), [head_of(&a)?]);
    assert_eq!(staged.presented(), [head_of(&b)?]);
    assert_eq!(staged.pending_since(), Some(2));

    receivers.seat(&a.identifier)?;
    let seated = receivers.position(&a.identifier)?;
    assert_eq!(seated.heads().pairs(), [head_of(&b)?]);
    assert!(seated.presented().is_empty());
    assert_eq!(seated.staging(), None);
    assert!(receivers.keeps_bytes(&a.identifier)?);

    let extended = b.rotate(43)?;
    receivers.commit(&Commit::at(4, &[a.identifier], vec![tail(&extended, 7)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.heads().pairs(),
        [head_of(&extended)?]
    );
    Ok(())
}

/// A `MemberJoined` leaf whose `subject_did` is not an identifier.
#[test]
fn a_seat_leaf_that_names_no_identifier_is_refused() -> TestResult {
    let mut receivers = Receivers::new()?;
    let commit = receivers.next_commit();
    let leaves = |_: &[scp_event_log::payload::KeyPositionRecordedPayload], _| {
        Ok(vec![super::context_leaf(
            EventType::MemberJoined,
            1,
            scp_event_log::payload::encode_payload(
                &scp_event_log::payload::MembershipChangePayload {
                    subject_did: "not an identifier".to_owned(),
                    role_name: "plain".to_owned(),
                },
            )?,
        )?])
    };
    assert_eq!(
        receivers.refuse_merge(&commit, &leaves)?,
        super::super::KeyMergeError::Seat(SeatError::MalformedLeaf {
            event_type: EventType::MemberJoined
        })
    );
    Ok(())
}

/// A `MemberReset` leaf seats too: X, staged by its own inception while it
/// holds a leaf, loses its staging when the reset re-add merges.
#[test]
fn a_member_reset_leaf_seats_its_identity() -> TestResult {
    let x = identity_x(2)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    assert_eq!(receivers.position(&x.identifier)?.pending_since(), Some(1));
    let commit = receivers.next_commit();
    let subject = x.identifier;
    let leaves = move |_: &[scp_event_log::payload::KeyPositionRecordedPayload], _| {
        Ok(vec![super::context_leaf(
            EventType::MemberReset,
            1,
            scp_event_log::payload::encode_payload(&scp_event_log::payload::MemberResetPayload {
                subject_did: subject.to_string(),
                last_known_epoch: None,
                reset_counter: None,
                reason: "Corrupted".to_owned(),
            })?,
        )?])
    };
    receivers
        .run(&commit, &leaves)?
        .map_err(|refusal| format!("{refusal:?}"))?;
    assert_eq!(receivers.position(&x.identifier)?.staging(), None);
    Ok(())
}

/// A reset re-add of an identity whose position has `presented` tips is
/// refused: a Commit that seats them is an Add (§9.7.1, "Checks before the
/// leaf check").
#[test]
fn a_reset_of_an_identity_with_presented_tips_is_refused() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.membership(&[], 2)?;
    receivers.commit(&Commit::at(2, &[], vec![tail(&b, 0)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.presented(),
        [head_of(&b)?]
    );
    let commit = receivers.next_commit();
    let subject = a.identifier;
    let leaves = move |_: &[scp_event_log::payload::KeyPositionRecordedPayload], _| {
        Ok(vec![super::context_leaf(
            EventType::MemberReset,
            1,
            scp_event_log::payload::encode_payload(&scp_event_log::payload::MemberResetPayload {
                subject_did: subject.to_string(),
                last_known_epoch: None,
                reset_counter: None,
                reason: "Corrupted".to_owned(),
            })?,
        )?])
    };
    assert_eq!(
        receivers.refuse_merge(&commit, &leaves)?,
        super::super::KeyMergeError::Seat(SeatError::ResetWithPresented {
            identifier: a.identifier
        })
    );
    Ok(())
}
