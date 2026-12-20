//! The held set, Re-presentation, the per-stager pending cap, seating and
//! `recovered_at` (§9.7.1; SCP-401 AC1 tests 18 and 19, AC3).

use super::super::{
    LeafHolders, MAX_PENDING_POSITIONS, MAX_STAGED_EPOCHS, PositionShape, RecoveredAt, Reseat,
};
use super::{
    Commit, Identity, KeyAdvanceError, Receivers, TestResult, committer, head_of, identity_x,
    incept, member, tail,
};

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
/// merge deletes X's chain bytes and keeps its digests.
#[test]
fn a_member_left_releases_the_chain_bytes_and_keeps_the_digests() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    receivers.seat(&x.identifier)?;
    assert!(receivers.keeps_bytes(&x.identifier)?);
    let before = receivers.position(&x.identifier)?;

    receivers.membership(&[], 3);
    assert!(!receivers.keeps_bytes(&x.identifier)?);
    assert_eq!(receivers.position(&x.identifier)?, before);
    assert!(
        !receivers
            .first
            .is_held(&x.identifier, &LeafHolders::default(), 3)
    );
    let hash = receivers.hash()?;
    assert_eq!(hash, receivers.hash()?);

    // A frame that would attach to the released chain is a re-presentation
    // case now, and a frame from 1 attaches to nothing.
    let x4 = x.clone().rotate(60)?;
    assert_eq!(
        receivers.commit(&Commit::at(3, &[], vec![tail(&x4, 4)?])),
        Err(KeyAdvanceError::NoAttachment {
            identifier: x.identifier,
            seq: 4,
        })
    );
    Ok(())
}

/// A staged position is pending from `pending_since` until
/// `pending_since` + 64, and its bytes go when it stops.
#[test]
fn a_staged_position_stops_pending_at_sixty_four_epochs() -> TestResult {
    let x = identity_x(2)?;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(10, &[], vec![tail(&x, 0)?]))?;
    let none = LeafHolders::default();
    let last = 10 + MAX_STAGED_EPOCHS - 1;
    assert!(receivers.first.is_held(&x.identifier, &none, last));
    assert!(!receivers.first.is_held(&x.identifier, &none, last + 1));
    receivers.membership(&[], last);
    assert!(receivers.keeps_bytes(&x.identifier)?);
    receivers.membership(&[], last + 1);
    assert!(!receivers.keeps_bytes(&x.identifier)?);
    // Holding a leaf keeps the position held whatever `pending_since` says.
    let holders: LeafHolders = std::iter::once(x.identifier).collect();
    assert!(receivers.first.is_held(&x.identifier, &holders, last + 1));
    Ok(())
}

/// A 14th position pending with one `staged_by` refuses the Commit.
#[test]
fn a_fourteenth_pending_position_of_one_stager_is_refused() -> TestResult {
    let all = identities(14)?;
    let a = member(0xA1);
    let mut receivers = Receivers::default();
    receivers.commit(&staging(a, 1, &all[..13])?)?;
    assert_eq!(
        receivers.commit(&staging(a, 2, &all[13..])?),
        Err(KeyAdvanceError::PendingCap {
            staged_by: a,
            count: MAX_PENDING_POSITIONS + 1,
        })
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
    let mut receivers = Receivers::default();
    receivers.commit(&staging(a, 1, &all[..13])?)?;
    assert!(matches!(
        receivers.commit(&staging(a, 2, &all[26..27])?),
        Err(KeyAdvanceError::PendingCap { count: 14, .. })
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
        receivers.seat(&member(0x77)),
        Err(KeyAdvanceError::NoPosition {
            identifier: member(0x77)
        })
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
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.commit(&Commit::at(2, &[a.identifier], vec![tail(&b, 6)?]))?;
    receivers.membership(&[], 4);
    assert!(!receivers.keeps_bytes(&a.identifier)?);
    let mut heads = vec![head_of(&a)?, head_of(&b)?];
    heads.sort_by_key(|pair| pair.event_digest);

    receivers.commit(&Commit::at(5, &[], vec![tail(&a, 0)?]))?;
    let position = receivers.position(&a.identifier)?;
    assert_eq!(position.presented(), [head_of(&a)?]);
    assert_eq!(position.heads(), heads);
    assert_eq!(position.pending_since(), Some(5));
    assert_eq!(position.staged_by(), Some(&committer()));

    receivers.commit(&Commit::at(6, &[], vec![tail(&r, 6)?]))?;
    let position = receivers.position(&a.identifier)?;
    let mut presented = vec![head_of(&a)?, head_of(&r)?];
    presented.sort_by_key(|pair| pair.event_digest);
    assert_eq!(position.presented(), presented);
    assert_eq!(position.heads(), heads);
    assert_eq!(position.shape(), PositionShape::Contested);

    receivers.commit(&Commit::at(7, &[], vec![tail(&b, 6)?]))?;
    let position = receivers.position(&a.identifier)?;
    assert!(position.presented().is_empty());
    assert_eq!(position.heads(), [head_of(&r)?]);
    assert_eq!(position.contested_since(), None);

    assert_eq!(
        receivers.commit(&Commit::at(8, &[], vec![tail(&a, 0)?])),
        Err(KeyAdvanceError::ZeroSequenceOnHeld {
            identifier: a.identifier
        })
    );
    Ok(())
}

/// A second re-presentation of an unheld position replaces `presented`.
#[test]
fn a_new_re_presentation_replaces_presented() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(1, &[a.identifier], vec![tail(&a, 0)?]))?;
    receivers.seat(&a.identifier)?;
    receivers.commit(&Commit::at(2, &[a.identifier], vec![tail(&b, 6)?]))?;
    receivers.membership(&[], 4);
    receivers.commit(&Commit::at(5, &[], vec![tail(&a, 0)?]))?;
    receivers.membership(&[], 5 + MAX_STAGED_EPOCHS);
    receivers.commit(&Commit::at(5 + MAX_STAGED_EPOCHS, &[], vec![tail(&b, 0)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.presented(),
        [head_of(&b)?]
    );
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
    let lost = prefix.clone().recover_lost(90, 91, 92)?;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(
        1,
        &[prefix.identifier],
        vec![tail(&prefix, 0)?],
    ))?;
    assert_eq!(receivers.position(&prefix.identifier)?.recovered_at(), None);

    receivers.commit(&Commit::at(4, &[prefix.identifier], vec![tail(&lost, 3)?]))?;
    let recovery = RecoveredAt {
        epoch: 5,
        seq: 3,
        event_digest: lost.head,
    };
    assert_eq!(
        receivers.position(&prefix.identifier)?.recovered_at(),
        Some(recovery)
    );

    let reseat = Reseat {
        request_seq: 7,
        count: 1,
        open: true,
    };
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
    let second = extended.recover(95, 96, 97)?;
    receivers.commit(&Commit::at(
        9,
        &[prefix.identifier],
        vec![tail(&second, 5)?],
    ))?;
    let position = receivers.position(&prefix.identifier)?;
    assert_eq!(
        position.recovered_at(),
        Some(RecoveredAt {
            epoch: 10,
            seq: 5,
            event_digest: second.head,
        })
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
    assert_eq!(position.heads(), [head_of(&rollover)?]);
    assert_eq!(position.recovered_at(), None);
    assert_eq!(position.reseat(), None);
    Ok(())
}

/// A Contested result leaves `recovered_at` as it was: a recovery on one
/// tied branch is not recorded until a Linear result names it.
#[test]
fn a_contested_result_leaves_recovered_at_unchanged() -> TestResult {
    let prefix = identity_x(2)?;
    let recovery = prefix.clone().recover(90, 91, 92)?;
    let rollover = prefix.clone().rollover(94)?;
    let mut receivers = Receivers::default();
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
            .reseat = Some(reseat);
    }
    Ok(())
}

/// More than eight `presented` tips refuse the advance (§9.7.1, "For
/// `presented`").
#[test]
fn a_ninth_presented_tip_is_refused() -> TestResult {
    let prefix = identity_x(5)?;
    let held = prefix.clone().rotate(40)?;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(1, &[held.identifier], vec![tail(&held, 0)?]))?;
    receivers.seat(&held.identifier)?;
    receivers.membership(&[], 2);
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
        receivers.commit(&Commit::at(4, &[], vec![tail(&prefix.rotate(49)?, 6)?])),
        Err(KeyAdvanceError::TooManyPresented {
            identifier: held.identifier,
            count: 9,
        })
    );
    Ok(())
}

/// A held position whose bytes this member does not keep, here one whose
/// identity holds a leaf again with no re-presentation, refuses an advance
/// rather than reading the position as having no chain.
#[test]
fn a_held_position_without_its_chain_bytes_refuses_an_advance() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = Receivers::default();
    receivers.commit(&Commit::at(1, &[x.identifier], vec![tail(&x, 0)?]))?;
    receivers.seat(&x.identifier)?;
    receivers.membership(&[], 2);
    let x4 = x.rotate(60)?;
    assert_eq!(
        receivers.commit(&Commit::at(2, &[x4.identifier], vec![tail(&x4, 4)?])),
        Err(KeyAdvanceError::ChainBytesAbsent {
            identifier: x4.identifier
        })
    );
    Ok(())
}

/// No epoch follows `u64::MAX`, so a Commit sent in it records nothing.
#[test]
fn a_commit_in_the_last_epoch_is_refused() -> TestResult {
    let x = identity_x(1)?;
    let mut receivers = Receivers::default();
    assert_eq!(
        receivers.commit(&Commit::at(u64::MAX, &[x.identifier], vec![tail(&x, 0)?])),
        Err(KeyAdvanceError::EpochExhausted { epoch: u64::MAX })
    );
    receivers.commit(&Commit::at(
        u64::MAX - 1,
        &[x.identifier],
        vec![tail(&x, 0)?],
    ))?;
    Ok(())
}
