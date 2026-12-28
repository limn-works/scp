//! Leaf standing (§9.7.1, "The leaf-key rule", "Current", "Cut off by a
//! recovery"; §9.7.4.2 "Installation"; SCP-402 criterion 1).
//!
//! Every verdict is read at both receivers, and each expected value is
//! written from §9.7.1's conditions: the key state at the head lists the
//! attested key `Current` in `#active`, the head chain carries no abandoning
//! `CommitmentRollover`, and the key was installed at or above the latest
//! `RootRecovery`. `identity_x(r)` lists `point(2)?` as `#active` at 0 and
//! `point(10 + k − 1)` at each later `seq` k.

use scp_event_log::payload::Heads;

use super::super::{
    Entry, LeafStanding, MAX_STAGED_EPOCHS, PositionShape, StaleCause, installing_sequence,
};
use super::{
    Commit, Identity, Receivers, TestResult, attested, body, committer, head_of, held_by,
    identity_x, incept, member, point, points, tail, tree_of,
};

/// X's log for the cut-off trace: K (`point(40)?`) installed at 4, host
/// events at 5 to 8, K′ (`point(41)?`) installed at 9, which drops K, a host
/// event at 10, a `RootRecovery` at 11 that keeps K′ `Current`, and K″
/// (`point(42)?`) installed at 12.
pub(super) fn recovered_x() -> TestResult<Identity> {
    identity_x(3)?
        .rotate(40)?
        .install_hosts(&[(60, 61)])?
        .install_hosts(&[(62, 63)])?
        .install_hosts(&[(64, 65)])?
        .install_hosts(&[(66, 67)])?
        .rotate(41)?
        .install_hosts(&[(68, 69)])?
        .recover(0x50, None, 0x51)?
        .rotate(42)
}

/// Receivers holding X's events 0 to 10, X holding a leaf; then a member
/// other than X commits the `RootRecovery` at 11 in epoch 2.
pub(super) fn recovery_recorded(x: &Identity) -> TestResult<Receivers> {
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![body(x, 0, 11)?]))?;
    receivers.commit(&Commit::at(2, &[x.identifier], vec![body(x, 11, 12)?]))?;
    Ok(receivers)
}

/// Condition by condition: `Current` in `#active` at the head; `Superseded`;
/// an algorithm other than `0x01`; a Contested position; `presented`
/// non-empty; a position not held; no position.
#[test]
fn each_condition_of_current_decides_the_standing() -> TestResult {
    let x = identity_x(3)?;
    let receivers = held_by(&x)?;
    let [current, superseded] = points([12, 11])?;
    assert_eq!(
        receivers.standing(attested(&x.identifier, &current)),
        LeafStanding::Current
    );
    assert_eq!(
        receivers.standing(attested(&x.identifier, &superseded)),
        LeafStanding::Stale(StaleCause::NotCurrentInRole)
    );
    let mut other_algorithm = attested(&x.identifier, &current);
    other_algorithm.active_key_algorithm = 0x02;
    assert_eq!(
        receivers.standing(other_algorithm),
        LeafStanding::Stale(StaleCause::AlgorithmUnsupported)
    );
    let nobody = member(0x99);
    assert_eq!(
        receivers.standing(attested(&nobody, &current)),
        LeafStanding::Stale(StaleCause::NoPosition)
    );

    // Contested: two rank-3 branches from 5 tie.
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = held_by(&a)?;
    receivers.commit(&Commit::at(3, &[a.identifier], vec![tail(&b, 6)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.shape(),
        PositionShape::Contested
    );
    let [under_a, under_b] = points([40, 41])?;
    for key in [&under_a, &under_b] {
        assert_eq!(
            receivers.standing(attested(&a.identifier, key)),
            LeafStanding::Contested
        );
    }

    // Not held, then `presented` non-empty: X, Linear at A's head, leaves,
    // then a chain that holds no recorded head is presented from 0.
    let mut receivers = held_by(&a)?;
    receivers.membership(&[], 4)?;
    assert_eq!(
        receivers.standing(attested(&a.identifier, &under_a)),
        LeafStanding::Stale(StaleCause::NotHeld)
    );
    let c = identity_x(5)?.rotate(43)?;
    receivers.commit(&Commit::at(4, &[], vec![tail(&c, 0)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.presented(),
        [head_of(&c)?]
    );
    let under_c = point(43)?;
    assert_eq!(
        receivers.standing(attested(&a.identifier, &under_c)),
        LeafStanding::Stale(StaleCause::Presented)
    );
    Ok(())
}

/// A held Linear position whose chain bytes the member does not keep
/// refuses every leaf: no key state is read.
#[test]
fn a_held_position_without_its_chain_refuses_the_leaf() -> TestResult {
    let x = identity_x(3)?;
    let receivers = held_by(&x)?;
    let mut missing = receivers.first.clone();
    let key = x.identifier.to_string();
    let entry = missing.entries.get(&key).ok_or("X's position")?.clone();
    missing.entries.insert(
        key,
        Entry {
            position: entry.position,
            chains: None,
        },
    );
    let current = point(12)?;
    assert_eq!(
        missing.leaf_standing(
            attested(&x.identifier, &current),
            &receivers.created_tree(),
            receivers.created_epoch
        ),
        LeafStanding::Stale(StaleCause::ChainBytesAbsent)
    );
    Ok(())
}

/// The head chain of an abandoned identity makes its leaves stale, the
/// leaf whose key is still `Current` included.
#[test]
fn an_abandoning_rollover_makes_every_leaf_stale() -> TestResult {
    let before = identity_x(3)?;
    let mut receivers = held_by(&before)?;
    let current = point(12)?;
    assert_eq!(
        receivers.standing(attested(&before.identifier, &current)),
        LeafStanding::Current
    );
    let abandoned = before.abandon()?;
    receivers.commit(&Commit::at(
        3,
        &[abandoned.identifier],
        vec![tail(&abandoned, 4)?],
    ))?;
    assert_eq!(
        receivers.standing(attested(&abandoned.identifier, &current)),
        LeafStanding::Stale(StaleCause::Abandoned)
    );
    Ok(())
}

/// The cut-off trace: L1 under K (installed at 4) and L2 under K′
/// (installed at 9). A member other than X records X's `RootRecovery` at
/// 11, which keeps K′ `Current`: both leaves are cut off at both receivers.
/// X's own Commit then records K″ at 12, and a leaf under K″ is current
/// while L1 and L2 stay cut off.
#[test]
fn a_recorded_recovery_cuts_off_every_leaf_placed_before_it() -> TestResult {
    let x = recovered_x()?;
    let [k, k1, k2] = points([40, 41, 42])?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[x.identifier], vec![body(&x, 0, 11)?]))?;
    assert_eq!(
        receivers.standing(attested(&x.identifier, &k)),
        LeafStanding::Stale(StaleCause::NotCurrentInRole)
    );
    assert_eq!(
        receivers.standing(attested(&x.identifier, &k1)),
        LeafStanding::Current
    );

    receivers.commit(&Commit::at(2, &[x.identifier], vec![body(&x, 11, 12)?]))?;
    for key in [&k, &k1] {
        assert_eq!(
            receivers.standing(attested(&x.identifier, key)),
            LeafStanding::Stale(StaleCause::CutOffByRecovery)
        );
    }

    receivers.commit(&Commit {
        committer: x.identifier,
        ..Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?])
    })?;
    assert_eq!(
        receivers.standing(attested(&x.identifier, &k2)),
        LeafStanding::Current
    );
    for key in [&k, &k1] {
        assert_eq!(
            receivers.standing(attested(&x.identifier, key)),
            LeafStanding::Stale(StaleCause::CutOffByRecovery)
        );
    }
    Ok(())
}

/// The recovery rule: with the `RootRecovery` at 11 recorded, the key
/// installed at 12 is current, and the key installed at 9, which the key
/// state still lists `Current` in `#active`, is not. `installing_sequence`
/// reads 9 for it, not the recovery that re-lists it.
#[test]
fn the_recovery_rule_reads_the_installing_event() -> TestResult {
    let x = recovered_x()?;
    let [k1, k2] = points([41, 42])?;
    let mut receivers = recovery_recorded(&x)?;
    receivers.commit(&Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?]))?;
    assert_eq!(
        receivers.standing(attested(&x.identifier, &k2)),
        LeafStanding::Current
    );
    assert_eq!(
        receivers.standing(attested(&x.identifier, &k1)),
        LeafStanding::Stale(StaleCause::CutOffByRecovery)
    );
    Ok(())
}

/// `installing_sequence` returns the inception's `seq` for a key the
/// inception lists, the installing event's `seq` for a later key, the
/// installing event and not a later re-listing, and `None` for a key no
/// event lists.
#[test]
fn installing_sequence_names_the_event_that_installed_the_key() -> TestResult {
    let x = recovered_x()?;
    let units: Vec<&[u8]> = x.units().iter().map(Vec::as_slice).collect();
    let chain = match scp_kel::validate_entry(&x.identifier, &units).verdict {
        scp_kel::EntryVerdict::Valid { chains } => chains.single().cloned().ok_or("one chain")?,
        other => return Err(format!("expected a valid chain, got {other:?}").into()),
    };
    let [inception_active, k, k1, k2, host, unlisted] =
        [2, 40, 41, 42, 60, 77].map(crate::test_kel::key_id);
    let [inception_active, k, k1, k2, host, unlisted] =
        [inception_active?, k?, k1?, k2?, host?, unlisted?];
    assert_eq!(installing_sequence(&chain, &inception_active), Some(0));
    assert_eq!(installing_sequence(&chain, &k), Some(4));
    assert_eq!(installing_sequence(&chain, &k1), Some(9));
    assert_eq!(installing_sequence(&chain, &k2), Some(12));
    assert_eq!(installing_sequence(&chain, &host), Some(5));
    assert_eq!(installing_sequence(&chain, &unlisted), None);
    Ok(())
}

/// Per leaf: two leaves of X, one under the `Current` key and one under a
/// `Superseded` key, differ; placing a third leaf of X changes neither
/// verdict.
#[test]
fn standing_is_per_leaf_and_placing_a_leaf_changes_no_other() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = held_by(&x)?;
    let [current, superseded] = points([12, 11])?;
    let keys = [
        attested(&x.identifier, &current),
        attested(&x.identifier, &superseded),
    ];
    let before = keys.map(|key| receivers.standing(key));
    assert_eq!(
        before,
        [
            LeafStanding::Current,
            LeafStanding::Stale(StaleCause::NotCurrentInRole)
        ]
    );
    receivers.membership(&[x.identifier, x.identifier, x.identifier], 4)?;
    assert_eq!(keys.map(|key| receivers.standing(key)), before);
    Ok(())
}

/// A winning branch that holds no `RootRecovery` and still lists the key
/// keeps its leaf current; a leaf whose key only the losing branch
/// installed is stale.
#[test]
fn a_winning_branch_keeps_a_key_it_lists_current() -> TestResult {
    let base = identity_x(3)?;
    let losing = base.clone().rotate(60)?;
    let winning = base.rollover(70)?;
    let mut receivers = held_by(&losing)?;
    let [kept, losing_only] = points([12, 60])?;
    assert_eq!(
        receivers.standing(attested(&losing.identifier, &losing_only)),
        LeafStanding::Current
    );
    receivers.commit(&Commit::at(
        3,
        &[winning.identifier],
        vec![tail(&winning, 4)?],
    ))?;
    assert_eq!(
        receivers.position(&winning.identifier)?.heads(),
        &Heads::Linear(head_of(&winning)?)
    );
    assert_eq!(
        receivers.standing(attested(&winning.identifier, &kept)),
        LeafStanding::Current
    );
    assert_eq!(
        receivers.standing(attested(&winning.identifier, &losing_only)),
        LeafStanding::Stale(StaleCause::NotCurrentInRole)
    );
    Ok(())
}

/// A Divergence at 4 whose branch rotates K away wins under R6 and removes
/// the head at 6: L1 under K is stale from that Commit, and a leaf under the
/// key the winning branch lists is current. When the winning branch keeps
/// K, L1 stays current.
#[test]
fn a_lost_branch_makes_its_leaves_stale() -> TestResult {
    let base = identity_x(3)?;
    let main = base
        .clone()
        .install_hosts(&[(60, 61)])?
        .install_hosts(&[(62, 63)])?
        .install_hosts(&[(64, 65)])?;
    let rotating = base.clone().rollover(70)?.rotate(51)?;
    let keeping = base.rollover(71)?;
    let [k, rotated] = points([12, 51])?;

    let mut receivers = held_by(&main)?;
    assert_eq!(head_of(&main)?.seq, 6);
    assert_eq!(
        receivers.standing(attested(&main.identifier, &k)),
        LeafStanding::Current
    );
    receivers.commit(&Commit::at(
        3,
        &[main.identifier],
        vec![tail(&rotating, 4)?],
    ))?;
    assert_eq!(
        receivers.position(&main.identifier)?.heads(),
        &Heads::Linear(head_of(&rotating)?)
    );
    assert_eq!(
        receivers.standing(attested(&main.identifier, &k)),
        LeafStanding::Stale(StaleCause::NotCurrentInRole)
    );
    assert_eq!(
        receivers.standing(attested(&main.identifier, &rotated)),
        LeafStanding::Current
    );

    let mut receivers = held_by(&main)?;
    receivers.commit(&Commit::at(3, &[main.identifier], vec![tail(&keeping, 4)?]))?;
    assert_eq!(
        receivers.position(&main.identifier)?.heads(),
        &Heads::Linear(head_of(&keeping)?)
    );
    assert_eq!(
        receivers.standing(attested(&main.identifier, &k)),
        LeafStanding::Current
    );
    Ok(())
}

/// A pending position, which a Commit staged for an identity that holds no
/// leaf, is held: its leaf's standing reads its key state. After
/// `MAX_STAGED_EPOCHS` it is not held.
#[test]
fn a_pending_position_is_held_until_it_lapses() -> TestResult {
    let y = incept(0x31, 0x32, 0x33)?;
    let mut receivers = Receivers::new()?;
    receivers.commit(&Commit::at(1, &[], vec![tail(&y, 0)?]))?;
    let key = point(0x32)?;
    let tree = tree_of(committer(), &[]);
    assert_eq!(
        receivers.standing_in(attested(&y.identifier, &key), &tree, 1),
        LeafStanding::Current
    );
    assert_eq!(
        receivers.standing_in(attested(&y.identifier, &key), &tree, 1 + MAX_STAGED_EPOCHS),
        LeafStanding::Stale(StaleCause::NotHeld)
    );
    Ok(())
}
