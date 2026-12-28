//! One re-seat per recovery and the `reseat` transitions
//! (`09-security-model.md` §9.7.1, "One re-seat per recovery" and "A newer
//! request supersedes"; SCP-402 criteria 5 and 6).
//!
//! X's `RootRecovery` R at 11 cuts off every leaf under K′ (`point(41)?`);
//! K″ (`point(42)?`), installed at 12, is above R. In the trees these tests
//! build, the context leaf sits at index 0, [`committer`] at 1, and X's
//! leaves from 2. Each verdict is read at both receivers on the merged
//! positions of the last merged Commit.

use super::super::{
    AttestedKey, KeyMergeError, PlacedLeaf, PositionShape, RecoveredAt, Reseat, ReseatError,
    check_reseat_per_recovery,
};
use super::standing::{recovered_x, recovery_recorded};
use super::{
    Commit, Identity, Receivers, TestResult, attested, body, committer, held_by, identity_x,
    member, point, points, tail,
};

impl Receivers {
    /// The verdict both receivers give a Commit whose tree at `E` holds
    /// `before` and whose created tree holds `after`.
    fn reseat(
        &self,
        before: &[PlacedLeaf<'_>],
        after: &[PlacedLeaf<'_>],
    ) -> Result<(), ReseatError> {
        let first = check_reseat_per_recovery(before, after, &self.merged.0);
        assert_eq!(
            first,
            check_reseat_per_recovery(before, after, &self.merged.1),
            "the two receivers judge the re-seat differently"
        );
        first
    }

    /// `identity`'s recorded `reseat` at both receivers, which must agree.
    fn recorded_reseat(&self, identity: &Identity) -> TestResult<Option<Reseat>> {
        let first = self.position(&identity.identifier)?.reseat();
        let second = self
            .second
            .position(&identity.identifier)
            .ok_or("the second receiver records the position")?
            .reseat();
        assert_eq!(first, second, "the two receivers record different reseats");
        Ok(first)
    }
}

/// The leaf at `leaf_index` under `key`.
const fn at(leaf_index: u32, key: AttestedKey<'_>) -> PlacedLeaf<'_> {
    PlacedLeaf { leaf_index, key }
}

/// The Commit that records R for the first time leaves L, now cut off, and
/// no leaf above R; X held no leaf above R before it either, so it is
/// accepted.
#[test]
fn a_commit_that_records_the_recovery_first_is_accepted() -> TestResult {
    let x = recovered_x()?;
    let receivers = recovery_recorded(&x)?;
    let k1 = point(41)?;
    let l = at(2, attested(&x.identifier, &k1));
    assert_eq!(receivers.reseat(&[l], &[l]), Ok(()));
    Ok(())
}

/// Receivers that recorded R and then K″.
fn post_recovery_key_recorded() -> TestResult<(Receivers, Identity)> {
    let x = recovered_x()?;
    let mut receivers = recovery_recorded(&x)?;
    receivers.commit(&Commit {
        committer: x.identifier,
        ..Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?])
    })?;
    Ok((receivers, x))
}

/// A Commit that removes X's last leaf, L included, is accepted: X then
/// holds no leaf R cut off.
#[test]
fn a_commit_that_removes_the_last_leaf_is_accepted() -> TestResult {
    let (receivers, x) = post_recovery_key_recorded()?;
    let [k1, k2] = points([41, 42])?;
    let l = at(2, attested(&x.identifier, &k1));
    let d = at(3, attested(&x.identifier, &k2));
    assert_eq!(receivers.reseat(&[l, d], &[]), Ok(()));
    assert_eq!(receivers.reseat(&[d], &[]), Ok(()));
    Ok(())
}

/// A Commit that takes D, X's last leaf above R, while L remains is
/// rejected, whatever takes it: another member's Remove of D, D's
/// self-Remove, and an own-device Commit that removes D and adds a leaf
/// under K′. The tree before the Commit holds D, so a check that read it
/// alone would accept each.
#[test]
fn removing_the_last_post_recovery_leaf_beside_a_cut_off_leaf_is_rejected() -> TestResult {
    let (receivers, x) = post_recovery_key_recorded()?;
    let [k1, k2, other] = points([41, 42, 12])?;
    let l = at(2, attested(&x.identifier, &k1));
    let d = at(3, attested(&x.identifier, &k2));
    let added = at(3, attested(&x.identifier, &k1));
    let member = committer();
    let c = at(1, attested(&member, &other));
    let rejected = Err(ReseatError::LastPostRecoveryLeafRemoved {
        identifier: x.identifier,
    });
    for (shape, before, after) in [
        ("another member's Remove", &[c, l, d][..], &[c, l][..]),
        ("a self-Remove", &[l, d][..], &[l][..]),
        ("an own-device Commit", &[l, d][..], &[l, added][..]),
    ] {
        assert_eq!(receivers.reseat(before, after), rejected, "{shape}");
    }
    assert_eq!(receivers.reseat(&[l, d], &[l, d]), Ok(()));
    assert_eq!(receivers.reseat(&[l, d], &[d]), Ok(()));
    Ok(())
}

/// X held no leaf above R before the Commit and holds none after it: the
/// Commit is accepted, however many cut-off leaves it leaves.
#[test]
fn an_identity_that_held_no_post_recovery_leaf_is_accepted() -> TestResult {
    let (receivers, x) = post_recovery_key_recorded()?;
    let [k, k1] = points([40, 41])?;
    let l = at(2, attested(&x.identifier, &k1));
    let older = at(3, attested(&x.identifier, &k));
    assert_eq!(receivers.reseat(&[l, older], &[l]), Ok(()));
    assert_eq!(receivers.reseat(&[l], &[l, older]), Ok(()));
    Ok(())
}

/// An identity whose head chain holds no `RootRecovery` has no leaf a
/// recovery cut off, so the rule never rejects it.
#[test]
fn an_identity_without_a_recovery_is_accepted() -> TestResult {
    let x = identity_x(3)?;
    let receivers = held_by(&x)?;
    let [superseded, current] = points([11, 12])?;
    let stale = at(2, attested(&x.identifier, &superseded));
    let d = at(3, attested(&x.identifier, &current));
    assert_eq!(receivers.reseat(&[stale, d], &[stale]), Ok(()));
    Ok(())
}

/// After R and K″ are recorded, X holds two cut-off leaves, C at 2 and L at
/// 3; a re-seat with `request_seq` 0 removes L and places P under K″ at 3.
fn reseated() -> TestResult<(Receivers, Identity)> {
    let (mut receivers, x) = post_recovery_key_recorded()?;
    let id = x.identifier;
    receivers.commit(&Commit {
        removed: vec![3],
        reseat: Some((id, 0, 3)),
        ..Commit::at(4, &[id, id], Vec::new())
    })?;
    Ok((receivers, x))
}

/// A re-seat sets `reseat` to its `request_seq`, a `count` one higher, `open`
/// true and its Add's leaf index; a superseding re-seat moves each again.
#[test]
fn a_reseat_records_its_request_count_and_leaf_index() -> TestResult {
    let (mut receivers, x) = reseated()?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, Some(3))?)
    );
    let id = x.identifier;
    receivers.commit(&Commit {
        removed: vec![3],
        reseat: Some((id, 1, 4)),
        created: Some(vec![id, id, id]),
        ..Commit::at(5, &[id, id], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(1, 2, true, Some(4))?)
    );
    Ok(())
}

/// A re-seat of an identity whose position records no recovery is refused
/// at the merge, at both receivers.
#[test]
fn a_reseat_without_a_recorded_recovery_is_refused() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = held_by(&x)?;
    let id = x.identifier;
    let refusal = receivers.refuse_merge(
        &Commit {
            reseat: Some((id, 0, 2)),
            ..Commit::at(3, &[id], Vec::new())
        },
        &super::recorded,
    )?;
    assert_eq!(
        refusal,
        KeyMergeError::ReseatWithoutRecovery { identifier: id }
    );
    Ok(())
}

/// A Commit that replaces P (an Update proposal from P's leaf, committed by
/// another member) removes no leaf, so it keeps `leaf_index` and `open`.
#[test]
fn a_replacement_of_the_reseated_leaf_keeps_the_index_and_open() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    receivers.commit(&Commit::at(5, &[id, id], Vec::new()))?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, Some(3))?)
    );
    Ok(())
}

/// P's own Commit sets `open` false and keeps the index; after it, P is a
/// post-recovery leaf, so a Remove of P while C remains is rejected.
#[test]
fn the_reseated_leafs_own_commit_closes_it() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    receivers.commit(&Commit {
        sender_leaf_index: 3,
        ..Commit::at(5, &[id, id], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, false, Some(3))?)
    );
    receivers.commit(&Commit {
        removed: vec![3],
        created: Some(vec![id]),
        ..Commit::at(6, &[id, id], Vec::new())
    })?;
    let [k1, k2] = points([41, 42])?;
    let c = at(2, attested(&x.identifier, &k1));
    let p = at(3, attested(&x.identifier, &k2));
    assert_eq!(
        receivers.reseat(&[c, p], &[c]),
        Err(ReseatError::LastPostRecoveryLeafRemoved { identifier: id })
    );
    Ok(())
}

/// X holds C and the open re-seated leaf P. A Remove of P is accepted: P
/// counts as cut off, so X held no post-recovery leaf before the Commit. It
/// leaves `leaf_index` null and `open` true, so X can still sign a newer
/// request.
#[test]
fn removing_the_open_reseated_leaf_is_accepted_and_clears_its_index() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    receivers.commit(&Commit {
        removed: vec![3],
        created: Some(vec![id]),
        ..Commit::at(5, &[id, id], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, None)?)
    );
    let [k1, k2] = points([41, 42])?;
    let c = at(2, attested(&x.identifier, &k1));
    let p = at(3, attested(&x.identifier, &k2));
    assert_eq!(receivers.reseat(&[c, p], &[c]), Ok(()));
    Ok(())
}

/// X holds C2, the open re-seated leaf P and a second post-recovery leaf Q
/// from a reset re-add. A Remove of Q leaves C2 and P, and P counts as cut
/// off, so the Remove is rejected; the same leaves with P closed are
/// accepted.
#[test]
fn removing_the_other_post_recovery_leaf_beside_the_open_one_is_rejected() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    receivers.commit(&Commit {
        removed: vec![4],
        created: Some(vec![id, id]),
        ..Commit::at(5, &[id, id, id], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, Some(3))?)
    );
    let [k1, k2] = points([41, 42])?;
    let c2 = at(2, attested(&x.identifier, &k1));
    let p = at(3, attested(&x.identifier, &k2));
    let q = at(4, attested(&x.identifier, &k2));
    assert_eq!(
        receivers.reseat(&[c2, p, q], &[c2, p]),
        Err(ReseatError::LastPostRecoveryLeafRemoved { identifier: id })
    );
    Ok(())
}

/// After a Remove of P clears `leaf_index`, an Add places Y's leaf at index
/// 3. Y's own Commit from that index is not the re-seated leaf's Commit, so
/// X's `reseat` keeps `open` true and `leaf_index` null.
#[test]
fn a_reused_index_is_not_the_reseated_leaf() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    let y = member(0x0B);
    receivers.commit(&Commit {
        removed: vec![3],
        created: Some(vec![id]),
        ..Commit::at(5, &[id, id], Vec::new())
    })?;
    receivers.commit(&Commit {
        created: Some(vec![id, y]),
        ..Commit::at(6, &[id], Vec::new())
    })?;
    receivers.commit(&Commit {
        sender_leaf_index: 3,
        ..Commit::at(7, &[id, y], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, None)?)
    );
    Ok(())
}

/// X's merged position is Contested: its branches tie at 12, above R, one
/// installing K″ and one another key. "One re-seat per recovery" does not
/// judge it, so the Remove of D that a Linear position rejects is accepted.
#[test]
fn a_contested_position_is_not_judged() -> TestResult {
    let prefix = identity_x(3)?
        .rotate(40)?
        .install_hosts(&[(60, 61)])?
        .install_hosts(&[(62, 63)])?
        .install_hosts(&[(64, 65)])?
        .install_hosts(&[(66, 67)])?
        .rotate(41)?
        .install_hosts(&[(68, 69)])?
        .recover(0x50, None, 0x51)?;
    let a = prefix.clone().rotate(42)?;
    let b = prefix.rotate(43)?;
    let mut receivers = recovery_recorded(&a)?;
    receivers.commit(&Commit::at(3, &[a.identifier], vec![body(&a, 12, 13)?]))?;
    receivers.commit(&Commit::at(4, &[a.identifier], vec![tail(&b, 12)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.shape(),
        PositionShape::Contested
    );
    let [k1, k2] = points([41, 42])?;
    let l = at(2, attested(&a.identifier, &k1));
    let d = at(3, attested(&a.identifier, &k2));
    assert_eq!(receivers.reseat(&[l, d], &[l]), Ok(()));
    Ok(())
}

/// X after a second `RootRecovery` R2 at 13, which keeps K″ `Current`,
/// above the events the receivers of [`reseated`] hold.
fn recovered_twice(x: &Identity) -> TestResult<Identity> {
    x.clone().recover(0x53, None, 0x54)
}

/// X re-seats P, P commits, and a later Commit records R2: `recovered_at`
/// moves, so `reseat` is null, and a re-seat for R2 records `request_seq`
/// 0 and `count` 1 afresh.
#[test]
fn a_second_recovery_clears_reseat() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    receivers.commit(&Commit {
        sender_leaf_index: 3,
        ..Commit::at(5, &[id, id], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, false, Some(3))?)
    );
    let before = receivers.position(&id)?.recovered_at();
    let twice = recovered_twice(&x)?;
    receivers.commit(&Commit::at(6, &[id, id], vec![tail(&twice, 13)?]))?;
    assert_ne!(receivers.position(&id)?.recovered_at(), before);
    assert_eq!(receivers.recorded_reseat(&x)?, None);
    receivers.commit(&Commit {
        removed: vec![2],
        reseat: Some((id, 0, 2)),
        ..Commit::at(7, &[id, id], Vec::new())
    })?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, Some(2))?)
    );
    Ok(())
}

/// An advance that leaves `recovered_at` naming the same recovery keeps
/// `reseat`, through the Commit path and at the position's one write of
/// the field, which compares the named recovery and not the epoch.
#[test]
fn an_advance_naming_the_same_recovery_keeps_reseat() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    let rotated = x.clone().rotate(44)?;
    receivers.commit(&Commit::at(5, &[id, id], vec![tail(&rotated, 13)?]))?;
    assert_eq!(
        receivers.recorded_reseat(&x)?,
        Some(Reseat::new(0, 1, true, Some(3))?)
    );

    let mut position = receivers.position(&id)?;
    let named = position.recovered_at().ok_or("R is recorded")?;
    let reseat = position.reseat();
    position.set_recovered_at(Some(RecoveredAt::new(
        named.epoch() + 1,
        named.seq(),
        named.event_digest(),
    )?));
    assert_eq!(position.reseat(), reseat);
    position.set_recovered_at(Some(RecoveredAt::new(
        named.epoch(),
        named.seq() + 1,
        named.event_digest(),
    )?));
    assert_eq!(position.reseat(), None);
    Ok(())
}

/// One Commit that records R2 and removes the open re-seated leaf P applies
/// its advance first, which nulls `reseat`, so the removal finds no
/// `reseat` and the Commit ends with `reseat` null (`05-contexts.md`
/// §5.13.3 rule 11: the advances, the Adds, then the change to a `reseat`
/// field). A re-seat placement in a Commit that carries an advance is
/// refused, at both receivers, because a re-seat carries no advance
/// (§5.16.7).
#[test]
fn a_commit_that_moves_recovered_at_applies_its_advance_first() -> TestResult {
    let (mut receivers, x) = reseated()?;
    let id = x.identifier;
    let twice = recovered_twice(&x)?;
    receivers.commit(&Commit {
        removed: vec![3],
        created: Some(vec![id]),
        ..Commit::at(5, &[id, id], vec![tail(&twice, 13)?])
    })?;
    assert_eq!(receivers.recorded_reseat(&x)?, None);

    let (mut receivers, x) = reseated()?;
    let twice = recovered_twice(&x)?;
    let refusal = receivers.refuse_merge(
        &Commit {
            removed: vec![2],
            reseat: Some((id, 1, 2)),
            ..Commit::at(5, &[id, id], vec![tail(&twice, 13)?])
        },
        &super::recorded,
    )?;
    assert_eq!(refusal, KeyMergeError::ReseatWithAdvance { identifier: id });
    Ok(())
}
