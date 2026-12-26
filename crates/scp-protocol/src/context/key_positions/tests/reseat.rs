//! One re-seat per recovery (`09-security-model.md` §9.7.1, "One re-seat
//! per recovery"; SCP-402 criterion 5).
//!
//! X's `RootRecovery` R at 11 cuts off L, a leaf under K′ (`point(41)`);
//! D is a leaf under K″ (`point(42)`), installed at 12, above R. Each
//! verdict is read at both receivers on the merged positions of the last
//! merged Commit.

use super::super::{AttestedKey, ReseatError, check_reseat_per_recovery};
use super::standing::{recovered_x, recovery_recorded};
use super::{
    Commit, Receivers, TestResult, attested, body, committer, held_by, identity_x, points,
};

impl Receivers {
    /// The verdict both receivers give a Commit whose tree at `E` holds
    /// `before` and whose created tree holds `after`.
    fn reseat(
        &self,
        before: &[AttestedKey<'_>],
        after: &[AttestedKey<'_>],
    ) -> Result<(), ReseatError> {
        let first = check_reseat_per_recovery(before, after, &self.merged.0);
        assert_eq!(
            first,
            check_reseat_per_recovery(before, after, &self.merged.1),
            "the two receivers judge the re-seat differently"
        );
        first
    }
}

/// The Commit that records R for the first time leaves L, now cut off, and
/// no leaf above R; X held no leaf above R before it either, so it is
/// accepted.
#[test]
fn a_commit_that_records_the_recovery_first_is_accepted() -> TestResult {
    let x = recovered_x()?;
    let receivers = recovery_recorded(&x)?;
    let k1 = points([41])[0];
    let l = attested(&x.identifier, &k1);
    assert_eq!(receivers.reseat(&[l], &[l]), Ok(()));
    Ok(())
}

/// Receivers that recorded R and then K″.
fn post_recovery_key_recorded() -> TestResult<(Receivers, super::Identity)> {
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
    let [k1, k2] = points([41, 42]);
    let l = attested(&x.identifier, &k1);
    let d = attested(&x.identifier, &k2);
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
    let [k1, k2, other] = points([41, 42, 12]);
    let l = attested(&x.identifier, &k1);
    let d = attested(&x.identifier, &k2);
    let member = committer();
    let c = attested(&member, &other);
    let rejected = Err(ReseatError::LastPostRecoveryLeafRemoved {
        identifier: x.identifier,
    });
    for (shape, before, after) in [
        ("another member's Remove", &[c, l, d][..], &[c, l][..]),
        ("a self-Remove", &[l, d][..], &[l][..]),
        ("an own-device Commit", &[l, d][..], &[l, l][..]),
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
    let [k, k1] = points([40, 41]);
    let l = attested(&x.identifier, &k1);
    let older = attested(&x.identifier, &k);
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
    let [superseded, current] = points([11, 12]);
    let stale = attested(&x.identifier, &superseded);
    let d = attested(&x.identifier, &current);
    assert_eq!(receivers.reseat(&[stale, d], &[stale]), Ok(()));
    Ok(())
}
