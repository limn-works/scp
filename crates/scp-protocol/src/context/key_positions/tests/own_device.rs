//! The own-device Commit (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 1.6, "With own-device changes"; `09-security-model.md`
//! §9.7.1, "Own devices", "The leaf count"; SCP-402 criterion 3).
//!
//! X's devices share X's one `#active`, so every leaf a device holds under
//! the current `#active` key is current. `devices(n)` is a tree whose
//! context leaf sits at 0, [`committer`] at 1 and n leaves of X from 2.

use super::super::{
    EpochTree, LeafEntryVerdict, LeafSite, LeafStanding, MAX_LEAVES_PER_IDENTITY, OwnDeviceCommit,
    OwnDeviceError, ReplacedLeaf, StaleCause, check_own_device_commit,
};
use super::classes::proposal;
use super::standing::{recovered_x, recovery_recorded};
use super::{
    AdderFixture, AttestedKey, Commit, Identity, LeafEntryError, Receivers, TestResult, attested,
    body, committer, held_by, identity_x, incept, no_proposal_block, points, tail,
};
use crate::context::key_positions::{LeafEntry, LeafRole};

/// A tree holding [`committer`] and `count` leaves of `identity`.
fn devices(identity: &Identity, count: usize) -> EpochTree {
    let mut members = vec![committer()];
    members.extend(std::iter::repeat_n(identity.identifier, count));
    EpochTree::for_test(&members)
}

/// An own-device Commit with the empty block, the one
/// `GroupContextExtensions` proposal and no advance.
const fn own_device<'a>(
    committer: AttestedKey<'a>,
    adds: &'a [AttestedKey<'a>],
    removes: &'a [AttestedKey<'a>],
    created_tree: &'a EpochTree,
) -> OwnDeviceCommit<'a> {
    OwnDeviceCommit {
        committer,
        adds,
        removes,
        body: None,
        group_context_extensions: 1,
        advances: 0,
        created_tree,
    }
}

impl Receivers {
    /// The verdict both receivers give `commit` at the epoch the last merged
    /// Commit created, whose tree is `tree_at_e`. Asserts that the two
    /// agree.
    fn own_device(
        &self,
        tree_at_e: &EpochTree,
        commit: OwnDeviceCommit<'_>,
    ) -> Result<(), OwnDeviceError> {
        let first = check_own_device_commit(&self.merged.0, tree_at_e, commit, self.created_epoch);
        assert_eq!(
            first,
            check_own_device_commit(&self.merged.1, tree_at_e, commit, self.created_epoch),
            "the two receivers check the own-device Commit differently"
        );
        first
    }
}

/// A current leaf of X adds a current leaf, removes a stale leaf, or does
/// both. The Commit derives nothing and carries no leaf, so X's position,
/// role and join point stay as they were.
#[test]
fn a_current_leaf_adds_a_current_leaf_and_removes_a_stale_one() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = held_by(&x)?;
    let [current, superseded] = points([12, 11])?;
    let d = attested(&x.identifier, &current);
    let stale = attested(&x.identifier, &superseded);
    let at_e = devices(&x, 2);
    for (adds, removes, after) in [
        (&[d][..], &[][..], 3),
        (&[][..], &[stale][..], 1),
        (&[d][..], &[stale][..], 2),
    ] {
        let created = devices(&x, after);
        assert_eq!(
            receivers.own_device(&at_e, own_device(d, adds, removes, &created)),
            Ok(())
        );
    }
    let before = receivers.position(&x.identifier)?;
    let derived = receivers.commit(&Commit {
        created: Some(vec![x.identifier, x.identifier]),
        ..receivers.next_commit()
    })?;
    assert_eq!(
        derived,
        [] as [scp_event_log::payload::KeyPositionRecordedPayload; 0]
    );
    assert_eq!(receivers.position(&x.identifier)?, before);
    Ok(())
}

/// One rejection per condition of step 1.6.
#[test]
fn each_condition_of_an_own_device_commit_refuses_it() -> TestResult {
    let x = identity_x(3)?;
    let y = incept(0x31, 0x32, 0x33)?;
    let receivers = held_by(&x)?;
    let [current, superseded, ys] = points([12, 11, 0x32])?;
    let d = attested(&x.identifier, &current);
    let stale = attested(&x.identifier, &superseded);
    let other = attested(&y.identifier, &ys);
    let at_e = devices(&x, 2);
    let three = devices(&x, 3);
    let eleven = devices(&x, MAX_LEAVES_PER_IDENTITY + 1);
    let one = devices(&x, 1);
    let block = no_proposal_block();
    let (only_d, only_stale, only_other) = ([d], [stale], [other]);
    let record = proposal()?;
    let cases = [
        (
            own_device(stale, &only_d, &[], &three),
            OwnDeviceError::CommitterNotCurrent(LeafStanding::Stale(StaleCause::NotCurrentInRole)),
        ),
        (
            own_device(d, &only_other, &[], &three),
            OwnDeviceError::AddForOtherIdentity { index: 0 },
        ),
        (
            own_device(d, &only_stale, &[], &three),
            OwnDeviceError::AddNotCurrent {
                index: 0,
                standing: LeafStanding::Stale(StaleCause::NotCurrentInRole),
            },
        ),
        (
            own_device(d, &[], &only_d, &one),
            OwnDeviceError::RemoveOfCurrentLeaf { index: 0 },
        ),
        (
            own_device(d, &[], &only_other, &at_e),
            OwnDeviceError::RemoveOfOtherIdentity { index: 0 },
        ),
        (
            own_device(d, &only_d, &[], &eleven),
            OwnDeviceError::TooManyLeaves {
                after: MAX_LEAVES_PER_IDENTITY + 1,
            },
        ),
        (
            OwnDeviceCommit {
                body: Some(&record),
                ..own_device(d, &only_d, &[], &three)
            },
            OwnDeviceError::CarriesProposalOrAdvance,
        ),
        (
            OwnDeviceCommit {
                advances: 1,
                ..own_device(d, &only_d, &[], &three)
            },
            OwnDeviceError::CarriesProposalOrAdvance,
        ),
        (
            OwnDeviceCommit {
                group_context_extensions: 2,
                ..own_device(d, &only_d, &[], &three)
            },
            OwnDeviceError::CarriesProposalOrAdvance,
        ),
        (
            OwnDeviceCommit {
                body: Some(&block),
                ..own_device(d, &only_d, &[], &three)
            },
            OwnDeviceError::BlockNotEmpty,
        ),
        (
            own_device(d, &[], &[], &at_e),
            OwnDeviceError::NoDeviceChange,
        ),
    ];
    for (commit, expected) in cases {
        assert_eq!(receivers.own_device(&at_e, commit), Err(expected));
    }
    Ok(())
}

/// Under X's shared `#active`, a stolen browser B and a device D both hold
/// a current leaf under K. B cannot remove D's leaf. X rotates K away; D's
/// key-position Commit carries the advance and D's replacement under K′,
/// which is seated. D then removes B's leaf, and B's leaf commits no
/// own-device Commit.
#[test]
fn a_device_is_revoked_by_a_rotation_then_a_remove() -> TestResult {
    let x = identity_x(3)?;
    let rotated = x.clone().rotate(40)?;
    let mut receivers = held_by(&x)?;
    let [k, k1] = points([12, 40])?;
    let browser = attested(&x.identifier, &k);
    let at_e = devices(&x, 2);
    let one = devices(&x, 1);
    assert_eq!(
        receivers.own_device(&at_e, own_device(browser, &[], &[browser], &one)),
        Err(OwnDeviceError::RemoveOfCurrentLeaf { index: 0 })
    );

    receivers.commit(&Commit {
        committer: x.identifier,
        created: Some(vec![x.identifier, x.identifier]),
        ..Commit::at(3, &[x.identifier], vec![tail(&rotated, 4)?])
    })?;
    let device = attested(&x.identifier, &k1);
    assert_eq!(
        receivers.entry_in(
            LeafEntry {
                site: LeafSite::UpdatePath(ReplacedLeaf {
                    identifier: &x.identifier,
                    active_key: &k,
                }),
                role: LeafRole::Active,
                key: device,
                leaf_index: 3,
            },
            &at_e,
            receivers.created_epoch
        ),
        Ok(LeafEntryVerdict::Seated)
    );
    assert_eq!(
        receivers.own_device(&at_e, own_device(device, &[], &[browser], &one)),
        Ok(())
    );
    let three = devices(&x, 3);
    assert_eq!(
        receivers.own_device(&at_e, own_device(browser, &[browser], &[], &three)),
        Err(OwnDeviceError::CommitterNotCurrent(LeafStanding::Stale(
            StaleCause::NotCurrentInRole
        )))
    );
    Ok(())
}

/// The cap counts every leaf. With three leaves cut off by a recovery and
/// seven current, an eleventh is refused, and a Commit that removes the
/// three and adds one is accepted. With ten cut-off leaves, an Add of X at
/// 11 is refused, and so is every own-device Commit that leaves X at 11.
#[test]
fn the_leaf_cap_counts_cut_off_leaves() -> TestResult {
    let x = recovered_x()?;
    let [cut, current] = points([41, 42])?;
    let cut_off = attested(&x.identifier, &cut);
    let d = attested(&x.identifier, &current);
    let mut receivers = recovery_recorded(&x)?;
    receivers.commit(&Commit {
        committer: x.identifier,
        ..Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?])
    })?;
    let ten = devices(&x, 10);
    let eleven = devices(&x, 11);
    assert_eq!(
        receivers.own_device(&ten, own_device(d, &[d], &[], &eleven)),
        Err(OwnDeviceError::TooManyLeaves { after: 11 })
    );
    let eight = devices(&x, 8);
    assert_eq!(
        receivers.own_device(
            &ten,
            own_device(d, &[d], &[cut_off, cut_off, cut_off], &eight)
        ),
        Ok(())
    );

    let add = AdderFixture::proposer(committer(), super::Grant::Invite)?;
    assert_eq!(
        receivers.entry_in(
            LeafEntry {
                site: LeafSite::Add(add.adder()),
                role: LeafRole::Active,
                key: d,
                leaf_index: 12,
            },
            &eleven,
            receivers.created_epoch
        ),
        Err(LeafEntryError::TooManyLeaves { after: 11 })
    );
    assert_eq!(
        receivers.own_device(&ten, own_device(cut_off, &[d], &[], &eleven)),
        Err(OwnDeviceError::CommitterNotCurrent(LeafStanding::Stale(
            StaleCause::CutOffByRecovery
        )))
    );
    Ok(())
}

/// D1 adds nine leaves, X rotates `#active` and D1 replaces its leaf, and
/// D1's next nine Adds are refused: the rotation leaves the nine leaves
/// stale, and they still count.
#[test]
fn rotating_does_not_reset_the_leaf_count() -> TestResult {
    let x = identity_x(3)?;
    let rotated = x.clone().rotate(40)?;
    let mut receivers = held_by(&x)?;
    let [k, k1] = points([12, 40])?;
    let d1 = attested(&x.identifier, &k);
    let one = devices(&x, 1);
    let ten = devices(&x, 10);
    assert_eq!(
        receivers.own_device(&one, own_device(d1, &[d1; 9], &[], &ten)),
        Ok(())
    );
    receivers.commit(&Commit {
        committer: x.identifier,
        ..Commit::at(3, &[x.identifier], vec![tail(&rotated, 4)?])
    })?;
    let d1 = attested(&x.identifier, &k1);
    let nineteen = devices(&x, 19);
    assert_eq!(
        receivers.own_device(&ten, own_device(d1, &[d1; 9], &[], &nineteen)),
        Err(OwnDeviceError::TooManyLeaves { after: 19 })
    );
    Ok(())
}
