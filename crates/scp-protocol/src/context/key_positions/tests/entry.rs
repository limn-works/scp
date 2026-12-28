//! The leaf entry checked against the key position (§9.7.1, "Seating",
//! "Checks before the leaf check", "The context leaf", "The leaf count",
//! check 1 of "Verification (MUST)"; SCP-402 criterion 2, and the
//! replacement and Add rows of criterion 1's cut-off trace).
//!
//! Each Commit runs through `apply_commit` and `merge` at both receivers,
//! and `check_leaf_entry` reads the merged positions and the tree the
//! Commit creates, at both. The context leaf sits at index 0 and
//! [`committer`] at 1.

use scp_event_log::payload::Heads;

use super::super::{
    LeafEntry, LeafEntryError, LeafEntryVerdict, LeafRole, LeafSite, MAX_LEAVES_PER_IDENTITY,
    PositionShape, ReplacedLeaf, StaleCause,
};
use super::standing::{recovered_x, recovery_recorded};
use scp_crypto::composite::CompositePublicKey;

use super::{
    AdderFixture, Commit, Grant, Receivers, TestResult, attested, body, committer, head_of,
    held_by, identity_x, incept, member, point, points, tail, tree_of,
};
use crate::context::key_positions::{AttestedKey, EpochTree};

/// The Add every Add row reads: an `AddMember` whose proposer,
/// [`committer`], holds `member:invite`.
fn inviting() -> TestResult<AdderFixture> {
    AdderFixture::proposer(committer(), Grant::Invite)
}

/// One leaf of `key` at `leaf_index`, naming `#active`, placed by `site`.
const fn active<'a>(site: LeafSite<'a>, key: AttestedKey<'a>, leaf_index: u32) -> LeafEntry<'a> {
    LeafEntry {
        site,
        role: LeafRole::Active,
        key,
        leaf_index,
    }
}

/// Every site that places a leaf, the two replacements replacing a leaf of
/// `replaced`; the Add's adder is `adder`'s.
fn every_site<'a>(
    adder: &'a AdderFixture,
    identifier: &'a scp_did::Identifier,
    replaced: &'a CompositePublicKey,
) -> [LeafSite<'a>; 7] {
    let replaced = ReplacedLeaf {
        identifier,
        active_key: replaced,
    };
    [
        LeafSite::Creation,
        LeafSite::Add(adder.adder()),
        LeafSite::ResetReAdd,
        LeafSite::OwnDeviceAdd,
        LeafSite::Reseat,
        LeafSite::UpdatePath(replaced),
        LeafSite::UpdateProposal(replaced),
    ]
}

/// Whether `site` replaces a leaf.
const fn replaces(site: &LeafSite<'_>) -> bool {
    matches!(site, LeafSite::UpdatePath(_) | LeafSite::UpdateProposal(_))
}

/// (a), (b) and (m): a `Current` key is seated, a `Superseded` key is
/// refused, and a leaf of an identity with no position is refused.
#[test]
fn a_current_key_is_seated_and_a_superseded_key_is_refused() -> TestResult {
    let x = identity_x(3)?;
    let receivers = held_by(&x)?;
    let adder = inviting()?;
    let index = receivers.last_leaf_of(&x.identifier)?;
    let [current, superseded] = points([12, 11])?;
    assert_eq!(
        receivers.entry(active(
            LeafSite::Add(adder.adder()),
            attested(&x.identifier, &current),
            index
        )),
        Ok(LeafEntryVerdict::Seated)
    );
    assert_eq!(
        receivers.entry(active(
            LeafSite::Add(adder.adder()),
            attested(&x.identifier, &superseded),
            index
        )),
        Err(LeafEntryError::NotCurrent(StaleCause::NotCurrentInRole))
    );

    let nobody = member(0x99);
    let tree = tree_of(committer(), &[nobody]);
    assert_eq!(
        receivers.entry_in(
            active(LeafSite::Add(adder.adder()), attested(&nobody, &current), 2),
            &tree,
            receivers.created_epoch
        ),
        Err(LeafEntryError::NoPosition)
    );
    Ok(())
}

/// (c): an Update whose key is current only after the same Commit's Extend
/// is seated on the merged positions, and refused when the Commit carries no
/// Extend.
#[test]
fn an_update_current_only_after_its_commits_extend() -> TestResult {
    let x = identity_x(3)?;
    let extended = x.clone().rotate(40)?;
    let [old, new] = points([12, 40])?;
    let replaced = ReplacedLeaf {
        identifier: &x.identifier,
        active_key: &old,
    };

    let mut receivers = held_by(&x)?;
    let index = receivers.last_leaf_of(&x.identifier)?;
    receivers.commit(&Commit::at(3, &[x.identifier], vec![tail(&extended, 4)?]))?;
    assert_eq!(
        receivers.entry(active(
            LeafSite::UpdatePath(replaced),
            attested(&x.identifier, &new),
            index
        )),
        Ok(LeafEntryVerdict::Seated)
    );

    let mut receivers = held_by(&x)?;
    receivers.commit(&Commit::at(3, &[x.identifier], Vec::new()))?;
    for site in [
        LeafSite::UpdatePath(replaced),
        LeafSite::UpdateProposal(replaced),
    ] {
        assert_eq!(
            receivers.entry(active(site, attested(&x.identifier, &new), index)),
            Err(LeafEntryError::NotCurrent(StaleCause::NotCurrentInRole))
        );
    }
    Ok(())
}

/// (d): with X Contested, a key-keeping Update is seated, a key-changing
/// Update is refused, and an Add is refused.
#[test]
fn a_contested_identity_keeps_its_key_and_takes_no_add() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = held_by(&a)?;
    let index = receivers.last_leaf_of(&a.identifier)?;
    receivers.commit(&Commit::at(3, &[a.identifier], vec![tail(&b, 6)?]))?;
    assert_eq!(
        receivers.position(&a.identifier)?.shape(),
        PositionShape::Contested
    );
    let [under_a, under_b] = points([40, 41])?;
    let kept = ReplacedLeaf {
        identifier: &a.identifier,
        active_key: &under_a,
    };
    for site in [LeafSite::UpdatePath(kept), LeafSite::UpdateProposal(kept)] {
        assert_eq!(
            receivers.entry(active(site, attested(&a.identifier, &under_a), index)),
            Ok(LeafEntryVerdict::Seated)
        );
        assert_eq!(
            receivers.entry(active(site, attested(&a.identifier, &under_b), index)),
            Err(LeafEntryError::ContestedKeyChange)
        );
    }
    let adder = inviting()?;
    assert_eq!(
        receivers.entry(active(
            LeafSite::Add(adder.adder()),
            attested(&a.identifier, &under_a),
            index
        )),
        Err(LeafEntryError::ContestedAdd)
    );
    Ok(())
}

/// (g): an Add of an identity whose head chain carries an abandoning
/// `CommitmentRollover` is refused, and its leaf is stale from the Commit
/// that records the rollover.
#[test]
fn an_abandoned_identity_takes_no_add() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = held_by(&x)?;
    let index = receivers.last_leaf_of(&x.identifier)?;
    let current = point(12)?;
    let key = attested(&x.identifier, &current);
    let adder = inviting()?;
    assert_eq!(
        receivers.entry(active(LeafSite::Add(adder.adder()), key, index)),
        Ok(LeafEntryVerdict::Seated)
    );
    let abandoned = x.clone().abandon()?;
    receivers.commit(&Commit::at(
        3,
        &[abandoned.identifier],
        vec![tail(&abandoned, 4)?],
    ))?;
    assert_eq!(
        receivers.standing(key),
        super::LeafStanding::Stale(StaleCause::Abandoned)
    );
    assert_eq!(
        receivers.entry(active(LeafSite::Add(adder.adder()), key, index)),
        Err(LeafEntryError::NotCurrent(StaleCause::Abandoned))
    );
    Ok(())
}

/// (h): after X leaves, a re-presentation that holds X's recorded head
/// re-attaches, and the Add of X the context leaf executes is seated, both
/// through `apply_commit` and `merge`.
#[test]
fn a_re_attached_identity_is_seated_by_its_add() -> TestResult {
    let x = identity_x(3)?;
    let mut receivers = held_by(&x)?;
    receivers.membership(&[], 4)?;
    receivers.commit(&Commit::at(4, &[], vec![tail(&x, 0)?]))?;
    receivers.seat_by_context_leaf(&x.identifier)?;
    let position = receivers.position(&x.identifier)?;
    assert_eq!(position.heads(), &Heads::Linear(head_of(&x)?));
    assert_eq!(position.presented(), []);
    let adder = inviting()?;
    let current = point(12)?;
    assert_eq!(
        receivers.entry(active(
            LeafSite::Add(adder.adder()),
            attested(&x.identifier, &current),
            receivers.last_leaf_of(&x.identifier)?
        )),
        Ok(LeafEntryVerdict::Seated)
    );
    Ok(())
}

/// X, recorded at A's head and released, then presented again with a chain
/// B that diverges from A below A's head.
fn presented_below_the_head() -> TestResult<(Receivers, scp_did::Identifier, super::Identity)> {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?.rotate(42)?;
    let mut receivers = held_by(&a)?;
    receivers.membership(&[], 4)?;
    receivers.commit(&Commit::at(4, &[], vec![tail(&b, 0)?]))?;
    let position = receivers.position(&a.identifier)?;
    assert_eq!(position.presented(), [head_of(&b)?]);
    assert_eq!(position.heads(), &Heads::Linear(head_of(&a)?));
    Ok((receivers, a.identifier, b))
}

/// (i): the re-seat below the head, in the fixture's `Majority` context.
/// The context leaf executes an `AddMember` of X, whose `presented` holds
/// B's tip; the approvals suffice. With a proposer that holds
/// `member:invite`, the Add moves `heads` to the `presented` tip, empties
/// `presented`, clears staging, and seats a current leaf. With a proposer
/// that lacks it, or whose `member:invite` is suspended, the leaf check
/// rejects the same Add.
#[test]
fn an_add_seats_a_presented_tip_below_the_head() -> TestResult {
    let latest = point(42)?;
    let proposer = member(0x0B);
    for (grant, expected) in [
        (Grant::Invite, Ok(LeafEntryVerdict::Seated)),
        (
            Grant::NoInvite,
            Err(LeafEntryError::AdderWithoutMemberInvite),
        ),
        (
            Grant::Suspended,
            Err(LeafEntryError::AdderWithoutMemberInvite),
        ),
    ] {
        let (mut receivers, x, b) = presented_below_the_head()?;
        receivers.seat_by_context_leaf(&x)?;
        let position = receivers.position(&x)?;
        assert_eq!(position.heads(), &Heads::Linear(head_of(&b)?));
        assert_eq!(position.presented(), []);
        assert_eq!(position.staging(), None);
        let adder = AdderFixture::proposer(proposer, grant)?;
        let entry = active(
            LeafSite::Add(adder.adder()),
            attested(&x, &latest),
            receivers.last_leaf_of(&x)?,
        );
        assert_eq!(receivers.entry(entry), expected, "{grant:?}");
        assert_eq!(
            receivers.standing(attested(&x, &latest)),
            super::LeafStanding::Current
        );
    }
    Ok(())
}

/// (n): the leaf check reads no capability at an Add of an identity whose
/// `presented` is empty: an `AddMember` whose proposer lacks
/// `member:invite`, or holds it suspended, passes the leaf check, because
/// spec 07 §7.3.1.1 step 2 authorizes it.
#[test]
fn an_add_without_presented_tips_reads_no_capability() -> TestResult {
    let y = incept(0x31, 0x32, 0x33)?;
    let key = point(0x32)?;
    for grant in [Grant::NoInvite, Grant::Suspended, Grant::Invite] {
        let mut receivers = Receivers::new()?;
        receivers.commit(&Commit::at(1, &[], vec![tail(&y, 0)?]))?;
        assert_eq!(receivers.position(&y.identifier)?.presented(), []);
        receivers.seat_by_context_leaf(&y.identifier)?;
        let adder = AdderFixture::proposer(member(0x0B), grant)?;
        assert_eq!(
            receivers.entry(active(
                LeafSite::Add(adder.adder()),
                attested(&y.identifier, &key),
                receivers.last_leaf_of(&y.identifier)?
            )),
            Ok(LeafEntryVerdict::Seated),
            "{grant:?}"
        );
    }
    Ok(())
}

/// (l): an Add whose `presented` tips tie under R6 leaves the merged
/// position Contested, and the check on the merged positions refuses the
/// Add. The positions before the merge are another type, so the check
/// cannot read them (the `compile_fail` doctest on `check_leaf_entry`).
#[test]
fn an_add_whose_presented_tips_tie_is_refused() -> TestResult {
    let prefix = identity_x(5)?;
    let recorded = prefix.clone().rotate(43)?;
    let a = prefix.clone().rotate(40)?;
    let b = prefix.rotate(41)?;
    let mut receivers = held_by(&recorded)?;
    receivers.membership(&[], 4)?;
    receivers.commit(&Commit::at(4, &[], vec![tail(&a, 0)?]))?;
    receivers.commit(&Commit::at(5, &[], vec![tail(&b, 6)?]))?;
    assert_eq!(receivers.position(&a.identifier)?.presented().len(), 2);
    receivers.seat_by_context_leaf(&a.identifier)?;
    assert_eq!(
        receivers.position(&a.identifier)?.shape(),
        PositionShape::Contested
    );
    let adder = inviting()?;
    let under_a = point(40)?;
    let entry = active(
        LeafSite::Add(adder.adder()),
        attested(&a.identifier, &under_a),
        receivers.last_leaf_of(&a.identifier)?,
    );
    assert_eq!(receivers.entry(entry), Err(LeafEntryError::ContestedAdd));
    Ok(())
}

/// (o): at both replacement sites, a replacement whose attestation binds
/// another identifier than the replaced leaf's is refused, though the
/// replacement is current at its own identity's position: the trace in
/// which the holder of X's cut-off leaf replaces it by a leaf attesting Y.
#[test]
fn a_replacement_keeps_the_replaced_leafs_identity() -> TestResult {
    let x = recovered_x()?;
    let y = super::incept(0x31, 0x32, 0x33)?;
    let mut receivers = recovery_recorded(&x)?;
    receivers.commit(&Commit::at(
        3,
        &[x.identifier, y.identifier],
        vec![tail(&y, 0)?],
    ))?;
    let [k1, ys] = points([41, 0x32])?;
    let tree = tree_of(committer(), &[y.identifier]);
    let epoch = receivers.created_epoch;
    let as_y = attested(&y.identifier, &ys);
    assert_eq!(
        receivers.standing_in(as_y, &tree, epoch),
        super::LeafStanding::Current
    );
    let replaced = ReplacedLeaf {
        identifier: &x.identifier,
        active_key: &k1,
    };
    let keeps = ReplacedLeaf {
        identifier: &y.identifier,
        active_key: &k1,
    };
    for (changes, kept) in [
        (LeafSite::UpdatePath(replaced), LeafSite::UpdatePath(keeps)),
        (
            LeafSite::UpdateProposal(replaced),
            LeafSite::UpdateProposal(keeps),
        ),
    ] {
        assert_eq!(
            receivers.entry_in(active(changes, as_y, 2), &tree, epoch),
            Err(LeafEntryError::ReplacementChangesIdentity)
        );
        assert_eq!(
            receivers.entry_in(active(kept, as_y, 2), &tree, epoch),
            Ok(LeafEntryVerdict::Seated)
        );
    }
    Ok(())
}

/// Item 5: a `#host` leaf at a member index and an `#active` leaf at the
/// context leaf index are refused, a `#host` leaf at the context leaf index
/// goes to its caller as the context leaf, and a leaf index that holds
/// another identity's leaf, or none, is refused.
#[test]
fn the_role_decides_by_the_leaf_index() -> TestResult {
    let x = identity_x(3)?;
    let receivers = held_by(&x)?;
    let index = receivers.last_leaf_of(&x.identifier)?;
    let current = point(12)?;
    let key = attested(&x.identifier, &current);
    let host = |leaf_index| LeafEntry {
        site: LeafSite::Creation,
        role: LeafRole::Host,
        key,
        leaf_index,
    };
    assert_eq!(
        receivers.entry(host(index)),
        Err(LeafEntryError::HostOutsideContextLeaf)
    );
    assert_eq!(receivers.entry(host(0)), Ok(LeafEntryVerdict::ContextLeaf));
    assert_eq!(
        receivers.entry(active(LeafSite::Creation, key, 0)),
        Err(LeafEntryError::ActiveAtContextLeaf)
    );
    assert_eq!(
        receivers.entry(active(LeafSite::Creation, key, 1)),
        Err(LeafEntryError::LeafNotInTree { leaf_index: 1 })
    );
    assert_eq!(
        receivers.entry(active(LeafSite::Creation, key, 9)),
        Err(LeafEntryError::LeafNotInTree { leaf_index: 9 })
    );
    Ok(())
}

/// One row of the table: receivers, the identity and key the leaf names,
/// and the verdict for a site that adds a leaf and for a replacement.
struct Row {
    name: &'static str,
    receivers: Receivers,
    identifier: scp_did::Identifier,
    key: CompositePublicKey,
    algorithm: u8,
    /// The tree the Commit creates; X holds leaf index 2.
    tree: EpochTree,
    adds: Result<LeafEntryVerdict, LeafEntryError>,
    replacements: Result<LeafEntryVerdict, LeafEntryError>,
    /// The verdict for the Add, where it differs from `adds`.
    add: Option<Result<LeafEntryVerdict, LeafEntryError>>,
}

/// The rows of (j): one per condition of "Current" a leaf in the tree can
/// fail, one with no position, one over the leaf count, and the control.
/// A position whose identity holds a leaf in the tree is held, so "held"
/// has no row.
impl Row {
    /// A row whose leaf names `seed`'s key under algorithm `0x01`, in a
    /// tree where `identifier` holds index 2, with one verdict for every
    /// site.
    fn new(
        name: &'static str,
        receivers: Receivers,
        identifier: scp_did::Identifier,
        seed: u8,
        verdict: Result<LeafEntryVerdict, LeafEntryError>,
    ) -> TestResult<Self> {
        Ok(Self {
            name,
            receivers,
            identifier,
            key: point(seed)?,
            algorithm: 0x01,
            tree: tree_of(committer(), &[identifier]),
            adds: verdict,
            replacements: verdict,
            add: None,
        })
    }
}

fn rows() -> TestResult<Vec<Row>> {
    let x = identity_x(3)?;
    let id = x.identifier;
    let stale = |cause| Err(LeafEntryError::NotCurrent(cause));
    let seated = Ok(LeafEntryVerdict::Seated);

    let abandoned = x.clone().abandon()?;
    let mut abandoning = held_by(&x)?;
    abandoning.commit(&Commit::at(3, &[id], vec![tail(&abandoned, 4)?]))?;

    let recovered = recovered_x()?;

    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let mut contested = held_by(&a)?;
    contested.commit(&Commit::at(
        3,
        &[a.identifier],
        vec![tail(&prefix.rotate(41)?, 6)?],
    ))?;

    let (presenting, presented, _) = presented_below_the_head()?;
    let nobody = member(0x99);
    let crowded = [id; MAX_LEAVES_PER_IDENTITY + 1];
    let tenth = [id; MAX_LEAVES_PER_IDENTITY];
    Ok(vec![
        Row::new("current", held_by(&x)?, id, 12, seated)?,
        Row::new(
            "superseded",
            held_by(&x)?,
            id,
            11,
            stale(StaleCause::NotCurrentInRole),
        )?,
        Row {
            algorithm: 0x02,
            ..Row::new(
                "another algorithm",
                held_by(&x)?,
                id,
                12,
                stale(StaleCause::AlgorithmUnsupported),
            )?
        },
        Row::new(
            "abandoned",
            abandoning,
            id,
            12,
            stale(StaleCause::Abandoned),
        )?,
        Row::new(
            "cut off",
            recovery_recorded(&recovered)?,
            recovered.identifier,
            41,
            stale(StaleCause::CutOffByRecovery),
        )?,
        Row {
            replacements: Err(LeafEntryError::ContestedKeyChange),
            ..Row::new(
                "contested",
                contested,
                a.identifier,
                40,
                Err(LeafEntryError::ContestedAdd),
            )?
        },
        Row {
            add: Some(stale(StaleCause::Presented)),
            ..Row::new(
                "presented",
                presenting,
                presented,
                42,
                Err(LeafEntryError::PresentedOnNonAdd),
            )?
        },
        Row::new(
            "no position",
            held_by(&x)?,
            nobody,
            12,
            Err(LeafEntryError::NoPosition),
        )?,
        Row {
            tree: EpochTree::for_test(&[&[committer()], crowded.as_slice()].concat()),
            replacements: seated,
            ..Row::new(
                "eleven leaves",
                held_by(&x)?,
                id,
                12,
                Err(LeafEntryError::TooManyLeaves {
                    after: MAX_LEAVES_PER_IDENTITY + 1,
                }),
            )?
        },
        Row {
            tree: EpochTree::for_test(&[&[committer()], tenth.as_slice()].concat()),
            ..Row::new("ten leaves", held_by(&x)?, id, 12, seated)?
        },
    ])
}

/// (j): every leaf-placing site runs the one check. For each row, each of
/// the seven sites places X's leaf at index 2 and gets the row's verdict at
/// both receivers; a replacement replaces a leaf under another key. With
/// ten leaves X may hold, an eleventh refuses every site that adds one and
/// no replacement.
#[test]
fn every_site_runs_the_same_current_check() -> TestResult {
    let adder = inviting()?;
    let other = point(0x7E)?;
    for row in rows()? {
        let key = AttestedKey {
            active_key_algorithm: row.algorithm,
            ..attested(&row.identifier, &row.key)
        };
        for site in every_site(&adder, &row.identifier, &other) {
            let expected = match (&site, row.add) {
                (LeafSite::Add(_), Some(add)) => add,
                _ if replaces(&site) => row.replacements,
                _ => row.adds,
            };
            assert_eq!(
                row.receivers.entry_in(
                    active(site, key, 2),
                    &row.tree,
                    row.receivers.created_epoch
                ),
                expected,
                "{}: {site:?}",
                row.name
            );
        }
    }
    Ok(())
}

/// Criterion 1's cut-off trace, at the leaf check: after a member other
/// than X records X's `RootRecovery` at 11, a replacement of L1 (under K)
/// or L2 (under K′) by a leaf under K or K′ is refused, and so are an Add
/// and an own-device Add of a leaf under K. L2's device then commits X's
/// advance through K″ with L2's replacement under K″, which is seated.
#[test]
fn a_cut_off_leaf_is_replaced_only_by_a_current_leaf() -> TestResult {
    let x = recovered_x()?;
    let [k, k1, k2] = points([40, 41, 42])?;
    let mut receivers = recovery_recorded(&x)?;
    let tree = tree_of(committer(), &[x.identifier, x.identifier]);
    let epoch = receivers.created_epoch;
    let cut_off = Err(LeafEntryError::NotCurrent(StaleCause::CutOffByRecovery));
    for (leaf_index, replaced) in [(2, &k), (3, &k1)] {
        let replaced = ReplacedLeaf {
            identifier: &x.identifier,
            active_key: replaced,
        };
        for site in [
            LeafSite::UpdatePath(replaced),
            LeafSite::UpdateProposal(replaced),
        ] {
            for key in [&k, &k1] {
                assert_eq!(
                    receivers.entry_in(
                        active(site, attested(&x.identifier, key), leaf_index),
                        &tree,
                        epoch
                    ),
                    cut_off
                );
            }
        }
    }
    let adder = inviting()?;
    for site in [LeafSite::Add(adder.adder()), LeafSite::OwnDeviceAdd] {
        assert_eq!(
            receivers.entry_in(active(site, attested(&x.identifier, &k), 3), &tree, epoch),
            cut_off
        );
    }

    receivers.commit(&Commit {
        committer: x.identifier,
        created: Some(vec![x.identifier]),
        ..Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?])
    })?;
    let replaced = ReplacedLeaf {
        identifier: &x.identifier,
        active_key: &k1,
    };
    let index = receivers.last_leaf_of(&x.identifier)?;
    assert_eq!(
        receivers.entry(active(
            LeafSite::UpdatePath(replaced),
            attested(&x.identifier, &k2),
            index
        )),
        Ok(LeafEntryVerdict::Seated)
    );
    assert_eq!(
        receivers.entry(active(
            LeafSite::UpdatePath(replaced),
            attested(&x.identifier, &k1),
            index
        )),
        cut_off
    );
    Ok(())
}
