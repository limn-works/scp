//! The tree installer's key positions (`09-security-model.md` §9.7.1, "a
//! member that installs a tree it did not build", items 1 and 2; SCP-403
//! criteria 1 and 2).
//!
//! An existing member's positions come from [`Receivers`], which runs each
//! Commit through `apply_commit` and `merge`. The installer decodes their
//! RFC 8785 form, takes chain bytes only from what a node served, which
//! [`ChainFetch`] keeps, and from the branch frames of the group state,
//! and must build exactly the existing member's positions, chain bytes
//! included. A forged position is written as its RFC 8785 text, and its
//! committed hash is its own, so each test reaches the check it names.

use scp_did::Identifier;
use scp_event_log::payload::KeyPositionRecordedPayload;

use super::super::{
    ContestedBranches, ContestedBranchesError, InstallOutcome, InstallRefusal, PositionBasis,
    PositionField, PositionInstall, RecordedPositions,
};
use super::{
    Commit, EpochTree, Identity, KeyPosition, KeyPositions, Receivers, TestResult, committer,
    identity_x, member, tail, tree_of,
};
use crate::node::chain_fetch::{ChainFetch, FetchedChains};
use crate::node::key_events::encode_key_event_frame;
use crate::test_kel::incept;

/// X's log to event 5, the fork point of every branch below.
fn prefix() -> TestResult<Identity> {
    identity_x(5)
}

/// One `KeyState` at 6 installing `seed`'s key: rank 3 against any other.
fn branch_k(prefix: &Identity, seed: u8) -> TestResult<Identity> {
    prefix.clone().rotate(seed)
}

/// A `KeyState` at 6, then a `CommitmentRollover` at 7: rank 1.
fn branch_h(prefix: &Identity) -> TestResult<Identity> {
    prefix.clone().rotate(30)?.rollover(31)
}

/// One frame of `identity`'s events `from..to`.
fn frame(identity: &Identity, from: usize, to: usize) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity
        .units()
        .get(from..to)
        .ok_or("the log is shorter than the range")?
        .iter()
        .map(Vec::as_slice)
        .collect();
    Ok(encode_key_event_frame(
        &identity.identifier,
        u64::try_from(from)?,
        &units,
    )?)
}

/// Every event of `identity` from `from`, in frames of at most 16 events.
fn frames_from(identity: &Identity, from: usize) -> TestResult<Vec<Vec<u8>>> {
    let len = identity.units().len();
    (from..len)
        .step_by(16)
        .map(|start| frame(identity, start, (start + 16).min(len)))
        .collect()
}

/// `bytes` with its last byte changed: the last event's signature field no
/// longer verifies.
fn corrupted(mut bytes: Vec<u8>) -> TestResult<Vec<u8>> {
    let last = bytes.last_mut().ok_or("an empty frame")?;
    *last ^= 0x01;
    Ok(bytes)
}

/// The chains one honest node serves for every tip `recorded` holds in
/// `epoch` under `tree`: each log in `logs`, whole.
fn served(
    recorded: &RecordedPositions,
    tree: &EpochTree,
    epoch: u64,
    contested: &ContestedBranches,
    logs: &[&Identity],
) -> TestResult<FetchedChains> {
    let tips = recorded
        .held_tips(tree, epoch, contested)
        .map_err(|e| format!("{e:?}"))?;
    let mut fetch = ChainFetch::new(&tips);
    for log in logs {
        fetch.feed(&log.identifier, &frames_from(log, 0)?);
    }
    Ok(fetch.finish())
}

/// What an existing member holds after the last merged Commit, and what an
/// installer of that epoch reads.
struct Installer {
    existing: KeyPositions,
    recorded: RecordedPositions,
    tree: EpochTree,
    epoch: u64,
}

impl Installer {
    /// The first receiver's positions, as a baseline records them.
    fn of(receivers: &Receivers) -> TestResult<Self> {
        let existing = receivers.first.clone();
        let recorded =
            RecordedPositions::decode(&existing.positions_form()).map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            existing,
            recorded,
            tree: tree_of(committer(), &receivers.created_holders),
            epoch: receivers.created_epoch,
        })
    }

    /// The payloads a Welcome joiner rebuilds: those of the existing
    /// positions.
    fn rebuilt(&self) -> TestResult<Vec<KeyPositionRecordedPayload>> {
        Ok(self
            .existing
            .positions()
            .map(KeyPosition::payload)
            .collect::<Result<_, _>>()?)
    }

    /// Installs as a Welcome joiner whose rebuilt positions agree.
    fn install(
        &self,
        fetched: &FetchedChains,
        contested: &ContestedBranches,
        ttl_ended: bool,
    ) -> TestResult<Result<InstallOutcome, InstallRefusal>> {
        let rebuilt = self.rebuilt()?;
        Ok(KeyPositions::install(PositionInstall {
            recorded: &self.recorded,
            basis: PositionBasis::Rebuilt(&rebuilt),
            committed_hash: self.existing.hash(),
            group_info_epoch: self.epoch,
            tree: &self.tree,
            fetched,
            contested,
            ttl_ended,
        }))
    }

    /// The fetch of one honest node serving `logs`.
    fn served(
        &self,
        contested: &ContestedBranches,
        logs: &[&Identity],
    ) -> TestResult<FetchedChains> {
        served(&self.recorded, &self.tree, self.epoch, contested, logs)
    }
}

/// Receivers holding `identity`'s log as X's position, X holding a leaf,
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

/// Receivers holding X Contested between `a` and `b`, two rank-3 branches
/// from [`prefix`], recorded by a Commit at epoch 6.
fn contested(a: &Identity, b: &Identity) -> TestResult<Receivers> {
    let mut receivers = holding(a)?;
    receivers.commit(&Commit::at(6, &[a.identifier], vec![tail(b, 6)?]))?;
    Ok(receivers)
}

/// The branch frames of X's Contested position over `branches`, in
/// ascending byte order of their heads, each from event 6.
fn branch_frames(branches: &[&Identity]) -> TestResult<ContestedBranches> {
    let mut sorted: Vec<&&Identity> = branches.iter().collect();
    sorted.sort_by_key(|branch| branch.head);
    let identifier = branches.first().ok_or("no branch")?.identifier;
    let frames = sorted
        .iter()
        .map(|branch| frames_from(branch, 6))
        .collect::<TestResult<Vec<_>>>()?;
    Ok(ContestedBranches::new(vec![(identifier, frames)])?)
}

/// The refusal `outcome` holds.
fn refused(outcome: Result<InstallOutcome, InstallRefusal>) -> TestResult<InstallRefusal> {
    match outcome {
        Err(refusal) => Ok(refusal),
        Ok(outcome) => Err(format!("installed: {outcome:?}").into()),
    }
}

/// A held Linear position installs from the chain a node served, and the
/// installed positions equal the existing member's, chain bytes included.
#[test]
fn a_valid_held_position_installs_with_the_chain_a_node_served() -> TestResult {
    let x = identity_x(3)?;
    let installer = Installer::of(&holding(&x)?)?;
    let none = ContestedBranches::default();
    let fetched = installer.served(&none, &[&x])?;
    assert_eq!(
        installer.install(&fetched, &none, false)?,
        Ok(InstallOutcome::Installed(installer.existing.clone()))
    );
    Ok(())
}

/// A position that is not held needs no bytes: after X's leaf leaves the
/// tree, an installer fetches nothing for X and installs X's position with
/// no chain, as the existing member holds it.
#[test]
fn an_unheld_position_needs_no_bytes() -> TestResult {
    let x = identity_x(2)?;
    // Seated, so X's leaf is its only hold: staged and then unseated, X
    // would stay pending, and so held, for `MAX_STAGED_EPOCHS`.
    let mut receivers = super::held_by(&x)?;
    receivers.membership(&[], 4)?;
    let installer = Installer::of(&receivers)?;
    let none = ContestedBranches::default();
    assert_eq!(
        installer
            .recorded
            .held_tips(&installer.tree, installer.epoch, &none)
            .map_err(|e| format!("{e:?}"))?,
        Vec::new()
    );
    let nothing = ChainFetch::new(&[]).finish();
    assert_eq!(
        installer.install(&nothing, &none, true)?,
        Ok(InstallOutcome::Installed(installer.existing.clone()))
    );
    Ok(())
}

/// The hash covers every recorded position, an unheld one included: the
/// second receiver's unheld W changes it.
#[test]
fn an_unheld_position_changes_the_hash() -> TestResult {
    let x = identity_x(2)?;
    let receivers = holding(&x)?;
    let with_w = RecordedPositions::decode(&receivers.second.positions_form())
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(with_w.hash(), receivers.second.hash());
    assert_ne!(with_w.hash(), receivers.first.hash());
    Ok(())
}

/// A `GroupInfo` whose `key_positions_hash` is not the recorded positions'
/// refuses the install before any chain is read.
#[test]
fn a_hash_mismatch_refuses() -> TestResult {
    let x = identity_x(2)?;
    let installer = Installer::of(&holding(&x)?)?;
    let none = ContestedBranches::default();
    let fetched = installer.served(&none, &[&x])?;
    let rebuilt = installer.rebuilt()?;
    let outcome = KeyPositions::install(PositionInstall {
        recorded: &installer.recorded,
        basis: PositionBasis::Rebuilt(&rebuilt),
        committed_hash: [0x5A; 32],
        group_info_epoch: installer.epoch,
        tree: &installer.tree,
        fetched: &fetched,
        contested: &none,
        ttl_ended: false,
    });
    assert_eq!(refused(outcome)?, InstallRefusal::HashMismatch);
    Ok(())
}

/// A Welcome joiner whose rebuilt positions lack an identity, or record
/// another of the six fields, refuses; a loaded state is not compared.
#[test]
fn rebuilt_positions_that_disagree_refuse() -> TestResult {
    let x = identity_x(2)?;
    let installer = Installer::of(&holding(&x)?)?;
    let none = ContestedBranches::default();
    let fetched = installer.served(&none, &[&x])?;
    let run = |basis| {
        KeyPositions::install(PositionInstall {
            recorded: &installer.recorded,
            basis,
            committed_hash: installer.existing.hash(),
            group_info_epoch: installer.epoch,
            tree: &installer.tree,
            fetched: &fetched,
            contested: &none,
            ttl_ended: false,
        })
    };
    let disagrees = InstallRefusal::RebuiltDisagrees {
        identifier: x.identifier,
    };
    assert_eq!(refused(run(PositionBasis::Rebuilt(&[])))?, disagrees);

    // X's position as an earlier Commit recorded it: another head.
    let earlier = holding(&identity_x(1)?)?;
    let stale = Installer::of(&earlier)?.rebuilt()?;
    assert_eq!(refused(run(PositionBasis::Rebuilt(&stale)))?, disagrees);

    let mut twice = installer.rebuilt()?;
    twice.extend(installer.rebuilt()?);
    assert_eq!(refused(run(PositionBasis::Rebuilt(&twice)))?, disagrees);

    assert_eq!(
        run(PositionBasis::Loaded),
        Ok(InstallOutcome::Installed(installer.existing.clone()))
    );
    Ok(())
}

/// A held Linear chain no node served waits while the TTL runs, and is
/// refused, naming X, once it ends.
#[test]
fn an_unserved_chain_waits_until_the_ttl_ends() -> TestResult {
    let x = identity_x(2)?;
    let installer = Installer::of(&holding(&x)?)?;
    let none = ContestedBranches::default();
    let tips = installer
        .recorded
        .held_tips(&installer.tree, installer.epoch, &none)
        .map_err(|e| format!("{e:?}"))?;
    let unserved = ChainFetch::new(&tips).finish();
    assert_eq!(
        installer.install(&unserved, &none, false)?,
        Ok(InstallOutcome::Waiting(vec![x.identifier]))
    );
    assert_eq!(
        refused(installer.install(&unserved, &none, true)?)?,
        InstallRefusal::ChainUnfetchable {
            identifier: x.identifier
        }
    );

    let mut forged = ChainFetch::new(&tips);
    let mut frames = frames_from(&x, 0)?;
    let last = frames.pop().ok_or("no frame")?;
    frames.push(corrupted(last)?);
    forged.feed(&x.identifier, &frames);
    assert_eq!(
        refused(installer.install(&forged.finish(), &none, true)?)?,
        InstallRefusal::ChainInvalid {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// A real Contested position installs: the shared chain through the fork
/// point comes from a node, both branches from the group state's frames,
/// and the installed positions equal the existing member's.
#[test]
fn a_contested_position_installs_from_the_group_state_frames() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let frames = branch_frames(&[&a, &b])?;
    // The node serves the prefix only, as one withholding both branches.
    let fetched = installer.served(&frames, &[&x])?;
    assert_eq!(
        installer.install(&fetched, &frames, false)?,
        Ok(InstallOutcome::Installed(installer.existing.clone()))
    );
    Ok(())
}

/// A Welcome joiner reads a Contested position's branches from its join
/// bundle alone: the bundle round-trips through its wire bytes with no
/// key-history bytes beside it, the joiner fetches the shared chain from a
/// node and installs from the decoded `contested_branches`
/// (`05-contexts.md` §5.12.3.1; SCP-403 criterion 2).
#[test]
fn a_bundle_round_trip_installs_by_fetching() -> TestResult {
    use crate::context::join_bundle::InvitationBundle;
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let mut config = crate::context::join_bundle::tests::config()?;
    config.contested_branches = branch_frames(&[&a, &b])?;
    let bytes = InvitationBundle::new(config)?.to_wire_bytes()?;
    let bundle = InvitationBundle::from_wire_bytes(&bytes)?;
    let frames = bundle.contested_branches();
    let fetched = installer.served(frames, &[&x])?;
    assert_eq!(
        installer.install(&fetched, frames, false)?,
        Ok(InstallOutcome::Installed(installer.existing.clone()))
    );
    Ok(())
}

/// A held Contested position whose group state carries no frames refuses.
#[test]
fn contested_frames_missing_refuses() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let none = ContestedBranches::default();
    let fetched = installer.served(&branch_frames(&[&a, &b])?, &[&x])?;
    assert_eq!(
        refused(installer.install(&fetched, &none, true)?)?,
        InstallRefusal::ContestedFramesMissing {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// Branches that start after different fork points refuse: one from event
/// 6, one from event 5.
#[test]
fn fork_points_differ_refuses() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let earlier = identity_x(4)?.rotate(50)?;
    // In ascending order of their heads, so only the fork points differ.
    let mut branches = [
        (a.head, frames_from(&a, 6)?),
        (earlier.head, frames_from(&earlier, 5)?),
    ];
    branches.sort_by_key(|(head, _)| *head);
    let frames = ContestedBranches::new(vec![(
        x.identifier,
        branches.into_iter().map(|(_, frames)| frames).collect(),
    )])?;
    let fetched = installer.served(&branch_frames(&[&a, &b])?, &[&x])?;
    assert_eq!(
        refused(installer.install(&fetched, &frames, true)?)?,
        InstallRefusal::ForkPointMismatch {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// A valid branch that ends at no recorded head refuses, and so does a
/// head no branch reaches.
#[test]
fn branch_ending_at_no_head_refuses() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let fetched = installer.served(&branch_frames(&[&a, &b])?, &[&x])?;
    let elsewhere = branch_frames(&[&a, &branch_k(&x, 42)?])?;
    let no_head = InstallRefusal::BranchEndsAtNoHead {
        identifier: x.identifier,
    };
    assert_eq!(
        refused(installer.install(&fetched, &elsewhere, true)?)?,
        no_head
    );
    let one = branch_frames(&[&a])?;
    assert_eq!(refused(installer.install(&fetched, &one, true)?)?, no_head);
    Ok(())
}

/// Branches in the other order than the heads' cannot reach the installer:
/// each branch is valid and reaches a recorded head, but the field that
/// would carry them swapped is refused when it is built
/// (`05-contexts.md` §5.12.3.1), so a builder cannot make a bundle a joiner
/// refuses.
#[test]
fn branches_out_of_head_order_refuse() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let fetched = installer.served(&branch_frames(&[&a, &b])?, &[&x])?;
    let mut sorted = [&a, &b];
    sorted.sort_by_key(|branch| branch.head);
    let [low, high] = sorted;
    assert_eq!(
        ContestedBranches::new(vec![(
            x.identifier,
            vec![frames_from(high, 6)?, frames_from(low, 6)?],
        )]),
        Err(ContestedBranchesError::BranchOrder {
            identifier: x.identifier
        })
    );
    // The same branches in the heads' order install: the refusal is the
    // order's alone.
    assert!(
        installer
            .install(&fetched, &branch_frames(&[&a, &b])?, true)?
            .is_ok()
    );
    Ok(())
}

/// A branch whose event carries no valid signature refuses: the frames are
/// verified from their bytes alone, whoever recorded them.
#[test]
fn a_fabricated_branch_refuses() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let installer = Installer::of(&contested(&a, &b)?)?;
    let fetched = installer.served(&branch_frames(&[&a, &b])?, &[&x])?;
    let mut sorted = [&a, &b];
    sorted.sort_by_key(|branch| branch.head);
    let frames = sorted
        .iter()
        .enumerate()
        .map(|(index, branch)| {
            let frames = frames_from(branch, 6)?;
            if index == 0 {
                frames.into_iter().map(corrupted).collect()
            } else {
                Ok(frames)
            }
        })
        .collect::<TestResult<Vec<_>>>()?;
    let fabricated = ContestedBranches::new(vec![(x.identifier, frames)])?;
    assert_eq!(
        refused(installer.install(&fetched, &fabricated, true)?)?,
        InstallRefusal::ContestedFramesInvalid {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// Chain bytes for a Linear position carried in the group state's branch
/// field are not read: they refuse, and the chain still comes from nodes.
#[test]
fn linear_bytes_in_the_bundle_are_not_read() -> TestResult {
    let x = identity_x(3)?;
    let installer = Installer::of(&holding(&x)?)?;
    let none = ContestedBranches::default();
    let fetched = installer.served(&none, &[&x])?;
    let carried = ContestedBranches::new(vec![(x.identifier, vec![frames_from(&x, 1)?])])?;
    assert_eq!(
        refused(installer.install(&fetched, &carried, true)?)?,
        InstallRefusal::ContestedFramesInvalid {
            identifier: x.identifier
        }
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Forged positions
// ---------------------------------------------------------------------------

/// `[seq, "digest"]` pairs of `heads`, in the given order.
fn pairs_text(pairs: &[(u64, [u8; 32])]) -> String {
    let items: Vec<String> = pairs
        .iter()
        .map(|(seq, digest)| format!("[{seq},\"{}\"]", hex::encode(digest)))
        .collect();
    format!("[{}]", items.join(","))
}

/// One position's RFC 8785 element, each field given as its text.
struct Element<'a> {
    identifier: &'a Identifier,
    heads: String,
    contested_since: &'a str,
    presented: String,
    pending_since: &'a str,
    staged_by: String,
    recovered_at: String,
    reseat: &'a str,
}

impl Element<'_> {
    /// The element for one Linear head and no other field.
    fn linear(identifier: &Identifier, head: (u64, [u8; 32])) -> Element<'_> {
        Element {
            identifier,
            heads: pairs_text(&[head]),
            contested_since: "null",
            presented: "[]".to_owned(),
            pending_since: "null",
            staged_by: "null".to_owned(),
            recovered_at: "null".to_owned(),
            reseat: "null",
        }
    }

    fn text(&self) -> String {
        format!(
            "[[\"{}\",{},{},{},{},{},{},{}]]",
            self.identifier,
            self.heads,
            self.contested_since,
            self.presented,
            self.pending_since,
            self.staged_by,
            self.recovered_at,
            self.reseat
        )
    }
}

/// The epoch every forged installer installs, and its tree, which holds X.
const EPOCH: u64 = 10;

/// Installs the forged `element` at [`EPOCH`] in a tree holding X, its hash
/// committed, with the chains of `logs` served and `frames` as the group
/// state's branches.
fn install_forged(
    element: &Element<'_>,
    logs: &[&Identity],
    frames: &ContestedBranches,
) -> TestResult<Result<InstallOutcome, InstallRefusal>> {
    let recorded = match RecordedPositions::decode(element.text().as_bytes()) {
        Ok(recorded) => recorded,
        Err(refusal) => return Ok(Err(refusal)),
    };
    let tree = tree_of(committer(), &[*element.identifier]);
    let fetched = match recorded.held_tips(&tree, EPOCH, frames) {
        Ok(tips) => {
            let mut fetch = ChainFetch::new(&tips);
            for log in logs {
                fetch.feed(&log.identifier, &frames_from(log, 0)?);
            }
            fetch.finish()
        }
        Err(_) => ChainFetch::new(&[]).finish(),
    };
    Ok(KeyPositions::install(PositionInstall {
        recorded: &recorded,
        basis: PositionBasis::Loaded,
        committed_hash: recorded.hash(),
        group_info_epoch: EPOCH,
        tree: &tree,
        fetched: &fetched,
        contested: frames,
        ttl_ended: true,
    }))
}

/// The `(seq, digest)` of `identity`'s head.
fn head(identity: &Identity) -> TestResult<(u64, [u8; 32])> {
    Ok((
        u64::try_from(identity.units().len())?
            .checked_sub(1)
            .ok_or("an empty log")?,
        identity.head,
    ))
}

/// The structure refusal for X's `field`.
const fn structure(identifier: Identifier, field: PositionField) -> InstallRefusal {
    InstallRefusal::Structure { identifier, field }
}

/// The forged element installs as written, which every structure test
/// below breaks one field of.
#[test]
fn a_forged_linear_element_installs_when_its_structure_holds() -> TestResult {
    let x = identity_x(2)?;
    let element = Element::linear(&x.identifier, head(&x)?);
    let outcome = install_forged(&element, &[&x], &ContestedBranches::default())?;
    assert!(
        matches!(outcome, Ok(InstallOutcome::Installed(_))),
        "{outcome:?}"
    );
    Ok(())
}

/// `heads` empty, out of digest order, or repeated; `presented` out of
/// digest order.
#[test]
fn heads_and_presented_out_of_order_refuse() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let mut ordered = [head(&a)?, head(&b)?];
    ordered.sort_by_key(|pair| pair.1);
    let frames = branch_frames(&[&a, &b])?;
    let none = ContestedBranches::default();
    let id = x.identifier;
    let cases = [
        (
            Element {
                heads: "[]".to_owned(),
                ..Element::linear(&id, head(&a)?)
            },
            PositionField::Heads,
        ),
        (
            Element {
                heads: pairs_text(&[ordered[1], ordered[0]]),
                contested_since: "6",
                ..Element::linear(&id, head(&a)?)
            },
            PositionField::Heads,
        ),
        (
            Element {
                heads: pairs_text(&[ordered[0], ordered[0]]),
                contested_since: "6",
                ..Element::linear(&id, head(&a)?)
            },
            PositionField::Heads,
        ),
        (
            Element {
                presented: pairs_text(&[ordered[1], ordered[0]]),
                ..Element::linear(&id, head(&x)?)
            },
            PositionField::Presented,
        ),
    ];
    for (element, field) in cases {
        assert_eq!(
            refused(install_forged(&element, &[&x, &a, &b], &frames)?)?,
            structure(id, field)
        );
    }
    let linear = Element::linear(&id, head(&x)?);
    assert!(install_forged(&linear, &[&x], &none)?.is_ok());
    Ok(())
}

/// Two heads and no `contested_since` refuse; one head with it refuses; a
/// `contested_since` later than the `GroupInfo`'s epoch refuses.
#[test]
fn contested_since_absent_refuses() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let mut ordered = [head(&a)?, head(&b)?];
    ordered.sort_by_key(|pair| pair.1);
    let frames = branch_frames(&[&a, &b])?;
    let id = x.identifier;
    let two = pairs_text(&ordered);
    let cases = [
        Element {
            heads: two.clone(),
            ..Element::linear(&id, head(&a)?)
        },
        Element {
            contested_since: "6",
            ..Element::linear(&id, head(&x)?)
        },
        Element {
            heads: two.clone(),
            contested_since: "11",
            ..Element::linear(&id, head(&a)?)
        },
    ];
    for element in cases {
        assert_eq!(
            refused(install_forged(&element, &[&x], &frames)?)?,
            structure(id, PositionField::ContestedSince)
        );
    }
    let at_epoch = Element {
        heads: two,
        contested_since: "10",
        ..Element::linear(&id, head(&a)?)
    };
    assert!(install_forged(&at_epoch, &[&x], &frames)?.is_ok());
    Ok(())
}

/// Recorded heads that do not tie under R6 refuse: a rank-1 rollover beats
/// a rank-3 `KeyState`.
#[test]
fn heads_that_do_not_tie_refuse() -> TestResult {
    let x = prefix()?;
    let (k, h) = (branch_k(&x, 40)?, branch_h(&x)?);
    let mut ordered = [head(&k)?, head(&h)?];
    ordered.sort_by_key(|pair| pair.1);
    let element = Element {
        heads: pairs_text(&ordered),
        contested_since: "6",
        ..Element::linear(&x.identifier, head(&k)?)
    };
    assert_eq!(
        refused(install_forged(&element, &[&x], &branch_frames(&[&k, &h])?)?)?,
        InstallRefusal::RankingNotReproduced {
            identifier: x.identifier
        }
    );
    Ok(())
}

/// `staged_by` without `pending_since`, and `pending_since` without
/// `staged_by`, refuse.
#[test]
fn staging_without_its_stager_refuses() -> TestResult {
    let x = identity_x(2)?;
    let id = x.identifier;
    let stager = format!("\"{}\"", member(0xC0));
    let cases = [
        Element {
            staged_by: stager,
            ..Element::linear(&id, head(&x)?)
        },
        Element {
            pending_since: "3",
            ..Element::linear(&id, head(&x)?)
        },
    ];
    for element in cases {
        assert_eq!(
            refused(install_forged(
                &element,
                &[&x],
                &ContestedBranches::default()
            )?)?,
            structure(id, PositionField::Staging)
        );
    }
    Ok(())
}

/// A Linear `recovered_at` is present exactly when the head chain holds a
/// `RootRecovery`, names the latest one, and is no later than the
/// `GroupInfo`'s epoch.
#[test]
fn linear_recovered_at_follows_the_head_chain() -> TestResult {
    let recovered = identity_x(2)?.recover(60, Some(61), 62)?;
    let recovery = head(&recovered)?;
    let later = recovered.rotate(63)?;
    let id = later.identifier;
    let at = |epoch: u64, (seq, digest): (u64, [u8; 32])| {
        format!("[{epoch},{seq},\"{}\"]", hex::encode(digest))
    };
    let none = ContestedBranches::default();
    let named = Element {
        recovered_at: at(4, recovery),
        ..Element::linear(&id, head(&later)?)
    };
    assert!(install_forged(&named, &[&later], &none)?.is_ok());
    let cases = [
        // Absent while the chain holds one.
        Element::linear(&id, head(&later)?),
        // Names an event that is not the latest RootRecovery.
        Element {
            recovered_at: at(4, head(&later)?),
            ..Element::linear(&id, head(&later)?)
        },
        // Later than the `GroupInfo`'s epoch.
        Element {
            recovered_at: at(EPOCH + 1, recovery),
            ..Element::linear(&id, head(&later)?)
        },
    ];
    for element in cases {
        assert_eq!(
            refused(install_forged(&element, &[&later], &none)?)?,
            structure(id, PositionField::RecoveredAt)
        );
    }
    // Present while the chain holds none.
    let x = identity_x(2)?;
    let invented = Element {
        recovered_at: at(4, head(&x)?),
        ..Element::linear(&x.identifier, head(&x)?)
    };
    assert_eq!(
        refused(install_forged(&invented, &[&x], &none)?)?,
        structure(x.identifier, PositionField::RecoveredAt)
    );
    Ok(())
}

/// A Contested `recovered_at` names an event on a kept chain.
#[test]
fn contested_recovered_at_names_a_kept_event() -> TestResult {
    let x = prefix()?;
    let (a, b) = (branch_k(&x, 40)?, branch_k(&x, 41)?);
    let mut ordered = [head(&a)?, head(&b)?];
    ordered.sort_by_key(|pair| pair.1);
    let frames = branch_frames(&[&a, &b])?;
    let id = x.identifier;
    let a_head = head(&a)?;
    let contested = |recovered_at: String| Element {
        heads: pairs_text(&ordered),
        contested_since: "6",
        recovered_at,
        ..Element::linear(&id, a_head)
    };
    let kept = contested(format!("[3,5,\"{}\"]", hex::encode(x.head)));
    assert!(install_forged(&kept, &[&x], &frames)?.is_ok());
    let nowhere = contested(format!("[3,5,\"{}\"]", hex::encode([0x77; 32])));
    assert_eq!(
        refused(install_forged(&nowhere, &[&x], &frames)?)?,
        structure(id, PositionField::RecoveredAt)
    );
    Ok(())
}

/// Bytes that are not the canonical positions form refuse: whitespace, a
/// number in another form, an integer above 2^53 − 1, elements out of
/// identifier order, and one identifier twice.
#[test]
fn a_form_that_is_not_canonical_refuses() -> TestResult {
    let x = identity_x(1)?;
    let y = incept(4, 5, 6)?;
    let linear = |identity: &Identity| -> TestResult<String> {
        let text = Element::linear(&identity.identifier, head(identity)?).text();
        Ok(text
            .strip_prefix('[')
            .and_then(|text| text.strip_suffix(']'))
            .ok_or("an element")?
            .to_owned())
    };
    let (first, second) = if x.identifier.to_string() < y.identifier.to_string() {
        (linear(&x)?, linear(&y)?)
    } else {
        (linear(&y)?, linear(&x)?)
    };
    let canonical = format!("[{first},{second}]");
    assert!(RecordedPositions::decode(canonical.as_bytes()).is_ok());
    let digest = hex::encode(x.head);
    let unsafe_seq = format!(
        "[[\"{}\",[[9007199254740992,\"{digest}\"]],null,[],null,null,null,null]]",
        x.identifier
    );
    for bytes in [
        format!("[{first}, {second}]"),
        format!("[{second},{first}]"),
        format!("[{first},{first}]"),
        canonical.replacen("[[1,", "[[1.0,", 1),
        unsafe_seq,
    ] {
        assert_eq!(
            RecordedPositions::decode(bytes.as_bytes()),
            Err(InstallRefusal::Decode),
            "{bytes}"
        );
    }
    Ok(())
}
