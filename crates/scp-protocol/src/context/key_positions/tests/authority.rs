//! Authority from current leaves (`09-security-model.md` §9.7.1,
//! "Authority from current leaves"; `07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 2; SCP-402 criterion 4).
//!
//! A thief holds X's leaf L under K′, which X's recorded `RootRecovery` at
//! 11 cut off; X's device D holds a leaf under K″, installed at 12. Every
//! verdict is read at both receivers, at `E`, the epoch the last merged
//! Commit created.

use super::super::{
    AuthorityError, AuthorityInput, CommitContents, CommitSender, EpochTree, LeafEntryError,
    LeafEntryVerdict, LeafSite, LeafStanding, ProposalByReference, ProposalKind, ProposalSender,
    ReplacedLeaf, StaleCause, check_authority, signer_leaf_is_current,
};
use super::classes::proposal;
use super::standing::{recovered_x, recovery_recorded};
use super::{
    AttestedKey, Commit, Identity, Receivers, TestResult, attested, body, committer, held_by,
    identity_x, key_position_contents, no_proposal_block, points, tail, tree_of,
};
use crate::context::key_positions::{LeafEntry, LeafRole};

/// The contents of a Commit that carries nothing by value.
const NOTHING: CommitContents<'static> = CommitContents {
    body: None,
    adds: 0,
    removes: 0,
    group_context_extensions: 0,
};

/// Receivers at which a member other than X recorded X's `RootRecovery` at
/// 11, and X then recorded K″ at 12.
fn thief() -> TestResult<(Receivers, Identity)> {
    let x = recovered_x()?;
    let mut receivers = recovery_recorded(&x)?;
    receivers.commit(&Commit {
        committer: x.identifier,
        ..Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?])
    })?;
    Ok((receivers, x))
}

/// `E`'s tree: [`committer`] and two leaves of `identity`, L and D.
fn two_leaves(identity: &Identity) -> EpochTree {
    tree_of(committer(), &[identity.identifier, identity.identifier])
}

/// A Commit by `committer` that includes `by_reference` and carries
/// nothing by value.
const fn by<'a>(
    committer: AttestedKey<'a>,
    by_reference: &'a [ProposalByReference<'a>],
) -> AuthorityInput<'a> {
    AuthorityInput {
        committer: CommitSender::Member(committer),
        by_reference,
        contents: NOTHING,
        advances: 0,
    }
}

impl Receivers {
    /// The verdict both receivers give `input` at `E`, whose tree is `tree`.
    fn authority(&self, tree: &EpochTree, input: AuthorityInput<'_>) -> Result<(), AuthorityError> {
        let first = check_authority(&self.first, tree, input, self.created_epoch);
        assert_eq!(
            first,
            check_authority(&self.second, tree, input, self.created_epoch),
            "the two receivers judge the Commit's authority differently"
        );
        first
    }

    /// Whether both receivers hold `signer`'s leaf current at `E`.
    fn signer(&self, tree: &EpochTree, signer: AttestedKey<'_>) -> bool {
        let first = signer_leaf_is_current(&self.first, tree, signer, self.created_epoch);
        assert_eq!(
            first,
            signer_leaf_is_current(&self.second, tree, signer, self.created_epoch),
            "the two receivers judge the signer differently"
        );
        first
    }
}

/// A proposal by reference of every type from L is rejected, the Update
/// whose replacement is not current included; the same proposals from D
/// are accepted. A Commit by the context leaf is judged the same way.
#[test]
fn every_proposal_type_from_a_cut_off_leaf_is_rejected() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let [k1, k2] = points([41, 42]);
    let l = attested(&x.identifier, &k1);
    let d = attested(&x.identifier, &k2);
    let kinds = [
        ProposalKind::Add,
        ProposalKind::Remove,
        ProposalKind::Update { replacement: l },
        ProposalKind::PreSharedKey,
        ProposalKind::ReInit,
        ProposalKind::GroupContextExtensions,
        ProposalKind::KeyHistoryAdvance,
        ProposalKind::Other(0xF0F0),
    ];
    let cut_off = LeafStanding::Stale(StaleCause::CutOffByRecovery);
    for kind in kinds {
        let from_l = [
            ProposalByReference {
                sender: ProposalSender::Member(d),
                kind: ProposalKind::Add,
            },
            ProposalByReference {
                sender: ProposalSender::Member(l),
                kind,
            },
        ];
        let rejected = Err(AuthorityError::ProposalFromNonCurrentLeaf {
            index: 1,
            standing: cut_off,
        });
        assert_eq!(
            receivers.authority(&tree, by(d, &from_l)),
            rejected,
            "{kind:?}"
        );
        let from_context_leaf = AuthorityInput {
            committer: CommitSender::ContextLeaf,
            ..by(d, &from_l)
        };
        assert_eq!(
            receivers.authority(&tree, from_context_leaf),
            rejected,
            "{kind:?}"
        );
        let from_d = [ProposalByReference {
            sender: ProposalSender::Member(d),
            kind,
        }];
        assert_eq!(
            receivers.authority(&tree, by(d, &from_d)),
            Ok(()),
            "{kind:?}"
        );
    }
    Ok(())
}

/// L's self-Remove, committed by another member after X's recovery is
/// recorded, is rejected at both receivers, so no `MemberLeft` for X
/// derives from it.
#[test]
fn a_cut_off_leafs_self_remove_is_rejected() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let [k1, k2] = points([41, 42]);
    let self_remove = [ProposalByReference {
        sender: ProposalSender::Member(attested(&x.identifier, &k1)),
        kind: ProposalKind::Remove,
    }];
    assert_eq!(
        receivers.authority(&tree, by(attested(&x.identifier, &k2), &self_remove)),
        Err(AuthorityError::ProposalFromNonCurrentLeaf {
            index: 0,
            standing: LeafStanding::Stale(StaleCause::CutOffByRecovery),
        })
    );
    Ok(())
}

/// `signer_leaf_is_current`: false for L, for a rotated stale leaf and for
/// a leaf of a Contested position; true for a current leaf; and false when
/// the only advance that makes the key current is in the Commit being
/// judged, which the positions at `E` do not hold.
#[test]
fn signer_leaf_is_current_reads_the_positions_at_e() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let [k1, k2] = points([41, 42]);
    assert!(!receivers.signer(&tree, attested(&x.identifier, &k1)));
    assert!(receivers.signer(&tree, attested(&x.identifier, &k2)));

    let rotated = identity_x(3)?;
    let receivers = held_by(&rotated)?;
    let tree = receivers.created_tree();
    let [stale, current, next] = points([11, 12, 40]);
    assert!(!receivers.signer(&tree, attested(&rotated.identifier, &stale)));
    assert!(receivers.signer(&tree, attested(&rotated.identifier, &current)));

    let mut judged = held_by(&rotated)?;
    let at_e = judged.first.clone();
    let epoch_e = judged.created_epoch;
    let next_key = attested(&rotated.identifier, &next);
    assert!(!judged.signer(&tree, next_key));
    judged.commit(&Commit::at(
        epoch_e,
        &[rotated.identifier],
        vec![tail(&rotated.clone().rotate(40)?, 4)?],
    ))?;
    assert!(judged.signer(&tree, next_key));
    assert!(!signer_leaf_is_current(&at_e, &tree, next_key, epoch_e));

    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let mut contested = held_by(&a)?;
    contested.commit(&Commit::at(
        3,
        &[a.identifier],
        vec![tail(&prefix.rotate(41)?, 6)?],
    ))?;
    let under_a = points([40])[0];
    assert!(!contested.signer(&contested.created_tree(), attested(&a.identifier, &under_a)));
    Ok(())
}

/// A Commit whose committer is L is rejected whatever it carries beyond its
/// own replacement; a Commit carrying only L's replacement passes the
/// authority check and is refused by Seating, because no leaf the thief
/// can attest is current.
#[test]
fn a_cut_off_committer_is_rejected_whatever_it_carries() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let [k, k1, k2] = points([40, 41, 42]);
    let l = attested(&x.identifier, &k1);
    let from_d = [ProposalByReference {
        sender: ProposalSender::Member(attested(&x.identifier, &k2)),
        kind: ProposalKind::Add,
    }];
    let record = proposal();
    let block = no_proposal_block();
    let rejected = Err(AuthorityError::CommitterNotCurrent(LeafStanding::Stale(
        StaleCause::CutOffByRecovery,
    )));
    let with = |contents, advances| AuthorityInput {
        contents,
        advances,
        ..by(l, &[])
    };
    for input in [
        by(l, &from_d),
        with(CommitContents { adds: 1, ..NOTHING }, 0),
        with(
            CommitContents {
                removes: 1,
                ..NOTHING
            },
            0,
        ),
        with(
            CommitContents {
                group_context_extensions: 1,
                ..NOTHING
            },
            0,
        ),
        with(
            CommitContents {
                body: Some(&record),
                ..NOTHING
            },
            0,
        ),
        with(
            CommitContents {
                body: Some(&block),
                ..NOTHING
            },
            0,
        ),
        with(NOTHING, 1),
        with(
            CommitContents {
                adds: 1,
                ..key_position_contents(&block)
            },
            1,
        ),
    ] {
        assert_eq!(receivers.authority(&tree, input), rejected, "{input:?}");
    }

    assert_eq!(receivers.authority(&tree, by(l, &[])), Ok(()));
    for replacement in [&k, &k1] {
        assert_eq!(
            receivers.entry_in(
                LeafEntry {
                    site: LeafSite::UpdatePath(ReplacedLeaf { active_key: &k1 }),
                    role: LeafRole::Active,
                    key: attested(&x.identifier, replacement),
                    leaf_index: 2,
                },
                &tree,
                receivers.created_epoch
            ),
            Err(LeafEntryError::NotCurrent(StaleCause::CutOffByRecovery))
        );
    }
    Ok(())
}

/// A rotated stale leaf's Commit that carries only its current replacement
/// is accepted; so is a cut-off leaf's key-position Commit that carries X's
/// post-recovery advance and only its current replacement, and an Update
/// proposal from that leaf whose replacement is current.
#[test]
fn a_stale_leaf_may_replace_itself_by_a_current_leaf() -> TestResult {
    let rotated = identity_x(3)?;
    let receivers = held_by(&rotated)?;
    let [stale, current] = points([11, 12]);
    let tree = tree_of(committer(), &[rotated.identifier]);
    assert_eq!(
        receivers.authority(&tree, by(attested(&rotated.identifier, &stale), &[])),
        Ok(())
    );
    assert_eq!(
        receivers.entry_in(
            LeafEntry {
                site: LeafSite::UpdatePath(ReplacedLeaf { active_key: &stale }),
                role: LeafRole::Active,
                key: attested(&rotated.identifier, &current),
                leaf_index: 2,
            },
            &tree,
            receivers.created_epoch
        ),
        Ok(LeafEntryVerdict::Seated)
    );

    let x = recovered_x()?;
    let mut receivers = recovery_recorded(&x)?;
    let tree = two_leaves(&x);
    let [k1, k2] = points([41, 42]);
    let l = attested(&x.identifier, &k1);
    let block = no_proposal_block();
    assert_eq!(
        receivers.authority(
            &tree,
            AuthorityInput {
                contents: key_position_contents(&block),
                advances: 1,
                ..by(l, &[])
            }
        ),
        Ok(())
    );
    receivers.commit(&Commit {
        committer: x.identifier,
        ..Commit::at(3, &[x.identifier], vec![body(&x, 12, 13)?])
    })?;
    let replacement = attested(&x.identifier, &k2);
    assert_eq!(
        receivers.entry_in(
            LeafEntry {
                site: LeafSite::UpdatePath(ReplacedLeaf { active_key: &k1 }),
                role: LeafRole::Active,
                key: replacement,
                leaf_index: 2,
            },
            &tree,
            receivers.created_epoch
        ),
        Ok(LeafEntryVerdict::Seated)
    );
    let update = [ProposalByReference {
        sender: ProposalSender::Member(l),
        kind: ProposalKind::Update { replacement },
    }];
    assert_eq!(receivers.authority(&tree, by(replacement, &update)), Ok(()));
    Ok(())
}

/// A proposal whose sender type is not `member` is rejected.
#[test]
fn a_proposal_from_a_non_member_sender_is_rejected() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let d = points([42])[0];
    for sender in [
        ProposalSender::External,
        ProposalSender::NewMemberProposal,
        ProposalSender::NewMemberCommit,
    ] {
        let proposals = [ProposalByReference {
            sender,
            kind: ProposalKind::Add,
        }];
        assert_eq!(
            receivers.authority(&tree, by(attested(&x.identifier, &d), &proposals)),
            Err(AuthorityError::NonMemberSender { index: 0 }),
            "{sender:?}"
        );
    }
    Ok(())
}
