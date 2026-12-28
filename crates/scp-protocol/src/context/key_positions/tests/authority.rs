//! Authority from current leaves (`09-security-model.md` §9.7.1,
//! "Authority from current leaves"; `07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 2; SCP-402 criterion 4).
//!
//! A thief holds X's leaf L under K′, which X's recorded `RootRecovery` at
//! 11 cut off; X's device D holds a leaf under K″, installed at 12. Every
//! verdict is read at both receivers, at `E`, the epoch the last merged
//! Commit created.

use super::super::{
    AuthorityError, AuthorityInput, CommitSender, EpochTree, LeafEntryError, LeafEntryVerdict,
    LeafSite, LeafStanding, ProposalByReference, ProposalKind, ProposalSender, ReplacedLeaf,
    StaleCause, check_authority, signer_leaf_is_current,
};
use super::classes::proposal;
use super::standing::{recovered_x, recovery_recorded};
use scp_crypto::composite::CompositePublicKey;

use super::{
    AttestedKey, Commit, Identity, Receivers, TestResult, attested, body, committer, held_by,
    identity_x, no_proposal_block, point, points, tail, tree_of,
};
use crate::context::governance::wire::GovernanceBody;
use crate::context::key_positions::{LeafEntry, LeafRole};

/// What every Commit carries by value at the least: the one rule-11
/// `GroupContextExtensions` proposal.
const ONE_EXTENSIONS: [ProposalKind<'static>; 1] = [ProposalKind::GroupContextExtensions];

/// A key-position Commit's proposals by value: the rule-11
/// `GroupContextExtensions` proposal and one `KeyHistoryAdvance`.
const ONE_ADVANCE: [ProposalKind<'static>; 2] = [
    ProposalKind::GroupContextExtensions,
    ProposalKind::KeyHistoryAdvance,
];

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

/// A Commit by `committer` with the empty block that includes
/// `by_reference` and carries by value only the rule-11
/// `GroupContextExtensions` proposal.
const fn by<'a>(
    committer: AttestedKey<'a>,
    by_reference: &'a [ProposalByReference<'a>],
) -> AuthorityInput<'a> {
    AuthorityInput {
        committer: CommitSender::Member(committer),
        by_reference,
        by_value: &ONE_EXTENSIONS,
        body: None,
    }
}

/// An `UpdatePath` replacing `identifier`'s leaf under `replaced` by a leaf
/// of `key` at index 2.
const fn update_path<'a>(
    identifier: &'a scp_did::Identifier,
    replaced: &'a CompositePublicKey,
    key: AttestedKey<'a>,
) -> LeafEntry<'a> {
    LeafEntry {
        site: LeafSite::UpdatePath(ReplacedLeaf {
            identifier,
            active_key: replaced,
        }),
        role: LeafRole::Active,
        key,
        leaf_index: 2,
    }
}

/// A Commit by `committer` with no proposal by reference, carrying
/// `by_value` with the block `body`.
const fn carrying<'a>(
    committer: AttestedKey<'a>,
    by_value: &'a [ProposalKind<'a>],
    body: Option<&'a GovernanceBody>,
) -> AuthorityInput<'a> {
    AuthorityInput {
        committer: CommitSender::Member(committer),
        by_reference: &[],
        by_value,
        body,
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
    let [k1, k2] = points([41, 42])?;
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
    let [k1, k2] = points([41, 42])?;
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
    let [k1, k2] = points([41, 42])?;
    assert!(!receivers.signer(&tree, attested(&x.identifier, &k1)));
    assert!(receivers.signer(&tree, attested(&x.identifier, &k2)));

    let rotated = identity_x(3)?;
    let receivers = held_by(&rotated)?;
    let tree = receivers.created_tree();
    let [stale, current, next] = points([11, 12, 40])?;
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
    let under_a = point(40)?;
    assert!(!contested.signer(&contested.created_tree(), attested(&a.identifier, &under_a)));
    Ok(())
}

/// A Commit whose committer is L is rejected whatever it carries beyond its
/// own replacement, the rule-11 `GroupContextExtensions` proposal and a
/// key-position Commit's advances: a proposal by reference, one proposal by
/// value of each other kind, no `GroupContextExtensions` proposal or two, a
/// governance proposal, an advance outside a key-position Commit, and the
/// non-empty block without an advance. A Commit carrying only L's
/// replacement passes the authority check and is refused by Seating,
/// because no leaf the thief can attest is current.
#[test]
fn a_cut_off_committer_is_rejected_whatever_it_carries() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let [k, k1, k2] = points([40, 41, 42])?;
    let l = attested(&x.identifier, &k1);
    let from_d = [ProposalByReference {
        sender: ProposalSender::Member(attested(&x.identifier, &k2)),
        kind: ProposalKind::Add,
    }];
    let record = proposal()?;
    let block = no_proposal_block();
    let rejected = Err(AuthorityError::CommitterNotCurrent(LeafStanding::Stale(
        StaleCause::CutOffByRecovery,
    )));
    for kind in [
        ProposalKind::Add,
        ProposalKind::Remove,
        ProposalKind::Update { replacement: l },
        ProposalKind::PreSharedKey,
        ProposalKind::ReInit,
        ProposalKind::Other(0xF0F0),
    ] {
        let with_kind = [ProposalKind::GroupContextExtensions, kind];
        assert_eq!(
            receivers.authority(&tree, carrying(l, &with_kind, None)),
            rejected,
            "{kind:?}"
        );
        let advance_and_kind = [
            ProposalKind::GroupContextExtensions,
            ProposalKind::KeyHistoryAdvance,
            kind,
        ];
        assert_eq!(
            receivers.authority(&tree, carrying(l, &advance_and_kind, Some(&block))),
            rejected,
            "{kind:?} in a key-position Commit"
        );
    }
    let two = [ProposalKind::GroupContextExtensions; 2];
    for input in [
        by(l, &from_d),
        carrying(l, &[], None),
        carrying(l, &two, None),
        carrying(l, &[ProposalKind::KeyHistoryAdvance], Some(&block)),
        carrying(l, &ONE_EXTENSIONS, Some(&record)),
        carrying(l, &ONE_EXTENSIONS, Some(&block)),
        carrying(l, &ONE_ADVANCE, None),
        carrying(l, &ONE_ADVANCE, Some(&record)),
    ] {
        assert_eq!(receivers.authority(&tree, input), rejected, "{input:?}");
    }

    assert_eq!(receivers.authority(&tree, by(l, &[])), Ok(()));
    for replacement in [&k, &k1] {
        assert_eq!(
            receivers.entry_in(
                update_path(&x.identifier, &k1, attested(&x.identifier, replacement)),
                &tree,
                receivers.created_epoch
            ),
            Err(LeafEntryError::NotCurrent(StaleCause::CutOffByRecovery))
        );
    }
    Ok(())
}

/// A rotated stale leaf's Commit that carries only its current replacement
/// and the one rule-11 `GroupContextExtensions` proposal is accepted, and the
/// replacement is seated; with no such proposal or two it is rejected.
#[test]
fn a_stale_leaf_may_replace_itself_by_a_current_leaf() -> TestResult {
    let rotated = identity_x(3)?;
    let receivers = held_by(&rotated)?;
    let [stale, current] = points([11, 12])?;
    let tree = tree_of(committer(), &[rotated.identifier]);
    let committer_leaf = attested(&rotated.identifier, &stale);
    assert_eq!(receivers.authority(&tree, by(committer_leaf, &[])), Ok(()));
    assert_eq!(
        receivers.entry_in(
            update_path(
                &rotated.identifier,
                &stale,
                attested(&rotated.identifier, &current)
            ),
            &tree,
            receivers.created_epoch
        ),
        Ok(LeafEntryVerdict::Seated)
    );
    let two = [ProposalKind::GroupContextExtensions; 2];
    for by_value in [&[][..], &two[..]] {
        assert_eq!(
            receivers.authority(
                &tree,
                AuthorityInput {
                    by_value,
                    ..by(committer_leaf, &[])
                }
            ),
            Err(AuthorityError::CommitterNotCurrent(LeafStanding::Stale(
                StaleCause::NotCurrentInRole
            ))),
            "{} GroupContextExtensions proposals",
            by_value.len()
        );
    }
    Ok(())
}

/// L, cut off by X's recorded recovery: its key-position Commit carrying X's
/// post-recovery advance passes the authority check; after X records K″,
/// L's Commit with the empty block and the one rule-11
/// `GroupContextExtensions` proposal, whose `UpdatePath` places a leaf
/// under K″, is accepted and seated, and with no such proposal or two it is
/// rejected; and an Update proposal from L whose replacement is current is
/// accepted.
#[test]
fn a_cut_off_leaf_may_replace_itself_by_a_current_leaf() -> TestResult {
    let x = recovered_x()?;
    let mut receivers = recovery_recorded(&x)?;
    let tree = two_leaves(&x);
    let [k1, k2] = points([41, 42])?;
    let l = attested(&x.identifier, &k1);
    let block = no_proposal_block();
    assert_eq!(
        receivers.authority(
            &tree,
            AuthorityInput {
                by_value: &ONE_ADVANCE,
                body: Some(&block),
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
    assert_eq!(receivers.authority(&tree, by(l, &[])), Ok(()));
    assert_eq!(
        receivers.entry_in(
            update_path(&x.identifier, &k1, replacement),
            &tree,
            receivers.created_epoch
        ),
        Ok(LeafEntryVerdict::Seated)
    );
    let two = [ProposalKind::GroupContextExtensions; 2];
    for by_value in [&[][..], &two[..]] {
        assert_eq!(
            receivers.authority(
                &tree,
                AuthorityInput {
                    by_value,
                    ..by(l, &[])
                }
            ),
            Err(AuthorityError::CommitterNotCurrent(LeafStanding::Stale(
                StaleCause::CutOffByRecovery
            ))),
            "{} GroupContextExtensions proposals",
            by_value.len()
        );
    }
    let update = [ProposalByReference {
        sender: ProposalSender::Member(l),
        kind: ProposalKind::Update { replacement },
    }];
    assert_eq!(receivers.authority(&tree, by(replacement, &update)), Ok(()));
    Ok(())
}

/// The holder of X's cut-off leaf L sends an Update proposal whose
/// replacement attests Y, current at Y's position: the authority check
/// rejects it, as Seating does at both replacement sites (the entry test of
/// item (o)).
#[test]
fn an_update_attesting_another_identity_is_rejected() -> TestResult {
    let x = recovered_x()?;
    let y = super::incept(0x31, 0x32, 0x33)?;
    let mut receivers = recovery_recorded(&x)?;
    receivers.commit(&Commit::at(
        3,
        &[x.identifier, y.identifier],
        vec![tail(&y, 0)?],
    ))?;
    let [k1, ys] = points([41, 0x32])?;
    let tree = tree_of(committer(), &[x.identifier, y.identifier]);
    let as_y = attested(&y.identifier, &ys);
    assert!(receivers.signer(&tree, as_y));
    let update = [ProposalByReference {
        sender: ProposalSender::Member(attested(&x.identifier, &k1)),
        kind: ProposalKind::Update { replacement: as_y },
    }];
    assert_eq!(
        receivers.authority(&tree, by(as_y, &update)),
        Err(AuthorityError::ProposalFromNonCurrentLeaf {
            index: 0,
            standing: LeafStanding::Stale(StaleCause::CutOffByRecovery),
        })
    );
    Ok(())
}

/// An Update proposal from a sender stale only by the leaf-key rule is
/// exempt when its replacement is current: one whose key the key state no
/// longer lists `Current` (`NotCurrentInRole`), and one whose attestation
/// names an algorithm other than P-256 (`AlgorithmUnsupported`).
#[test]
fn an_update_from_a_leaf_stale_by_the_leaf_key_rule_is_exempt() -> TestResult {
    let rotated = identity_x(3)?;
    let receivers = held_by(&rotated)?;
    let [stale, current] = points([11, 12])?;
    let tree = tree_of(committer(), &[rotated.identifier, rotated.identifier]);
    let replacement = attested(&rotated.identifier, &current);
    let other_algorithm = AttestedKey {
        active_key_algorithm: 0x02,
        ..replacement
    };
    for (sender, cause) in [
        (
            attested(&rotated.identifier, &stale),
            StaleCause::NotCurrentInRole,
        ),
        (other_algorithm, StaleCause::AlgorithmUnsupported),
    ] {
        assert_eq!(
            receivers.standing_in(sender, &tree, receivers.created_epoch),
            LeafStanding::Stale(cause)
        );
        let update = [ProposalByReference {
            sender: ProposalSender::Member(sender),
            kind: ProposalKind::Update { replacement },
        }];
        assert_eq!(
            receivers.authority(&tree, by(replacement, &update)),
            Ok(()),
            "{cause:?}"
        );
    }
    Ok(())
}

/// X's position is Contested. An Update proposal from X's leaf, and X's own
/// Commit with its `UpdatePath`, pass the authority check whether or not
/// the replacement keeps the replaced leaf's key; Seating, at both
/// replacement sites, seats the replacement that keeps it and rejects the
/// one that changes it.
#[test]
fn a_contested_senders_replacement_keeps_its_key() -> TestResult {
    let prefix = identity_x(5)?;
    let a = prefix.clone().rotate(40)?;
    let mut receivers = held_by(&a)?;
    receivers.commit(&Commit::at(
        3,
        &[a.identifier],
        vec![tail(&prefix.rotate(41)?, 6)?],
    ))?;
    let tree = tree_of(committer(), &[a.identifier, a.identifier]);
    let [under_a, under_b] = points([40, 41])?;
    let sender = attested(&a.identifier, &under_a);
    let epoch = receivers.created_epoch;
    assert_eq!(
        receivers.standing_in(sender, &tree, epoch),
        LeafStanding::Contested
    );
    for (replacement, seated) in [
        (sender, Ok(LeafEntryVerdict::Seated)),
        (
            attested(&a.identifier, &under_b),
            Err(LeafEntryError::ContestedKeyChange),
        ),
    ] {
        let update = [ProposalByReference {
            sender: ProposalSender::Member(sender),
            kind: ProposalKind::Update { replacement },
        }];
        assert_eq!(
            receivers.authority(
                &tree,
                AuthorityInput {
                    committer: CommitSender::ContextLeaf,
                    ..by(sender, &update)
                }
            ),
            Ok(())
        );
        assert_eq!(receivers.authority(&tree, by(sender, &[])), Ok(()));
        let replaced = ReplacedLeaf {
            identifier: &a.identifier,
            active_key: &under_a,
        };
        for site in [
            LeafSite::UpdatePath(replaced),
            LeafSite::UpdateProposal(replaced),
        ] {
            assert_eq!(
                receivers.entry_in(
                    LeafEntry {
                        site,
                        role: LeafRole::Active,
                        key: replacement,
                        leaf_index: 2,
                    },
                    &tree,
                    epoch
                ),
                seated,
                "{site:?}"
            );
        }
    }
    Ok(())
}

/// A proposal whose sender type is not `member` is rejected.
#[test]
fn a_proposal_from_a_non_member_sender_is_rejected() -> TestResult {
    let (receivers, x) = thief()?;
    let tree = two_leaves(&x);
    let d = point(42)?;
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
