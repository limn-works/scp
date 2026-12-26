//! Authority from current leaves (`09-security-model.md` §9.7.1,
//! "Authority from current leaves"; `07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 2).
//!
//! A leaf that is not current at `E` authorizes nothing in the group. Every
//! check here reads `E`'s tree and the recorded positions at `E`, never the
//! positions after the Commit's own advances, so an advance in the Commit
//! being judged makes no sender current.

use super::standing::{AttestedKey, LeafStanding, StaleCause};
use super::{AuthorityError, CommitContents, EpochTree, KeyPositions};
use crate::context::governance::wire::GovernanceBody;

/// The type of a proposal a Commit includes by reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalKind<'a> {
    /// An Add.
    Add,
    /// A Remove.
    Remove,
    /// An Update, and the attested key of the leaf it places.
    Update {
        /// The replacement leaf's attested key.
        replacement: AttestedKey<'a>,
    },
    /// A `PreSharedKey` proposal.
    PreSharedKey,
    /// A `ReInit`.
    ReInit,
    /// A `GroupContextExtensions` proposal.
    GroupContextExtensions,
    /// A `KeyHistoryAdvance`.
    KeyHistoryAdvance,
    /// Any other proposal type, by its MLS proposal type.
    Other(u16),
}

/// The sender of a proposal, by its MLS sender type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalSender<'a> {
    /// A member leaf, and the attested key its attestation names.
    Member(AttestedKey<'a>),
    /// `external`.
    External,
    /// `new_member_proposal`.
    NewMemberProposal,
    /// `new_member_commit`.
    NewMemberCommit,
}

/// One proposal a Commit includes by reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposalByReference<'a> {
    /// Who sent it.
    pub sender: ProposalSender<'a>,
    /// What it proposes.
    pub kind: ProposalKind<'a>,
}

/// The Commit's sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitSender<'a> {
    /// A member leaf, and the attested key its attestation names.
    Member(AttestedKey<'a>),
    /// The context leaf, which "Authority from current leaves" does not
    /// apply to (§9.7.1, "The context leaf"); its Commit is authorized by
    /// its form.
    ContextLeaf,
}

/// One Commit at `E`, as [`check_authority`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct AuthorityInput<'a> {
    /// The Commit's sender.
    pub committer: CommitSender<'a>,
    /// The proposals the Commit includes by reference, in order.
    pub by_reference: &'a [ProposalByReference<'a>],
    /// The block and the proposal counts the Commit carries by value.
    pub contents: CommitContents<'a>,
    /// The number of `KeyHistoryAdvance` proposals the Commit carries.
    pub advances: usize,
}

/// Whether `signer`'s leaf is current at its identity's recorded position at
/// `E`, whose tree is `tree_at_e` (§9.7.1, "Current").
///
/// It is the one answer every check of a proposal, a proposal record's
/// signature, a vote and a checkpoint signature reads.
#[must_use]
pub fn signer_leaf_is_current(
    positions_at_e: &KeyPositions,
    tree_at_e: &EpochTree,
    signer: AttestedKey<'_>,
    epoch_e: u64,
) -> bool {
    matches!(
        positions_at_e.leaf_standing(signer, tree_at_e, epoch_e),
        LeafStanding::Current
    )
}

/// Checks that every act of a Commit at `E` comes from a leaf current at
/// `E` (§9.7.1, "Authority from current leaves").
///
/// In order:
/// 1. A committer leaf that is not current may carry only its own leaf
///    replacement, or the `KeyHistoryAdvance`s of a key-position Commit
///    with it: no proposal by reference, no Add, no Remove, no proposal
///    record and no reset request. Whether that replacement is current is
///    Seating's check ([`super::check_leaf_entry`]).
/// 2. Each proposal by reference has a member sender whose leaf is current,
///    except an Update whose replacement is current and whose sender is
///    stale only by the leaf-key rule or cut off by a recovery.
///
/// # Errors
///
/// The [`AuthorityError`] of the first act that fails.
pub fn check_authority(
    positions_at_e: &KeyPositions,
    tree_at_e: &EpochTree,
    input: AuthorityInput<'_>,
    epoch_e: u64,
) -> Result<(), AuthorityError> {
    let current = |key| signer_leaf_is_current(positions_at_e, tree_at_e, key, epoch_e);
    let standing = |key| positions_at_e.leaf_standing(key, tree_at_e, epoch_e);
    if let CommitSender::Member(committer) = input.committer
        && !current(committer)
        && !replacement_and_advances_only(&input)
    {
        return Err(AuthorityError::CommitterNotCurrent(standing(committer)));
    }
    for (index, proposal) in input.by_reference.iter().enumerate() {
        let ProposalSender::Member(sender) = proposal.sender else {
            return Err(AuthorityError::NonMemberSender { index });
        };
        if current(sender) {
            continue;
        }
        let sender_standing = standing(sender);
        let exempt = match proposal.kind {
            ProposalKind::Update { replacement } => {
                stale_by_key_or_cut_off(sender_standing) && current(replacement)
            }
            ProposalKind::Add
            | ProposalKind::Remove
            | ProposalKind::PreSharedKey
            | ProposalKind::ReInit
            | ProposalKind::GroupContextExtensions
            | ProposalKind::KeyHistoryAdvance
            | ProposalKind::Other(_) => false,
        };
        if !exempt {
            return Err(AuthorityError::ProposalFromNonCurrentLeaf {
                index,
                standing: sender_standing,
            });
        }
    }
    Ok(())
}

/// Whether the Commit carries nothing but its committer's own leaf
/// replacement, with or without the `KeyHistoryAdvance`s and the rule-11
/// `GroupContextExtensions` proposal of a key-position Commit.
const fn replacement_and_advances_only(input: &AuthorityInput<'_>) -> bool {
    let contents = &input.contents;
    if !input.by_reference.is_empty() || contents.adds > 0 || contents.removes > 0 {
        return false;
    }
    match (contents.body, input.advances) {
        (None, 0) => contents.group_context_extensions == 0,
        (Some(GovernanceBody::NoProposal { reset_requests, .. }), 1..) => {
            reset_requests.is_empty() && contents.group_context_extensions == 1
        }
        (None | Some(GovernanceBody::NoProposal { .. } | GovernanceBody::Proposal { .. }), _) => {
            false
        }
    }
}

/// Whether `standing` is stale only by the leaf-key rule, or cut off by a
/// recovery: the two causes an Update's current replacement overrides.
const fn stale_by_key_or_cut_off(standing: LeafStanding) -> bool {
    matches!(
        standing,
        LeafStanding::Stale(
            StaleCause::NotCurrentInRole
                | StaleCause::AlgorithmUnsupported
                | StaleCause::CutOffByRecovery
        )
    )
}
