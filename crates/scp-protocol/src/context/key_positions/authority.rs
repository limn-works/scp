//! Authority from current leaves (`09-security-model.md` §9.7.1,
//! "Authority from current leaves"; `07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 2).
//!
//! A leaf that is not current at `E` authorizes nothing in the group. Every
//! check here reads `E`'s tree and the recorded positions at `E`, a
//! [`KeyPositions`], never the [`super::MergedPositions`] after the
//! Commit's own advances, so an advance in the Commit being judged makes no
//! sender current.

use super::standing::{AttestedKey, LeafStanding, StaleCause};
use super::{AuthorityError, EpochTree, GROUP_CONTEXT_EXTENSIONS_PER_COMMIT, KeyPositions};
use crate::context::governance::wire::GovernanceBody;

/// The type of a proposal a Commit carries, by reference or by value.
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
    /// The kind of every proposal the Commit carries by value, in order, the
    /// rule-11 `GroupContextExtensions` proposal and every
    /// `KeyHistoryAdvance` included.
    pub by_value: &'a [ProposalKind<'a>],
    /// The governance block's body, or `None` for the empty block.
    pub body: Option<&'a GovernanceBody>,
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
///    replacement, with the one rule-11 `GroupContextExtensions` proposal
///    and the empty block, or with the `KeyHistoryAdvance`s of a
///    key-position Commit: no proposal by reference and no proposal of any
///    other kind by value. Whether that replacement is current, or keeps
///    the key of a Contested position, is Seating's check
///    ([`super::check_leaf_entry`]).
/// 2. Each proposal by reference has a member sender whose leaf is current.
///    The one exception is an Update whose replacement binds the sender's
///    identifier and whose sender is stale only by the leaf-key rule or cut
///    off by a recovery, with a current replacement, or whose sender's
///    position is Contested, where Seating decides whether the replacement
///    keeps the key.
///
/// The merged positions are not the positions at `E`, so they do not
/// compile in `positions_at_e`'s place:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::key_positions::{
///     check_authority, AuthorityError, AuthorityInput, EpochTree, MergedPositions,
/// };
/// fn judge(
///     merged: &MergedPositions,
///     tree: &EpochTree,
///     input: AuthorityInput<'_>,
/// ) -> Result<(), AuthorityError> {
///     check_authority(merged, tree, input, 1)
/// }
/// ```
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
                replacement.identifier == sender.identifier
                    && match sender_standing {
                        LeafStanding::Contested => true,
                        LeafStanding::Stale(cause) => {
                            stale_by_key_or_cut_off(cause) && current(replacement)
                        }
                        LeafStanding::Current => false,
                    }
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
/// replacement: no proposal by reference, and by value exactly the one
/// rule-11 `GroupContextExtensions` proposal, with either the empty block
/// and no advance, or a key-position Commit's block and its
/// `KeyHistoryAdvance`s.
fn replacement_and_advances_only(input: &AuthorityInput<'_>) -> bool {
    if !input.by_reference.is_empty() {
        return false;
    }
    let mut group_context_extensions = 0_usize;
    let mut advances = 0_usize;
    for kind in input.by_value {
        match kind {
            ProposalKind::GroupContextExtensions => group_context_extensions += 1,
            ProposalKind::KeyHistoryAdvance => advances += 1,
            ProposalKind::Add
            | ProposalKind::Remove
            | ProposalKind::Update { .. }
            | ProposalKind::PreSharedKey
            | ProposalKind::ReInit
            | ProposalKind::Other(_) => return false,
        }
    }
    if group_context_extensions != GROUP_CONTEXT_EXTENSIONS_PER_COMMIT {
        return false;
    }
    match (input.body, advances) {
        (None, 0) => true,
        (Some(GovernanceBody::NoProposal { reset_requests, .. }), 1..) => reset_requests.is_empty(),
        (None | Some(GovernanceBody::NoProposal { .. } | GovernanceBody::Proposal { .. }), _) => {
            false
        }
    }
}

/// Whether `cause` is stale only by the leaf-key rule, or cut off by a
/// recovery: the causes an Update's current replacement overrides.
const fn stale_by_key_or_cut_off(cause: StaleCause) -> bool {
    matches!(
        cause,
        StaleCause::NotCurrentInRole
            | StaleCause::AlgorithmUnsupported
            | StaleCause::CutOffByRecovery
    )
}
