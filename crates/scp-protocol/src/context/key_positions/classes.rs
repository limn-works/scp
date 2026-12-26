//! The key-position Commit class (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 1.6, "With key-history advances"): "A Commit with no
//! proposal that carries a `KeyHistoryAdvance` proposal is a key-position
//! Commit. … It carries no vote record, no reset-request record, no Add or
//! Remove proposal, and no leaf other than `KeyPositionRecorded`; otherwise
//! the receiver rejects it. … No other class carries a
//! `KeyHistoryAdvance`."
//!
//! [`check_key_position_class`] reads a decoded Commit's block and proposal
//! counts, and [`super::KeyPositions::apply_commit`] runs it before any
//! advance. A Commit that carries an advance is of another class when its
//! block already makes it one: an empty block, or a reset-request record (a
//! reset re-add without a proposal). Every other Commit that carries an
//! advance is a key-position Commit, and the first item step 1.6 forbids it
//! is named. The leaf rule reads the Commit's leaves, so
//! [`super::AppliedKeyPositions::merge`] checks it.

use crate::context::governance::wire::GovernanceBody;

/// The number of `GroupContextExtensions` proposals every Commit carries.
///
/// It is the one proposal `05-contexts.md` §5.13.3 rule 11 derives
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.1). The class
/// check, the own-device check and the authority check read this one
/// constant.
pub const GROUP_CONTEXT_EXTENSIONS_PER_COMMIT: usize = 1;

/// What a decoded Commit carries besides its advances and leaves, as the
/// class check reads it.
#[derive(Debug, Clone, Copy)]
pub struct CommitContents<'a> {
    /// The governance block's body, or `None` for the empty block.
    pub body: Option<&'a GovernanceBody>,
    /// The number of Add proposals.
    pub adds: usize,
    /// The number of Remove proposals.
    pub removes: usize,
    /// The number of `GroupContextExtensions` proposals.
    pub group_context_extensions: usize,
}

/// An item a key-position Commit carries that step 1.6 forbids it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Forbidden {
    /// A block proposal record. Vote records ride only beside one, so this
    /// also names a Commit that carries votes.
    Proposal,
    /// An Add proposal.
    Add,
    /// A Remove proposal.
    Remove,
    /// A number of `GroupContextExtensions` proposals other than the one step
    /// 1.1 derives.
    GroupContextExtensions {
        /// The number the Commit carries.
        count: usize,
    },
}

/// Why a Commit that carries a `KeyHistoryAdvance` is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CommitClassError {
    /// The Commit is of a class other than key-position, and "No other class
    /// carries a `KeyHistoryAdvance`".
    #[error("a Commit of another class carries a KeyHistoryAdvance")]
    AdvanceOutsideKeyPositionCommit,
    /// The key-position Commit carries an item step 1.6 forbids it.
    #[error("a key-position Commit carries {0:?}")]
    ForbiddenInKeyPositionCommit(Forbidden),
}

/// Checks the key-position Commit class of a Commit that carries `advances`
/// `KeyHistoryAdvance` bodies beside `contents`. A Commit with no advance
/// passes: its own class's checks are not this function's.
///
/// # Errors
///
/// [`CommitClassError::AdvanceOutsideKeyPositionCommit`] when the block
/// makes the Commit another class, and
/// [`CommitClassError::ForbiddenInKeyPositionCommit`] naming the first
/// forbidden item, in the order proposal, Add, Remove,
/// `GroupContextExtensions`.
pub(super) fn check_key_position_class(
    contents: &CommitContents<'_>,
    advances: usize,
) -> Result<(), CommitClassError> {
    if advances == 0 {
        return Ok(());
    }
    let forbidden = match contents.body {
        None => return Err(CommitClassError::AdvanceOutsideKeyPositionCommit),
        Some(GovernanceBody::NoProposal { reset_requests, .. }) if !reset_requests.is_empty() => {
            return Err(CommitClassError::AdvanceOutsideKeyPositionCommit);
        }
        Some(GovernanceBody::Proposal { .. }) => Some(Forbidden::Proposal),
        Some(GovernanceBody::NoProposal { .. }) => {
            if contents.adds > 0 {
                Some(Forbidden::Add)
            } else if contents.removes > 0 {
                Some(Forbidden::Remove)
            } else if contents.group_context_extensions == GROUP_CONTEXT_EXTENSIONS_PER_COMMIT {
                None
            } else {
                Some(Forbidden::GroupContextExtensions {
                    count: contents.group_context_extensions,
                })
            }
        }
    };
    forbidden.map_or(Ok(()), |item| {
        Err(CommitClassError::ForbiddenInKeyPositionCommit(item))
    })
}
