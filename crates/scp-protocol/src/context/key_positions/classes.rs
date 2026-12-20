//! The key-position Commit class (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 1.6, "With key-history advances"): "A Commit with no
//! proposal that carries a `KeyHistoryAdvance` proposal is a key-position
//! Commit. … It carries no vote record, no reset-request record, no Add or
//! Remove proposal, and no leaf other than `KeyPositionRecorded`; otherwise
//! the receiver rejects it. … No other class carries a
//! `KeyHistoryAdvance`."
//!
//! [`check_key_position_class`] is a pure check over a decoded Commit's
//! contents. A Commit that carries an advance is of another class when its
//! other contents already make it one: an empty block, a block proposal
//! beside a leaf other than `KeyPositionRecorded` (a recording or executing
//! Commit), a reset-request record (a reset re-add without a proposal), or a
//! leaf that names another class (`Checkpoint`, `TokenRevoked`, an outlet
//! leaf, `ContextExpired`, `ConsequenceEnforced`, `MemberJoined`,
//! `MemberLeft` or `MemberReset`). Every other Commit that carries an advance
//! is a key-position Commit, and each item step 1.6 forbids it is named.

use scp_event_log::EventType;

use crate::context::governance::wire::GovernanceBody;

/// What a decoded Commit carries, as the class check reads it.
#[derive(Debug, Clone, Copy)]
pub struct CommitContents<'a> {
    /// The governance block's body, or `None` for the empty block.
    pub body: Option<&'a GovernanceBody>,
    /// The number of `KeyHistoryAdvance` (`0xF000`) proposals.
    pub advances: usize,
    /// The number of Add proposals.
    pub adds: usize,
    /// The number of Remove proposals.
    pub removes: usize,
    /// The number of `GroupContextExtensions` proposals.
    pub group_context_extensions: usize,
    /// The type of each leaf of the block, in block order.
    pub leaf_types: &'a [EventType],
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
    /// A leaf other than `KeyPositionRecorded`.
    Leaf(EventType),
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

/// Checks the key-position Commit class of `contents`. A Commit with no
/// advance passes: its own class's checks are not this function's.
///
/// # Errors
///
/// [`CommitClassError::AdvanceOutsideKeyPositionCommit`] when the Commit's
/// other contents make it another class, and
/// [`CommitClassError::ForbiddenInKeyPositionCommit`] naming the first
/// forbidden item of a key-position Commit, in the order proposal, Add,
/// Remove, leaf, `GroupContextExtensions`.
pub fn check_key_position_class(contents: &CommitContents<'_>) -> Result<(), CommitClassError> {
    if contents.advances == 0 {
        return Ok(());
    }
    let Some(body) = contents.body else {
        return Err(CommitClassError::AdvanceOutsideKeyPositionCommit);
    };
    let foreign_leaf = contents
        .leaf_types
        .iter()
        .find(|&&leaf_type| leaf_type != EventType::KeyPositionRecorded)
        .copied();
    let other_class = match body {
        GovernanceBody::Proposal { .. } => foreign_leaf.is_some(),
        GovernanceBody::NoProposal { reset_requests, .. } => !reset_requests.is_empty(),
    } || contents.leaf_types.iter().copied().any(names_another_class);
    if other_class {
        return Err(CommitClassError::AdvanceOutsideKeyPositionCommit);
    }
    let forbidden = if matches!(body, GovernanceBody::Proposal { .. }) {
        Some(Forbidden::Proposal)
    } else if contents.adds > 0 {
        Some(Forbidden::Add)
    } else if contents.removes > 0 {
        Some(Forbidden::Remove)
    } else if let Some(leaf_type) = foreign_leaf {
        Some(Forbidden::Leaf(leaf_type))
    } else if contents.group_context_extensions == 1 {
        None
    } else {
        Some(Forbidden::GroupContextExtensions {
            count: contents.group_context_extensions,
        })
    };
    forbidden.map_or(Ok(()), |item| {
        Err(CommitClassError::ForbiddenInKeyPositionCommit(item))
    })
}

/// Whether a leaf of `leaf_type` makes its Commit a class other than
/// key-position under step 1.6: the class leaf of "With a checkpoint",
/// "With a revocation", "With an outlet change", "With a TTL close" and
/// "With a consequence", or a membership leaf, which only "With a
/// proposal", "With the founding Adds" and "Without a proposal" derive.
const fn names_another_class(leaf_type: EventType) -> bool {
    matches!(
        leaf_type,
        EventType::Checkpoint
            | EventType::TokenRevoked
            | EventType::OutletRegistered
            | EventType::OutletUpdated
            | EventType::OutletRemoved
            | EventType::ContextExpired
            | EventType::ConsequenceEnforced
            | EventType::MemberJoined
            | EventType::MemberLeft
            | EventType::MemberReset
    )
}
