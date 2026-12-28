//! A committer's own Commit, kept staged and unmerged until its chain
//! position (`07-trust-validation-and-capabilities.md` §7.3.1.1 "Commit
//! order", "The committer"; ADR-071 decision 7).
//!
//! "A committer keeps its own Commit staged after it submits it, and merges
//! it only at the chain position its receipt names". [`stage_commit`] builds
//! the Commit from a [`CommitIntent`], admits it as [`super::add_member`] and
//! [`super::remove_member`] do, and leaves it pending in openmls. The pending
//! Commit lives in the group's provider storage, so a snapshot
//! ([`ScpMlsGroup::serialize_state`]) carries it across a restart.
//!
//! The Commit then ends in one of three ways:
//! - its receipt names a chain position and the committer reaches it:
//!   [`merge_staged_commit`] merges it;
//! - another member's Commit for its epoch reaches the chain first: the
//!   committer merges that Commit
//!   ([`crate::governance_leaf_block::receive_commit`], then
//!   [`StagedGovernanceCommit::merge`](crate::governance_leaf_block::StagedGovernanceCommit::merge)),
//!   and openmls discards the staged Commit unmerged in that merge;
//! - its running context refuses it: [`rebuild_refused_commit`] discards it,
//!   leaving the group as it was, re-checks governance at the group's head
//!   through [`CommitGovernance`], and stages a Commit rebuilt from the same
//!   intent ("When its running context refuses the Commit, the committer
//!   discards it and rebuilds it from its intent after re-checking
//!   governance at its new head").
//!
//! Which Commit merges at each epoch is the member client's chain reading
//! (SCP-351); this module holds the committer's side only.

use openmls::prelude::{KeyPackageIn, LeafNodeIndex};
use scp_clock::Clock;

use super::{OwnCommitEnd, ScpMlsGroup, add_member_with_aad, remove_member_with_end};
use crate::admission::MemberLeaves;
use crate::error::MlsError;
use crate::governance_leaf_block::{GovernanceLeafBlockInput, seal_block};

/// What a committer asks its Commit to do: the input it rebuilds a refused
/// Commit from.
#[derive(Debug, Clone)]
pub enum CommitIntent {
    /// Add the member whose `KeyPackage` this is.
    AddMember {
        /// The member's pre-published `KeyPackage`.
        key_package: Box<KeyPackageIn>,
    },
    /// Remove the leaf at this index.
    RemoveMember {
        /// The leaf to remove. A leaf keeps its index across other
        /// members' Commits until a Commit removes it.
        leaf_index: LeafNodeIndex,
    },
}

/// The committer's governance check of an intent at its group's head
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1 "The committer").
pub trait CommitGovernance {
    /// Checks `intent` against governance at `group`'s current head and
    /// returns the governance leaf block body the Commit carries
    /// ([`GovernanceLeafBlockInput::body`]).
    ///
    /// # Errors
    ///
    /// The implementation's refusal when governance at the head no longer
    /// admits `intent`; the committer then stages nothing.
    fn authorize(&self, group: &ScpMlsGroup, intent: &CommitIntent) -> Result<Vec<u8>, MlsError>;
}

/// A Commit this member built, admitted and left staged.
#[derive(Debug)]
pub struct StagedOwnCommit {
    /// The epoch the Commit names: the group's epoch when it was staged.
    pub epoch: u64,
    /// The intent the Commit was built from.
    pub intent: CommitIntent,
    /// The serialized Commit, the submission's `mls`.
    pub commit_bytes: Vec<u8>,
    /// The serialized Welcome of an Add.
    pub welcome_bytes: Option<Vec<u8>>,
    /// The serialized `GroupInfo`, when openmls made one.
    pub group_info_bytes: Option<Vec<u8>>,
    /// The tree's leaves once the Commit merges.
    pub members: MemberLeaves,
}

/// Builds the Commit `intent` asks for at the group's head, admits it, and
/// keeps it staged and unmerged.
///
/// `governance` checks `intent` at the head first and returns the block body
/// the Commit carries under `context_id`.
///
/// # Errors
///
/// - [`MlsError::GroupDestroyed`];
/// - [`MlsError::CommitAlreadyPending`] when the group already holds a
///   staged Commit, before `governance` runs;
/// - the refusal `governance` returns;
/// - every error [`super::add_member`] or [`super::remove_member`] returns
///   before its merge, after which the group holds no staged Commit and
///   stays in its epoch.
pub fn stage_commit(
    group: &mut ScpMlsGroup,
    context_id: &str,
    intent: CommitIntent,
    governance: &dyn CommitGovernance,
    clock: &dyn Clock,
) -> Result<StagedOwnCommit, MlsError> {
    if group.inner()?.pending_commit().is_some() {
        return Err(MlsError::CommitAlreadyPending);
    }
    let epoch = group.epoch()?;
    let body = governance.authorize(group, &intent)?;
    let block = GovernanceLeafBlockInput {
        context_id,
        body: &body,
    };
    match &intent {
        CommitIntent::AddMember { key_package } => {
            let added = add_member_with_aad(
                group,
                (**key_package).clone(),
                clock,
                OwnCommitEnd::Stage,
                |g| seal_block(g, &block),
            )?;
            Ok(StagedOwnCommit {
                epoch,
                commit_bytes: added.commit_bytes,
                welcome_bytes: Some(added.welcome_bytes),
                group_info_bytes: added.group_info_bytes,
                members: added.members,
                intent,
            })
        }
        CommitIntent::RemoveMember { leaf_index } => {
            let removed =
                remove_member_with_end(group, *leaf_index, &block, clock, OwnCommitEnd::Stage)?;
            Ok(StagedOwnCommit {
                epoch,
                commit_bytes: removed.commit_bytes,
                welcome_bytes: None,
                group_info_bytes: removed.group_info_bytes,
                members: removed.members,
                intent,
            })
        }
    }
}

/// The epoch the group's staged Commit names, or `None` when it holds none.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`].
pub fn staged_commit_epoch(group: &ScpMlsGroup) -> Result<Option<u64>, MlsError> {
    let g = group.inner()?;
    Ok(g.pending_commit().map(|_| g.epoch().as_u64()))
}

/// Merges the group's staged Commit, at the chain position its receipt
/// names. The group moves to the next epoch.
///
/// # Errors
///
/// [`MlsError::NoStagedCommit`] when the group holds none;
/// [`MlsError::InvalidSigner`] when the Commit's `UpdatePath` leaf carries a
/// key the group holds no key pair for; and
/// [`MlsError::MergePendingCommitFailed`] when openmls cannot merge.
pub fn merge_staged_commit(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    if staged_commit_epoch(group)?.is_none() {
        return Err(MlsError::NoStagedCommit);
    }
    crate::leaf_signer::merge_own_pending(group)
}

/// Discards the group's staged Commit unmerged. The group stays in its
/// epoch with its tree and secrets unchanged.
///
/// # Errors
///
/// [`MlsError::NoStagedCommit`] when the group holds none, and
/// [`MlsError::StorageError`] when openmls cannot clear it.
pub fn discard_staged_commit(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    if staged_commit_epoch(group)?.is_none() {
        return Err(MlsError::NoStagedCommit);
    }
    crate::leaf_signer::clear_own_pending(group)
        .map_err(|e| MlsError::StorageError(format!("discarding the staged commit: {e}")))
}

/// Answers the running context's refusal of `refused`: discards it, then
/// stages a Commit rebuilt from its intent after `governance` re-checks the
/// intent at the group's head.
///
/// The group may already have left `refused.epoch` through another member's
/// Commit, which discarded `refused` in its merge; the rebuild then runs at
/// that new head.
///
/// # Errors
///
/// - [`MlsError::StagedCommitMismatch`] when the group holds a staged Commit
///   for an epoch other than `refused.epoch`, which this call leaves staged;
/// - the errors of [`discard_staged_commit`] and of [`stage_commit`]. When
///   `governance` refuses at the new head, the group holds no staged Commit.
pub fn rebuild_refused_commit(
    group: &mut ScpMlsGroup,
    context_id: &str,
    refused: StagedOwnCommit,
    governance: &dyn CommitGovernance,
    clock: &dyn Clock,
) -> Result<StagedOwnCommit, MlsError> {
    match staged_commit_epoch(group)? {
        Some(epoch) if epoch == refused.epoch => discard_staged_commit(group)?,
        Some(epoch) => {
            return Err(MlsError::StagedCommitMismatch {
                staged_epoch: refused.epoch,
                group_epoch: epoch,
            });
        }
        None => {}
    }
    stage_commit(group, context_id, refused.intent, governance, clock)
}

#[cfg(test)]
mod tests;
