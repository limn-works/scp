//! The own-device Commit (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1 step 1.6, "With own-device changes"; `09-security-model.md`
//! §9.7.1, "Own devices", "The leaf count").
//!
//! A Commit with no proposal whose proposals are, besides the
//! `GroupContextExtensions` proposal step 1.1 derives, Adds and Removes of
//! one member X's leaves alone. Whether a device may be added or revoked is
//! decided in X's key state: the Commit admits only a leaf the leaf-key rule
//! accepts and removes only a leaf it rejects. It needs no capability and
//! derives nothing.

use super::standing::{AttestedKey, LeafStanding};
use super::{
    EpochTree, GROUP_CONTEXT_EXTENSIONS_PER_COMMIT, MAX_LEAVES_PER_IDENTITY, MergedPositions,
    OwnDeviceError,
};
use crate::context::governance::wire::GovernanceBody;

/// One own-device Commit, as [`check_own_device_commit`] reads it.
#[derive(Debug, Clone, Copy)]
pub struct OwnDeviceCommit<'a> {
    /// The attested key of the committer's epoch-`E` leaf, whose identity
    /// is X.
    pub committer: AttestedKey<'a>,
    /// The attested key of each leaf the Commit's Adds place.
    pub adds: &'a [AttestedKey<'a>],
    /// The attested key of each leaf the Commit's Removes take.
    pub removes: &'a [AttestedKey<'a>],
    /// The governance block's body, or `None` for the empty block.
    pub body: Option<&'a GovernanceBody>,
    /// The number of `GroupContextExtensions` proposals.
    pub group_context_extensions: usize,
    /// The number of `KeyHistoryAdvance` proposals.
    pub advances: usize,
    /// The tree the Commit creates.
    pub created_tree: &'a EpochTree,
}

/// Checks an own-device Commit at epoch `E` against its merged positions.
///
/// `tree_at_e` is `E`'s tree and `merged` the [`MergedPositions`] the
/// Commit's merge returned. An own-device Commit carries no advance, so X's
/// position after it is its position at `E`.
///
/// In order:
/// 1. Its contents: no `KeyHistoryAdvance`, no proposal record, exactly the
///    one `GroupContextExtensions` proposal, the empty block, and at least
///    one Add or Remove.
/// 2. The committer's leaf is current.
/// 3. Each Add places a current leaf of X.
/// 4. Each Remove takes a leaf of X that is not current. The committer's
///    leaf is current, so this refuses its Remove too.
/// 5. X holds at most `MAX_LEAVES_PER_IDENTITY` leaves in the created
///    tree, counted whatever their standing.
///
/// # Errors
///
/// The [`OwnDeviceError`] of the first check that fails.
pub fn check_own_device_commit(
    merged: &MergedPositions,
    tree_at_e: &EpochTree,
    commit: OwnDeviceCommit<'_>,
    epoch_e: u64,
) -> Result<(), OwnDeviceError> {
    if commit.advances > 0 || commit.group_context_extensions != GROUP_CONTEXT_EXTENSIONS_PER_COMMIT
    {
        return Err(OwnDeviceError::CarriesProposalOrAdvance);
    }
    match commit.body {
        None => {}
        Some(GovernanceBody::Proposal { .. }) => {
            return Err(OwnDeviceError::CarriesProposalOrAdvance);
        }
        Some(GovernanceBody::NoProposal { .. }) => return Err(OwnDeviceError::BlockNotEmpty),
    }
    if commit.adds.is_empty() && commit.removes.is_empty() {
        return Err(OwnDeviceError::NoDeviceChange);
    }
    let x = commit.committer.identifier;
    let standing = |key: AttestedKey<'_>| merged.positions.leaf_standing(key, tree_at_e, epoch_e);
    if let Err(standing) = current(standing(commit.committer)) {
        return Err(OwnDeviceError::CommitterNotCurrent(standing));
    }
    for (index, add) in commit.adds.iter().enumerate() {
        if add.identifier != x {
            return Err(OwnDeviceError::AddForOtherIdentity { index });
        }
        if let Err(standing) = current(standing(*add)) {
            return Err(OwnDeviceError::AddNotCurrent { index, standing });
        }
    }
    for (index, remove) in commit.removes.iter().enumerate() {
        if remove.identifier != x {
            return Err(OwnDeviceError::RemoveOfOtherIdentity { index });
        }
        if current(standing(*remove)).is_ok() {
            return Err(OwnDeviceError::RemoveOfCurrentLeaf { index });
        }
    }
    let after = commit.created_tree.leaves_of(x);
    if after > MAX_LEAVES_PER_IDENTITY {
        return Err(OwnDeviceError::TooManyLeaves { after });
    }
    Ok(())
}

/// `Ok` for a current leaf, and the standing otherwise.
const fn current(standing: LeafStanding) -> Result<(), LeafStanding> {
    match standing {
        LeafStanding::Current => Ok(()),
        LeafStanding::Stale(_) | LeafStanding::Contested => Err(standing),
    }
}
