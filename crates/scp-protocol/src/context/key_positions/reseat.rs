//! One re-seat per recovery (`09-security-model.md` §9.7.1, "One re-seat
//! per recovery"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 2:
//! "its leaf count and its one re-seat per recovery included").
//!
//! "Let R be the latest `RootRecovery` on X's head chain at the position
//! after the Commit's advances. Every member rejects a Commit after which
//! both of these hold: X holds a leaf cut off by R; X holds no leaf attested
//! under a key installed at or above R; unless X held no leaf attested at or
//! above R before the Commit either." The rule reads the tree before and
//! after the Commit, with each leaf's index and attested key, and the
//! merged positions.

use std::collections::BTreeSet;

use super::standing::AttestedKey;
use super::{MergedPositions, Reseat, ReseatError};

/// One leaf of a tree, as [`check_reseat_per_recovery`] reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlacedLeaf<'a> {
    /// The leaf's index in its tree.
    pub leaf_index: u32,
    /// The leaf's attested key and the identity its attestation binds.
    pub key: AttestedKey<'a>,
}

/// Checks one re-seat per recovery for every identity that holds a leaf.
///
/// `leaves_at_e` and `created_leaves` are every member leaf of the tree at
/// `E` and of the tree the Commit creates, each with its index.
///
/// The rule applies to an identity whose merged position is Linear, keeps
/// its head chain, and holds a `RootRecovery` on it; an identity with no
/// such R has no leaf a recovery cut off, and a Contested position is not
/// judged (§9.7.1: no leaf of X is current there, and no re-seat reads a
/// Contested position's `recovered_at`). The leaf at `reseat`'s
/// `leaf_index` counts as cut off while `open` is true: under the `reseat`
/// before the Commit's transitions for `leaves_at_e`, and under the
/// `reseat` after them for `created_leaves`.
///
/// The positions at `E` are not merged positions, so they do not compile in
/// `merged`'s place:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::key_positions::{
///     check_reseat_per_recovery, KeyPositions, PlacedLeaf, ReseatError,
/// };
/// fn judge(at_e: &KeyPositions, leaves: &[PlacedLeaf<'_>]) -> Result<(), ReseatError> {
///     check_reseat_per_recovery(leaves, leaves, at_e)
/// }
/// ```
///
/// # Errors
///
/// [`ReseatError::LastPostRecoveryLeafRemoved`] naming the first identity,
/// in identifier order, after which the Commit leaves only leaves R cut off.
pub fn check_reseat_per_recovery(
    leaves_at_e: &[PlacedLeaf<'_>],
    created_leaves: &[PlacedLeaf<'_>],
    merged: &MergedPositions,
) -> Result<(), ReseatError> {
    let identities: BTreeSet<_> = leaves_at_e
        .iter()
        .chain(created_leaves)
        .map(|leaf| *leaf.key.identifier)
        .collect();
    for identifier in identities {
        let after_reseat = merged
            .positions
            .position(&identifier)
            .and_then(super::KeyPosition::reseat);
        // Each leaf of the identity: `Some(true)` when its key was installed
        // at or above R and it is not the open re-seated leaf, `Some(false)`
        // when R cut it off or it is that leaf, and `None` when the
        // identity's position names no R.
        let classes = |leaves: &[PlacedLeaf<'_>], reseat: Option<Reseat>| -> Vec<Option<bool>> {
            let open = reseat.and_then(|reseat| reseat.open_leaf_index());
            leaves
                .iter()
                .filter(|leaf| *leaf.key.identifier == identifier)
                .map(|leaf| {
                    merged
                        .positions
                        .installed_at_or_above_recovery(leaf.key)
                        .map(|above| above && open != Some(leaf.leaf_index))
                })
                .collect()
        };
        let after = classes(created_leaves, after_reseat);
        let holds_cut_off = after.contains(&Some(false));
        let holds_post_recovery = after.contains(&Some(true));
        let held_post_recovery =
            classes(leaves_at_e, merged.reseat_before(&identifier)).contains(&Some(true));
        if holds_cut_off && !holds_post_recovery && held_post_recovery {
            return Err(ReseatError::LastPostRecoveryLeafRemoved { identifier });
        }
    }
    Ok(())
}
