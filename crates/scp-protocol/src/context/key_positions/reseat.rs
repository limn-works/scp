//! One re-seat per recovery (`09-security-model.md` §9.7.1, "One re-seat
//! per recovery"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 2:
//! "its leaf count and its one re-seat per recovery included").
//!
//! "Let R be the latest `RootRecovery` on X's head chain at the position
//! after the Commit's advances. Every member rejects a Commit after which
//! both of these hold: X holds a leaf cut off by R; X holds no leaf attested
//! under a key installed at or above R; unless X held no leaf attested at or
//! above R before the Commit either." The rule reads the tree before and
//! after the Commit, with each leaf's attested key, and the merged
//! positions.

use std::collections::BTreeSet;

use super::standing::AttestedKey;
use super::{MergedPositions, ReseatError};

/// Checks one re-seat per recovery for every identity that holds a leaf in
/// `leaves_at_e` or `created_leaves`: the attested key of every member leaf
/// of the tree at `E` and of the tree the Commit creates.
///
/// The rule applies to an identity whose merged position is Linear, keeps
/// its head chain, and holds a `RootRecovery` on it; an identity with no
/// such R has no leaf a recovery cut off.
///
/// The positions at `E` are not merged positions, so they do not compile in
/// `merged`'s place:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::key_positions::{
///     check_reseat_per_recovery, AttestedKey, KeyPositions, ReseatError,
/// };
/// fn judge(at_e: &KeyPositions, leaves: &[AttestedKey<'_>]) -> Result<(), ReseatError> {
///     check_reseat_per_recovery(leaves, leaves, at_e)
/// }
/// ```
///
/// # Errors
///
/// [`ReseatError::LastPostRecoveryLeafRemoved`] naming the first identity,
/// in identifier order, after which the Commit leaves only leaves R cut off.
pub fn check_reseat_per_recovery(
    leaves_at_e: &[AttestedKey<'_>],
    created_leaves: &[AttestedKey<'_>],
    merged: &MergedPositions,
) -> Result<(), ReseatError> {
    let identities: BTreeSet<_> = leaves_at_e
        .iter()
        .chain(created_leaves)
        .map(|leaf| *leaf.identifier)
        .collect();
    for identifier in identities {
        // Each leaf of the identity: `Some(true)` when its key was installed
        // at or above R, `Some(false)` when R cut it off, and `None` when
        // the identity's position names no R.
        let classes = |leaves: &[AttestedKey<'_>]| -> Vec<Option<bool>> {
            leaves
                .iter()
                .filter(|leaf| *leaf.identifier == identifier)
                .map(|leaf| merged.positions.installed_at_or_above_recovery(*leaf))
                .collect()
        };
        let after = classes(created_leaves);
        let holds_cut_off = after.contains(&Some(false));
        let holds_post_recovery = after.contains(&Some(true));
        let held_post_recovery = classes(leaves_at_e).contains(&Some(true));
        if holds_cut_off && !holds_post_recovery && held_post_recovery {
            return Err(ReseatError::LastPostRecoveryLeafRemoved { identifier });
        }
    }
    Ok(())
}
