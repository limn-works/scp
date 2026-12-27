//! The leaf maps of a group, stored beside the epoch secrets they belong to.
//!
//! Sources: `09-security-model.md` §9.7.1, "The leaf map", "Writing it",
//! "Closing" and "Lifetime"; `23-sync-and-offline-strategy.md` §23.11.
//!
//! Each epoch's [`LeafMap`] is an entry of the group's own
//! [`InMemoryMlsStorage`](crate::InMemoryMlsStorage), under the key
//! `b"SCP-LEAF-MAP\x00" ‖ BE32(len(group_id)) ‖ group_id ‖ BE64(epoch)`,
//! which shares no prefix with openmls's storage labels. The group's
//! snapshot ([`ScpMlsGroup::serialize_state`]) and the native runtime's MLS
//! crypto snapshot both carry every storage entry, so a map and its
//! epoch's message secrets persist as one value, and §23.11 step 1 writes
//! them in one transaction.
//!
//! A merge writes the new epoch's map, closes the leaves the Commit made
//! stale or contested in every earlier retained epoch, and drops each map
//! whose epoch openmls's `MessageSecretsStore` no longer retains, all in
//! the copy of the group the Commit merges into. The copy replaces the
//! group only when every step succeeded, so a failure leaves the group,
//! its secrets and its maps as they were.

use scp_protocol::context::tree_key::{LeafMap, LeafMapDecodeError, LeafMaps};

use crate::error::MlsError;
use crate::group::{SCP_MAX_PAST_EPOCHS, ScpMlsGroup};
use openmls::prelude::StagedCommit;
use openmls_traits::OpenMlsProvider;

/// The storage label of a leaf map entry.
const LABEL: &[u8] = b"SCP-LEAF-MAP\x00";

/// Why a leaf map could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum LeafMapError {
    /// A stored map does not decode.
    #[error("stored leaf map does not decode: {0}")]
    Decode(#[from] LeafMapDecodeError),
    /// The group's storage refused the read or the write, a stored key is
    /// malformed, or the epoch already has a map.
    #[error("leaf map storage: {0}")]
    Storage(String),
    /// The group operation the map rides failed: the snapshot, the restore
    /// of the working copy, or the merge itself.
    #[error("leaf map group operation: {0}")]
    Group(Box<MlsError>),
}

impl From<MlsError> for LeafMapError {
    fn from(error: MlsError) -> Self {
        Self::Group(Box::new(error))
    }
}

/// The map a merged Commit F writes for the epoch it starts, and the leaf
/// indices F made stale or contested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeafMapUpdate {
    /// The new epoch's map.
    pub map: LeafMap,
    /// The leaves whose entries F closes in every earlier retained epoch.
    pub closing: Vec<u32>,
}

/// The storage key prefix of `group_id`'s maps.
fn prefix(group_id: &[u8]) -> Result<Vec<u8>, LeafMapError> {
    let len = u32::try_from(group_id.len())
        .map_err(|_| LeafMapError::Storage("group id longer than 2^32 bytes".to_owned()))?;
    let mut key = Vec::with_capacity(LABEL.len() + 4 + group_id.len() + 8);
    key.extend_from_slice(LABEL);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(group_id);
    Ok(key)
}

/// Reads every leaf map `group` holds.
///
/// # Errors
///
/// [`LeafMapError::Group`] for a destroyed group, [`LeafMapError::Storage`]
/// for a poisoned storage lock or a malformed key, and
/// [`LeafMapError::Decode`] for a stored map that does not decode.
pub fn read_leaf_maps(group: &ScpMlsGroup) -> Result<LeafMaps, LeafMapError> {
    let prefix = prefix(group.group_id()?)?;
    let mut maps = LeafMaps::default();
    for (key, value) in group
        .provider()
        .storage()
        .values()
        .read()
        .map_err(|e| LeafMapError::Storage(format!("storage lock poisoned: {e}")))?
        .iter()
    {
        let Some(epoch) = key.strip_prefix(prefix.as_slice()) else {
            continue;
        };
        let epoch: [u8; 8] = epoch
            .try_into()
            .map_err(|_| LeafMapError::Storage(format!("leaf map key of {} bytes", key.len())))?;
        maps.install(u64::from_be_bytes(epoch), LeafMap::from_bytes(value)?)
            .map_err(|e| LeafMapError::Storage(e.to_string()))?;
    }
    Ok(maps)
}

/// Replaces every leaf map `group` holds with `maps`.
fn write_leaf_maps(group: &ScpMlsGroup, maps: &LeafMaps) -> Result<(), LeafMapError> {
    let prefix = prefix(group.group_id()?)?;
    let entries: Vec<(Vec<u8>, Vec<u8>)> = maps
        .iter()
        .map(|(epoch, map)| {
            let mut key = prefix.clone();
            key.extend_from_slice(&epoch.to_be_bytes());
            (key, map.to_bytes())
        })
        .collect();
    let mut values = group
        .provider()
        .storage()
        .values()
        .write()
        .map_err(|e| LeafMapError::Storage(format!("storage lock poisoned: {e}")))?;
    values.retain(|key, _| !key.starts_with(&prefix));
    values.extend(entries);
    drop(values);
    Ok(())
}

/// Writes `map` as the map of `group`'s current epoch, the epoch an
/// installer installs (§9.7.1, "Writing it").
///
/// # Errors
///
/// The errors of [`read_leaf_maps`], and [`LeafMapError::Storage`] when the
/// epoch already has a map; nothing is then written.
pub fn install_leaf_map(group: &mut ScpMlsGroup, map: LeafMap) -> Result<(), LeafMapError> {
    let mut maps = read_leaf_maps(group)?;
    maps.install(group.epoch()?, map)
        .map_err(|e| LeafMapError::Storage(e.to_string()))?;
    write_leaf_maps(group, &maps)
}

/// Merges another member's `staged` Commit and writes `update` in the same
/// transaction (§9.7.1, "Writing it" and "Closing").
///
/// The transaction runs on a working copy of the group: one
/// [`ScpMlsGroup::serialize_state`] and one
/// [`ScpMlsGroup::deserialize_state`] of the whole group state per merge.
/// The copy replaces `*group` only after the merge, the map write, the
/// closing marks and the prune all succeeded.
///
/// # Errors
///
/// [`LeafMapError::Group`] when the snapshot, the restore or the merge
/// fails; [`LeafMapError::Storage`] when the new epoch already has a map;
/// the errors of [`read_leaf_maps`]. `*group` is then unchanged.
pub fn merge_staged_with_leaf_map(
    group: &mut ScpMlsGroup,
    staged: StagedCommit,
    update: LeafMapUpdate,
) -> Result<(), LeafMapError> {
    merge_with_leaf_map_inner(
        group,
        |copy| crate::leaf_signer::merge_staged(copy, staged),
        update,
        |_| Ok(()),
    )
}

/// Merges the group's own pending Commit and writes `update` in the same
/// transaction, as [`merge_staged_with_leaf_map`] does.
///
/// # Errors
///
/// As [`merge_staged_with_leaf_map`]; `*group` is then unchanged.
pub fn merge_own_pending_with_leaf_map(
    group: &mut ScpMlsGroup,
    update: LeafMapUpdate,
) -> Result<(), LeafMapError> {
    merge_with_leaf_map_inner(group, crate::leaf_signer::merge_own_pending, update, |_| {
        Ok(())
    })
}

/// The transaction of both merges. `between` runs after the merge and
/// before the map write; a test injects a failure there.
fn merge_with_leaf_map_inner(
    group: &mut ScpMlsGroup,
    merge: impl FnOnce(&mut ScpMlsGroup) -> Result<(), MlsError>,
    update: LeafMapUpdate,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), LeafMapError> {
    let mut copy = ScpMlsGroup::deserialize_state(&group.serialize_state()?)?;
    let mut maps = read_leaf_maps(&copy)?;
    merge(&mut copy)?;
    between(&copy)?;
    let epoch = copy.epoch()?;
    maps.merge(epoch, update.map, &update.closing)
        .map_err(|e| LeafMapError::Storage(e.to_string()))?;
    // openmls keeps the secrets of `SCP_MAX_PAST_EPOCHS` past epochs.
    maps.prune(epoch.saturating_sub(SCP_MAX_PAST_EPOCHS as u64));
    write_leaf_maps(&copy, &maps)?;
    *group = copy;
    Ok(())
}

#[cfg(test)]
mod tests;
