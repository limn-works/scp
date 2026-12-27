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
//! A merge builds the new epoch's map from the merged tree's `0xFF03`
//! attestations, closes the entries the Commit made stale or contested in
//! every earlier retained epoch, and drops each map
//! whose epoch openmls's `MessageSecretsStore` no longer retains, all in
//! the copy of the group the Commit merges into. The copy replaces the
//! group only when every step succeeded, so a failure leaves the group,
//! its secrets and its maps as they were.

use std::collections::BTreeMap;

use openmls::prelude::{LeafNodeIndex, StagedCommit};
use openmls_traits::OpenMlsProvider;
use scp_protocol::context::key_positions::{AttestedKey, LeafRole, LeafStanding};
use scp_protocol::context::tree_key::{
    EpochAlreadyMapped, LeafMap, LeafMapDecodeError, LeafMapEntry, LeafMaps,
};

use crate::error::MlsError;
use crate::group::{SCP_MAX_PAST_EPOCHS, ScpMlsGroup};
use crate::leaf_attestation::{LeafAttestation, LeafAttestationDecodeError};

/// The storage label of a leaf map entry.
const LABEL: &[u8] = b"SCP-LEAF-MAP\x00";

/// Why a leaf map could not be built, read or written.
#[derive(Debug, thiserror::Error)]
pub enum LeafMapError {
    /// A stored map does not decode.
    #[error("stored leaf map does not decode: {0}")]
    Decode(#[from] LeafMapDecodeError),
    /// The epoch the map would be written for already has a map.
    #[error(transparent)]
    EpochAlreadyMapped(#[from] EpochAlreadyMapped),
    /// An occupied leaf of the tree the map is built from carries no `0xFF03`
    /// attestation.
    #[error("leaf {leaf_index} carries no 0xFF03 attestation")]
    LeafNotAttested {
        /// The leaf's index.
        leaf_index: u32,
    },
    /// An occupied leaf's `0xFF03` attestation does not decode.
    #[error("leaf {leaf_index}'s 0xFF03 attestation does not decode: {error}")]
    LeafAttestation {
        /// The leaf's index.
        leaf_index: u32,
        /// Why the attestation does not decode.
        error: LeafAttestationDecodeError,
    },
    /// An occupied leaf's attested `active_key` is not under ECDSA P-256 with
    /// SHA-256, the only algorithm a leaf-map entry holds.
    #[error("leaf {leaf_index}'s attested active_key is not a P-256 key")]
    LeafKeyNotP256 {
        /// The leaf's index.
        leaf_index: u32,
    },
    /// The group's storage refused the read or the write, or a stored key is
    /// malformed.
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

/// Why [`merge_staged_with_leaf_map`] did not merge, and whether the caller
/// still holds the Commit.
#[derive(thiserror::Error)]
pub enum StagedMergeError {
    /// The merge was refused before the Commit was consumed: the snapshot or
    /// the restore of the working copy failed, the stored maps did not
    /// read, or the Commit's epoch already has a map. The group is
    /// unchanged, and `staged` is the caller's Commit, which a later call
    /// can merge.
    #[error("leaf map merge refused before the commit was consumed: {error}")]
    Unmerged {
        /// Why the merge was refused.
        #[source]
        error: LeafMapError,
        /// The caller's staged Commit, unconsumed.
        staged: Box<StagedCommit>,
    },
    /// A step after the Commit was consumed failed. The group is unchanged
    /// and the Commit is lost to it (see [`merge_staged_with_leaf_map`]).
    #[error("leaf map merge failed after the commit was consumed: {0}")]
    Consumed(#[source] LeafMapError),
}

impl StagedMergeError {
    /// The error, without the staged Commit.
    #[must_use]
    pub fn into_error(self) -> LeafMapError {
        match self {
            Self::Unmerged { error, .. } | Self::Consumed(error) => error,
        }
    }
}

/// Prints the error and whether a Commit is held, never the Commit, whose
/// state holds the new epoch's secrets.
impl std::fmt::Debug for StagedMergeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unmerged { error, .. } => f
                .debug_struct("Unmerged")
                .field("error", error)
                .finish_non_exhaustive(),
            Self::Consumed(error) => f.debug_tuple("Consumed").field(error).finish(),
        }
    }
}

impl From<StagedMergeError> for MlsError {
    fn from(error: StagedMergeError) -> Self {
        Self::LeafMap(error.into_error())
    }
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
/// [`LeafMapError::Decode`] for a stored map that does not decode. A group
/// [`ScpMlsGroup::from_parts`] loaded holds no map that fails to read.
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
        maps.install(u64::from_be_bytes(epoch), LeafMap::from_bytes(value)?)?;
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

/// The map of `group`'s current tree: for each occupied leaf, the entry
/// its `0xFF03` attestation binds, at the standing `standing` gives that
/// attested key (§9.7.1, "The leaf map": "The identifier and `active_key`
/// come from that leaf's `0xFF03` attestation").
///
/// The context leaf, whose attestation names `#host`, gets no entry, so
/// the tree-key arm rejects every signature from it (§9.7.1, "The leaf
/// map"). The decision reads the decoded attestation's role, never
/// `standing`.
fn tree_map(
    group: &ScpMlsGroup,
    standing: &impl Fn(AttestedKey<'_>) -> LeafStanding,
) -> Result<LeafMap, LeafMapError> {
    let inner = group.inner()?;
    let mut entries = BTreeMap::new();
    for member in inner.members() {
        let leaf_index = member.index.u32();
        let leaf = inner
            .public_group()
            .leaf(LeafNodeIndex::new(leaf_index))
            .ok_or(LeafMapError::LeafNotAttested { leaf_index })?;
        let attestation = LeafAttestation::extract(leaf.extensions())
            .map_err(|error| LeafMapError::LeafAttestation { leaf_index, error })?
            .ok_or(LeafMapError::LeafNotAttested { leaf_index })?;
        if attestation.role == LeafRole::Host {
            continue;
        }
        let entry = LeafMapEntry::from_attested(attestation.attested_key(), standing)
            .ok_or(LeafMapError::LeafKeyNotP256 { leaf_index })?;
        entries.insert(leaf_index, entry);
    }
    Ok(LeafMap::new(entries))
}

/// Writes the map of `group`'s current tree as the map of its current
/// epoch, the epoch an installer installs (§9.7.1, "Writing it").
///
/// Each occupied leaf gets the entry its `0xFF03` attestation binds, at the
/// standing `standing` gives that attested key under the epoch's recorded
/// key positions. The caller supplies only the standing, which the tree
/// does not hold.
///
/// # Errors
///
/// The errors of [`read_leaf_maps`];
/// [`LeafMapError::EpochAlreadyMapped`] when the epoch already has a map;
/// [`LeafMapError::LeafNotAttested`], [`LeafMapError::LeafAttestation`] or
/// [`LeafMapError::LeafKeyNotP256`] for an occupied leaf whose attestation
/// is absent, undecodable or not under P-256. Nothing is then written.
pub fn install_leaf_map(
    group: &mut ScpMlsGroup,
    standing: impl Fn(AttestedKey<'_>) -> LeafStanding,
) -> Result<(), LeafMapError> {
    let mut maps = read_leaf_maps(group)?;
    maps.install(group.epoch()?, tree_map(group, &standing)?)?;
    write_leaf_maps(group, &maps)
}

/// Merges another member's `staged` Commit F and writes F's leaf map in the
/// same transaction (§9.7.1, "Writing it" and "Closing").
///
/// The new epoch's map is built from F's merged tree: each occupied leaf
/// gets the entry its `0xFF03` attestation binds, at the standing
/// `standing` gives that attested key at F's merged key positions. In each
/// earlier retained epoch, every entry whose attested key `standing` makes
/// stale or contested is closed. The caller supplies only the standing,
/// which the tree does not hold.
///
/// The transaction runs on a working copy of the group: one
/// [`ScpMlsGroup::serialize_state`] and one
/// [`ScpMlsGroup::deserialize_state`] of the whole group state per merge.
/// The copy replaces `*group` only after the merge, the map write, the
/// closing marks and the prune all succeeded; on every error `*group` is
/// unchanged.
///
/// # Errors
///
/// [`StagedMergeError::Unmerged`], which returns `staged` to the caller,
/// when a step that runs before F is consumed fails:
/// [`LeafMapError::Group`] for a destroyed group or a failed snapshot or
/// restore (a stored map that does not read fails the restore); the errors
/// of [`read_leaf_maps`]; [`LeafMapError::EpochAlreadyMapped`] when F's
/// epoch already has a map.
///
/// [`StagedMergeError::Consumed`] when a step after F is consumed fails. F
/// is then lost to this group: openmls does not stage the same Commit bytes
/// twice, so the member recovers F's epoch through §23.4.1 source 3
/// (`23-sync-and-offline-strategy.md`, Welcome-based fast-forward) or the
/// §23.5 group state reset. No such step fails for a Commit that passed the
/// receiver's leaf checks:
///
/// - the merge (`crate::leaf_signer::merge_staged`) refuses with
///   [`MlsError::InvalidSigner`] only when F carries an own Update proposal
///   whose key pair the group no longer holds, and the group keeps the key
///   pair of every own Update proposal it has queued; openmls's merge fails
///   only when the in-memory storage cannot encode a value openmls built;
/// - `select_signer`, which runs after openmls's merge, refuses with
///   [`MlsError::InvalidSigner`] only when the own leaf's key changed to
///   one the group holds no key pair for. The own leaf's key changes only
///   through an own Update proposal, whose key pair `check_held` confirmed
///   before the merge, and a member F removed has no own leaf and passes;
/// - [`LeafMapError::LeafNotAttested`], [`LeafMapError::LeafAttestation`]
///   and [`LeafMapError::LeafKeyNotP256`] need an occupied leaf whose
///   `0xFF03` is absent, undecodable or not under P-256, which
///   [`crate::leaf_checks::check_leaf_key_state_free`] refuses at every
///   leaf-entry site;
/// - [`LeafMapError::EpochAlreadyMapped`] was checked before F was
///   consumed, against F's epoch;
/// - the write takes the lock of the working copy's own storage, which no
///   other thread holds.
pub fn merge_staged_with_leaf_map(
    group: &mut ScpMlsGroup,
    staged: StagedCommit,
    standing: impl Fn(AttestedKey<'_>) -> LeafStanding,
) -> Result<(), StagedMergeError> {
    merge_staged_inner(group, staged, standing, |_| Ok(()))
}

/// The transaction of [`merge_staged_with_leaf_map`]. `between` runs after
/// the merge and before the map is built; a test injects a failure there.
fn merge_staged_inner(
    group: &mut ScpMlsGroup,
    staged: StagedCommit,
    standing: impl Fn(AttestedKey<'_>) -> LeafStanding,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), StagedMergeError> {
    let (copy, maps) = match prepare(group, staged.epoch().as_u64()) {
        Ok(prepared) => prepared,
        Err(error) => {
            return Err(StagedMergeError::Unmerged {
                error,
                staged: Box::new(staged),
            });
        }
    };
    finish(
        group,
        copy,
        maps,
        |copy| crate::leaf_signer::merge_staged(copy, staged),
        &standing,
        between,
    )
    .map_err(StagedMergeError::Consumed)
}

/// Merges the group's own pending Commit and writes its leaf map in the
/// same transaction, as [`merge_staged_with_leaf_map`] does.
///
/// The pending Commit stays in `*group` on every error, so the call can be
/// repeated.
///
/// # Errors
///
/// The errors [`merge_staged_with_leaf_map`] names, unwrapped, and
/// [`LeafMapError::Group`] with [`MlsError::CommitProcessingFailed`] when the
/// group holds no pending Commit. `*group` is then unchanged.
pub fn merge_own_pending_with_leaf_map(
    group: &mut ScpMlsGroup,
    standing: impl Fn(AttestedKey<'_>) -> LeafStanding,
) -> Result<(), LeafMapError> {
    merge_own_pending_inner(group, standing, |_| Ok(()))
}

/// The transaction of [`merge_own_pending_with_leaf_map`], with the hook
/// [`merge_staged_inner`] has.
fn merge_own_pending_inner(
    group: &mut ScpMlsGroup,
    standing: impl Fn(AttestedKey<'_>) -> LeafStanding,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), LeafMapError> {
    let epoch = group
        .inner()?
        .pending_commit()
        .ok_or_else(|| {
            MlsError::CommitProcessingFailed("the group holds no pending commit".to_owned())
        })?
        .epoch()
        .as_u64();
    let (copy, maps) = prepare(group, epoch)?;
    finish(
        group,
        copy,
        maps,
        crate::leaf_signer::merge_own_pending,
        &standing,
        between,
    )
}

/// The steps before the Commit is consumed: the working copy, its maps, and
/// the refusal of an epoch already mapped.
fn prepare(group: &ScpMlsGroup, new_epoch: u64) -> Result<(ScpMlsGroup, LeafMaps), LeafMapError> {
    if group.signer.is_none() {
        return Err(MlsError::GroupDestroyed.into());
    }
    let copy = ScpMlsGroup::deserialize_state(&group.serialize_state()?)?;
    let maps = read_leaf_maps(&copy)?;
    maps.require_unmapped(new_epoch)?;
    Ok((copy, maps))
}

/// The steps from the merge on: the merge into the copy, the new epoch's
/// map from the merged tree, the closing marks, the prune, the write, and
/// the swap of the copy into `*group`.
fn finish(
    group: &mut ScpMlsGroup,
    mut copy: ScpMlsGroup,
    mut maps: LeafMaps,
    merge: impl FnOnce(&mut ScpMlsGroup) -> Result<(), MlsError>,
    standing: &impl Fn(AttestedKey<'_>) -> LeafStanding,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), LeafMapError> {
    merge(&mut copy)?;
    between(&copy)?;
    let epoch = copy.epoch()?;
    maps.merge(epoch, tree_map(&copy, standing)?, standing)?;
    // openmls keeps the secrets of `SCP_MAX_PAST_EPOCHS` past epochs.
    maps.prune(epoch.saturating_sub(SCP_MAX_PAST_EPOCHS as u64));
    write_leaf_maps(&copy, &maps)?;
    *group = copy;
    Ok(())
}

#[cfg(test)]
mod tests;
