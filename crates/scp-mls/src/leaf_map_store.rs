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
//! A merge takes the Commit's merged key positions, refuses them unless
//! their hash is the `key_positions_hash` the Commit's merged group context
//! commits (`05-contexts.md` §5.13.3), builds the new epoch's map from the
//! merged tree's `0xFF03` attestations at each leaf's standing under those
//! positions, closes the entries the Commit made stale or contested in
//! every earlier retained epoch, and drops each map whose epoch openmls's
//! `MessageSecretsStore` no longer retains, all in the copy of the group
//! the Commit merges into. The copy replaces the group only when every step
//! succeeded, so a failure leaves the group, its secrets and its maps as
//! they were.

use std::collections::BTreeMap;

use openmls::prelude::{Extensions, GroupContext, LeafNodeIndex, StagedCommit};
use openmls_traits::OpenMlsProvider;
use scp_did::Identifier;
use scp_protocol::context::key_positions::{
    AttestedKey, EpochTree, KeyPositions, LeafRole, LeafStanding, MergedPositions,
};
use scp_protocol::context::tree_key::{
    EpochAlreadyMapped, LEAF_SIGNATURE_KEY_LEN, LeafMap, LeafMapDecodeError, LeafMapEntry, LeafMaps,
};

use crate::context_extension::extract_context_params;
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
    /// An occupied leaf's attested `active_key_algorithm` is not the
    /// composite's (`0x01`), the only algorithm a leaf-map entry holds, or its
    /// ratchet-tree `signature_key` is not a 2,689-byte composite key.
    #[error("leaf {leaf_index}'s attested active_key or its signature_key is not a composite key")]
    LeafKeyNotComposite {
        /// The leaf's index.
        leaf_index: u32,
    },
    /// The group context the map is written for carries no `0xFF02`
    /// extension, so no `key_positions_hash` commits the positions the
    /// standings are read from.
    #[error("the group context carries no scp_context_params extension")]
    NoContextParams,
    /// The key positions passed in do not hash to the `key_positions_hash`
    /// the group context commits (`05-contexts.md` §5.13.3).
    #[error("the key positions do not hash to the group context's key_positions_hash")]
    KeyPositionsMismatch,
    /// The tree the map is built from holds `count` leaves whose
    /// attestation names `#host`, where it holds exactly one, the context
    /// leaf (§9.7.1, "The context leaf").
    #[error("the tree holds {count} #host leaves, not one")]
    ContextLeafCount {
        /// The `#host` leaves the tree holds.
        count: usize,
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
    /// The merge was refused before the Commit was consumed: the key
    /// positions do not hash to the `key_positions_hash` the Commit's merged
    /// group context commits, the snapshot or the restore of the working
    /// copy failed, the stored maps did not read, or the Commit's epoch
    /// already has a map. The group is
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

/// Each occupied leaf of `group`'s current tree with its decoded `0xFF03`
/// attestation, ascending by leaf index.
pub(crate) fn attested_leaves(
    group: &ScpMlsGroup,
) -> Result<Vec<(u32, LeafAttestation)>, LeafMapError> {
    let inner = group.inner()?;
    let mut leaves = Vec::new();
    for member in inner.members() {
        let leaf_index = member.index.u32();
        let leaf = inner
            .public_group()
            .leaf(LeafNodeIndex::new(leaf_index))
            .ok_or(LeafMapError::LeafNotAttested { leaf_index })?;
        let attestation = LeafAttestation::extract(leaf)
            .map_err(|error| LeafMapError::LeafAttestation { leaf_index, error })?
            .ok_or(LeafMapError::LeafNotAttested { leaf_index })?;
        leaves.push((leaf_index, attestation));
    }
    Ok(leaves)
}

/// The `signature_key` of the leaf at `leaf_index` in the group's own
/// ratchet tree, `None` when it is not 2,689 bytes, a composite key's length
/// (`05-contexts.md` §5.9.1 check 2 reads it from the verifier's own tree).
fn leaf_signature_key(
    group: &ScpMlsGroup,
    leaf_index: u32,
) -> Result<Option<Box<[u8; LEAF_SIGNATURE_KEY_LEN]>>, LeafMapError> {
    let inner = group.inner()?;
    let leaf = inner
        .public_group()
        .leaf(LeafNodeIndex::new(leaf_index))
        .ok_or(LeafMapError::LeafNotAttested { leaf_index })?;
    Ok(
        <[u8; LEAF_SIGNATURE_KEY_LEN]>::try_from(leaf.signature_key().as_slice())
            .ok()
            .map(Box::new),
    )
}

/// The tree `leaves` form as the key positions read it: every leaf other
/// than the context leaf, with the identifier its attestation binds, and
/// the context leaf's index.
///
/// The context leaf is the single leaf whose attestation names `#host`.
/// §9.7.1, "The context leaf", defines it as "the leaf at its group's
/// `context_leaf_index` whose `0xFF03` attestation names `signing_key_id`
/// `#host`", and every member "rejects a leaf whose attestation names
/// `#host` at any other index" (`05-contexts.md` §5.16.3, "Placement"), so
/// the two name one leaf. The `0xFF02` extension the shipped groups carry,
/// `ActorContextExtension`, holds no `context_leaf_index`; the spec
/// `ScpContextExtension` does, and until a group carries it (RCTX-017 writes
/// it at founding), the store finds the context leaf by its role.
pub(crate) fn epoch_tree(leaves: &[(u32, LeafAttestation)]) -> Result<EpochTree, LeafMapError> {
    let hosts: Vec<u32> = leaves
        .iter()
        .filter(|(_, attestation)| attestation.role == LeafRole::Host)
        .map(|(leaf_index, _)| *leaf_index)
        .collect();
    let [context_leaf_index] = hosts.as_slice() else {
        return Err(LeafMapError::ContextLeafCount { count: hosts.len() });
    };
    let members: BTreeMap<u32, Identifier> = leaves
        .iter()
        .map(|(leaf_index, attestation)| (*leaf_index, attestation.identifier))
        .collect();
    Ok(EpochTree::from_context_leaf(*context_leaf_index, members))
}

/// The map of `group`'s current tree in its current epoch: for each
/// occupied leaf, the entry its `0xFF03` attestation binds, at the standing
/// `standing` gives that attested key against the tree (§9.7.1, "The leaf
/// map": "The identifier and `active_key` come from that leaf's `0xFF03`
/// attestation"). Returns the map and the tree.
///
/// The context leaf, whose attestation names `#host`, gets no entry, so
/// the tree-key arm rejects every signature from it (§9.7.1, "The leaf
/// map"). The decision reads the decoded attestation's role, never
/// `standing`.
fn tree_map(
    group: &ScpMlsGroup,
    standing: impl Fn(AttestedKey<'_>, &EpochTree) -> LeafStanding,
) -> Result<(LeafMap, EpochTree), LeafMapError> {
    let leaves = attested_leaves(group)?;
    let tree = epoch_tree(&leaves)?;
    let mut entries = BTreeMap::new();
    for (leaf_index, attestation) in &leaves {
        if attestation.role == LeafRole::Host {
            continue;
        }
        let not_composite = || LeafMapError::LeafKeyNotComposite {
            leaf_index: *leaf_index,
        };
        let signature_key = leaf_signature_key(group, *leaf_index)?.ok_or_else(not_composite)?;
        let entry = LeafMapEntry::from_attested(attestation.attested_key(), signature_key, |key| {
            standing(key, &tree)
        })
        .ok_or_else(not_composite)?;
        entries.insert(*leaf_index, entry);
    }
    Ok((LeafMap::new(entries), tree))
}

/// Refuses `positions_hash` unless it is the `key_positions_hash` that
/// `extensions`, a group context's, commit.
fn check_positions_hash(
    extensions: &Extensions<GroupContext>,
    positions_hash: [u8; 32],
) -> Result<(), LeafMapError> {
    let params = extract_context_params(extensions)?.ok_or(LeafMapError::NoContextParams)?;
    if params.key_positions_hash != positions_hash {
        return Err(LeafMapError::KeyPositionsMismatch);
    }
    Ok(())
}

/// Writes the map of `group`'s current tree as the map of its current
/// epoch, the epoch an installer installs (§9.7.1, "Writing it").
///
/// `positions` are the epoch's recorded key positions, which the installer
/// installed with the tree. Each occupied leaf gets the entry its `0xFF03`
/// attestation binds, at the standing `positions` give that attested key
/// in the epoch's tree.
///
/// # Errors
///
/// The errors of [`read_leaf_maps`]; [`LeafMapError::NoContextParams`] or
/// [`LeafMapError::KeyPositionsMismatch`] when the group context commits no
/// hash of `positions`; [`LeafMapError::EpochAlreadyMapped`] when the epoch
/// already has a map; [`LeafMapError::LeafNotAttested`],
/// [`LeafMapError::LeafAttestation`] or [`LeafMapError::LeafKeyNotComposite`]
/// for an occupied leaf whose attestation is absent, undecodable or not
/// under the composite; [`LeafMapError::ContextLeafCount`] when the tree does not
/// hold exactly one `#host` leaf. Nothing is then written.
///
/// Crate-private: outside this crate a tree is installed only through
/// [`crate::tree_install::install_tree`], whose Welcome variants compare
/// the recorded positions with the log before this map is written. A call
/// from outside does not compile:
///
/// ```compile_fail,E0603
/// use scp_mls::leaf_map_store::install_leaf_map;
/// ```
pub(crate) fn install_leaf_map(
    group: &ScpMlsGroup,
    positions: &KeyPositions,
) -> Result<(), LeafMapError> {
    check_positions_hash(group.inner()?.extensions(), positions.hash())?;
    let mut maps = read_leaf_maps(group)?;
    let epoch = group.epoch()?;
    let (map, _) = tree_map(group, |key, tree| positions.leaf_standing(key, tree, epoch))?;
    maps.install(epoch, map)?;
    write_leaf_maps(group, &maps)
}

/// Merges another member's `staged` Commit F and writes F's leaf map in the
/// same transaction (§9.7.1, "Writing it" and "Closing").
///
/// `positions` are F's merged key positions. Before F is consumed, the
/// merge refuses them unless their hash is the `key_positions_hash` F's
/// merged group context commits (`05-contexts.md` §5.13.3), so the
/// standings the map holds are those of the positions every member merged.
/// The new epoch's map is built from F's merged tree: each occupied leaf
/// gets the entry its `0xFF03` attestation binds, at the standing
/// `positions` give that attested key in F's epoch and tree
/// ([`MergedPositions::leaf_standing`]). In each earlier retained epoch,
/// every entry whose attested key those positions make stale or contested
/// is closed.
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
/// of [`read_leaf_maps`]; [`LeafMapError::NoContextParams`] or
/// [`LeafMapError::KeyPositionsMismatch`] when F's merged group context
/// commits no hash of `positions`; [`LeafMapError::EpochAlreadyMapped`]
/// when F's epoch already has a map.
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
///   and [`LeafMapError::LeafKeyNotComposite`] need an occupied leaf whose
///   `0xFF03` is absent, undecodable or not under the composite, which
///   [`crate::leaf_checks::check_leaf_key_state_free`] refuses at every
///   leaf-entry site;
/// - [`LeafMapError::ContextLeafCount`] needs a merged tree that does not
///   hold exactly one `#host` leaf: a member Commit that removes the
///   context leaf, which every member rejects (`05-contexts.md`
///   §5.16.3, "Members cannot remove it") in checks that run before this merge, or
///   a second `#host` leaf, which the receiver's leaf checks refuse
///   (§9.7.1, "The context leaf"). The check reads the merged tree, so it
///   runs after F is consumed;
/// - [`LeafMapError::EpochAlreadyMapped`] was checked before F was
///   consumed, against F's epoch;
/// - the write takes the lock of the working copy's own storage, which no
///   other thread holds.
pub fn merge_staged_with_leaf_map(
    group: &mut ScpMlsGroup,
    staged: StagedCommit,
    positions: &MergedPositions,
) -> Result<(), StagedMergeError> {
    merge_staged_inner(group, staged, positions, |_| Ok(()))
}

/// The transaction of [`merge_staged_with_leaf_map`]. `between` runs after
/// the merge and before the map is built; a test injects a failure there.
fn merge_staged_inner(
    group: &mut ScpMlsGroup,
    staged: StagedCommit,
    positions: &MergedPositions,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), StagedMergeError> {
    let prepared = check_positions_hash(staged.group_context().extensions(), positions.hash())
        .and_then(|()| prepare(group, staged.epoch().as_u64()));
    let (copy, maps) = match prepared {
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
        positions,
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
    positions: &MergedPositions,
) -> Result<(), LeafMapError> {
    merge_own_pending_inner(group, positions, |_| Ok(()))
}

/// The transaction of [`merge_own_pending_with_leaf_map`], with the hook
/// [`merge_staged_inner`] has.
fn merge_own_pending_inner(
    group: &mut ScpMlsGroup,
    positions: &MergedPositions,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), LeafMapError> {
    let pending = group.inner()?.pending_commit().ok_or_else(|| {
        MlsError::CommitProcessingFailed("the group holds no pending commit".to_owned())
    })?;
    check_positions_hash(pending.group_context().extensions(), positions.hash())?;
    let epoch = pending.epoch().as_u64();
    let (copy, maps) = prepare(group, epoch)?;
    finish(
        group,
        copy,
        maps,
        crate::leaf_signer::merge_own_pending,
        positions,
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
/// map from the merged tree at the standings `positions` give, the closing
/// marks, the prune, the write, and the swap of the copy into `*group`.
fn finish(
    group: &mut ScpMlsGroup,
    mut copy: ScpMlsGroup,
    mut maps: LeafMaps,
    merge: impl FnOnce(&mut ScpMlsGroup) -> Result<(), MlsError>,
    positions: &MergedPositions,
    between: impl FnOnce(&ScpMlsGroup) -> Result<(), LeafMapError>,
) -> Result<(), LeafMapError> {
    merge(&mut copy)?;
    between(&copy)?;
    let epoch = copy.epoch()?;
    let (map, tree) = tree_map(&copy, |key, tree| positions.leaf_standing(key, tree, epoch))?;
    maps.merge(epoch, map, |key| positions.leaf_standing(key, &tree, epoch))?;
    // openmls keeps the secrets of `SCP_MAX_PAST_EPOCHS` past epochs.
    maps.prune(epoch.saturating_sub(SCP_MAX_PAST_EPOCHS as u64));
    write_leaf_maps(&copy, &maps)?;
    *group = copy;
    Ok(())
}

#[cfg(test)]
mod tests;
