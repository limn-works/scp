//! The group's leaf signers: the one the group signs with, and the ones a
//! replacement mint drew for a leaf that a pending own Commit or a pending
//! own Update proposal carries (`09-security-model.md` §9.7.1 check 4a,
//! `17-persistence-and-storage.md` §17.9.1, "Pending leaf signers").
//!
//! The group holds every pending signer; no caller does, so a restart and
//! a merge of another member's Commit both find it. Every merge of a Commit
//! into an [`ScpMlsGroup`] goes through [`merge_staged`] or
//! [`merge_own_pending`], and every clear of a pending own Commit through
//! [`clear_own_pending`]. Before a merge, the group refuses a Commit whose
//! merged own leaf would carry a `signature_key` it holds no key pair for.
//! After it, [`select_signer`] makes the held key pair whose public key is the
//! own leaf's `signature_key` the group's signer, and drops every pending
//! key pair that no pending own Commit or Update proposal still carries. A
//! dropped `SignatureKeyPair` zeroizes its private key (a
//! `tls_codec::SecretVLBytes`). A group that holds no pending signer merges
//! as before: its signer already is its own leaf's key.

use openmls::prelude::{LeafNode, MlsGroup, Proposal, Sender, StagedCommit};
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;

use crate::error::{MlsError, SignerDefect};
use crate::group::ScpMlsGroup;
use crate::provider::InMemoryMlsStorageError;

/// The signers a replacement mint drew that the group does not sign with
/// yet.
///
/// Each holds a private key, so the type has no `Debug` and no `Clone`, and
/// each key zeroizes when it drops.
pub struct PendingSigners(Vec<SignatureKeyPair>);

impl PendingSigners {
    /// No pending signer.
    pub const fn none() -> Self {
        Self(Vec::new())
    }

    /// The pending signers a snapshot restored.
    pub const fn from_restored(signers: Vec<SignatureKeyPair>) -> Self {
        Self(signers)
    }

    /// The pending signers, for the snapshot.
    pub fn as_slice(&self) -> &[SignatureKeyPair] {
        &self.0
    }

    /// Holds `signer` until a merge selects or drops it.
    pub fn hold(&mut self, signer: SignatureKeyPair) {
        self.0.push(signer);
    }

    /// Drops every pending signer, zeroizing its key.
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// A leaf's `signature_key` bytes.
fn signature_key(leaf: &LeafNode) -> Vec<u8> {
    leaf.signature_key().as_slice().to_vec()
}

/// Whether `sender` is the member at `g`'s own leaf.
fn is_own(g: &MlsGroup, sender: &Sender) -> bool {
    matches!(sender, Sender::Member(index) if *index == g.own_leaf_index())
}

/// The `signature_key` the own leaf carries once `staged` merges: the
/// `UpdatePath` leaf of an own Commit, the leaf of the own Update proposal a
/// received Commit carries, or else the current own leaf's. `None` when the
/// Commit removes this member.
fn own_key_after(g: &MlsGroup, staged: &StagedCommit, own_commit: bool) -> Option<Vec<u8>> {
    if staged.self_removed() {
        return None;
    }
    let replaced = if own_commit {
        staged.update_path_leaf_node().map(signature_key)
    } else {
        staged
            .update_proposals()
            .find(|queued| is_own(g, queued.sender()))
            .map(|queued| signature_key(queued.update_proposal().leaf_node()))
    };
    replaced.or_else(|| g.own_leaf_node().map(signature_key))
}

/// Whether `group` holds a key pair whose public key is `key`.
fn holds(group: &ScpMlsGroup, key: &[u8]) -> bool {
    group
        .signer
        .as_ref()
        .is_some_and(|signer| signer.public() == key)
        || group
            .pending_signers
            .0
            .iter()
            .any(|signer| signer.public() == key)
}

/// Refuses a merge of `staged` that would leave the own leaf under a key the
/// group holds no key pair for.
fn check_held(
    group: &ScpMlsGroup,
    staged: &StagedCommit,
    own_commit: bool,
) -> Result<(), MlsError> {
    if group.signer.is_none() {
        return Err(MlsError::GroupDestroyed);
    }
    match own_key_after(group.inner()?, staged, own_commit) {
        Some(key) if !holds(group, &key) => {
            Err(MlsError::InvalidSigner(SignerDefect::LeafKeyMismatch))
        }
        _ => Ok(()),
    }
}

/// Merges another member's `staged` Commit, then selects the signer.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`]; [`MlsError::InvalidSigner`] with
/// [`SignerDefect::LeafKeyMismatch`], before the merge, when the Commit
/// carries an own Update proposal whose key the group holds no key pair for;
/// [`MlsError::CommitProcessingFailed`] when `openmls` cannot merge; and the
/// errors of [`select_signer`].
pub fn merge_staged(group: &mut ScpMlsGroup, staged: StagedCommit) -> Result<(), MlsError> {
    check_held(group, &staged, false)?;
    let g = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    g.merge_staged_commit(&group.provider, staged)
        .map_err(|e| MlsError::CommitProcessingFailed(format!("merging staged commit: {e}")))?;
    select_signer(group)
}

/// Merges the group's own pending Commit, then selects the signer.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`]; [`MlsError::CommitProcessingFailed`] when
/// the group holds no pending Commit; [`MlsError::InvalidSigner`] with
/// [`SignerDefect::LeafKeyMismatch`], before the merge, when the Commit's
/// `UpdatePath` leaf carries a key the group holds no key pair for;
/// [`MlsError::MergePendingCommitFailed`] when `openmls` cannot merge; and
/// the errors of [`select_signer`].
pub fn merge_own_pending(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    {
        let staged = group.inner()?.pending_commit().ok_or_else(|| {
            MlsError::CommitProcessingFailed("openmls staged no pending commit".to_owned())
        })?;
        check_held(group, staged, true)?;
    }
    let g = group.group.as_mut().ok_or(MlsError::GroupDestroyed)?;
    g.merge_pending_commit(&group.provider)
        .map_err(|e| MlsError::MergePendingCommitFailed(e.to_string()))?;
    select_signer(group)
}

/// Clears the group's own pending Commit and drops the pending signer of
/// its `UpdatePath` leaf; the group keeps its signer.
///
/// # Errors
///
/// The storage error `openmls` returns when it cannot clear the Commit; the
/// pending signers are then left as they were.
pub fn clear_own_pending(group: &mut ScpMlsGroup) -> Result<(), InMemoryMlsStorageError> {
    if let Some(g) = group.group.as_mut() {
        g.clear_pending_commit(group.provider.storage())?;
    }
    prune(group);
    Ok(())
}

/// Makes the held key pair whose public key is the own leaf's
/// `signature_key` the group's signer, and drops every pending key pair no
/// pending own Commit or Update proposal carries. The replaced signer drops.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`]; and [`MlsError::InvalidSigner`] with
/// [`SignerDefect::LeafKeyMismatch`] when the group holds no key pair for
/// its own leaf. The group then drops its signer and every pending one, so
/// it signs nothing under a key its own leaf does not carry.
pub fn select_signer(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    let own = group.inner()?.own_leaf_node().map(signature_key);
    let current = group.signer.as_ref().ok_or(MlsError::GroupDestroyed)?;
    if let Some(own) = own
        && current.public() != own.as_slice()
    {
        let held = group
            .pending_signers
            .0
            .iter()
            .position(|signer| signer.public() == own.as_slice());
        let Some(index) = held else {
            group.signer = None;
            group.pending_signers.clear();
            return Err(MlsError::InvalidSigner(SignerDefect::LeafKeyMismatch));
        };
        group.signer = Some(group.pending_signers.0.swap_remove(index));
    }
    prune(group);
    Ok(())
}

/// Drops every pending signer that no pending own Commit's `UpdatePath` leaf
/// and no pending own Update proposal carries.
fn prune(group: &mut ScpMlsGroup) {
    let Some(g) = group.group.as_ref() else {
        group.pending_signers.clear();
        return;
    };
    let mut carried: Vec<Vec<u8>> = g
        .pending_commit()
        .and_then(StagedCommit::update_path_leaf_node)
        .map(signature_key)
        .into_iter()
        .collect();
    carried.extend(
        g.pending_proposals()
            .filter(|queued| is_own(g, queued.sender()))
            .filter_map(|queued| match queued.proposal() {
                Proposal::Update(update) => Some(signature_key(update.leaf_node())),
                _ => None,
            }),
    );
    group
        .pending_signers
        .0
        .retain(|signer| carried.iter().any(|key| key.as_slice() == signer.public()));
}
