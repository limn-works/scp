//! A committer's own Commit, kept staged and unmerged until its chain
//! position (`07-trust-validation-and-capabilities.md` §7.3.1.1 "Commit
//! order", "The committer"; ADR-071 decision 7).
//!
//! "A committer keeps its own Commit staged after it submits it, and merges
//! it only at the chain position its receipt names", and "A committer never
//! merges a Commit its chain does not hold". [`stage_commit`] builds the
//! Commit from a [`CommitIntent`], admits it as [`super::add_member`] and
//! [`super::remove_member`] do, and leaves it pending in openmls. Beside
//! openmls's pending Commit it writes a [`StagedCommitRecord`] into the
//! group's own storage: the epoch, the Commit's bytes, its Welcome and the
//! intent. The group's snapshot ([`ScpMlsGroup::serialize_state`]) carries
//! every storage entry, so a restore returns both. A staged Commit is
//! identified by the SHA-256 of its bytes
//! ([`StagedCommitRecord::commit_digest`]), never by its epoch: two Commits a
//! committer stages at one epoch, one after a discard, share the epoch and
//! differ in the digest.
//!
//! The Commit then ends in one of these ways:
//! - the chain holds it at the position its receipt names: the committer
//!   passes that entry's Commit bytes to [`merge_staged_commit`], which merges
//!   only when their digest is the record's;
//! - another member's Commit for its epoch reaches the chain first: the
//!   committer merges that Commit
//!   ([`crate::governance_leaf_block::receive_commit`], then
//!   [`StagedGovernanceCommit::merge`](crate::governance_leaf_block::StagedGovernanceCommit::merge)),
//!   openmls drops the staged Commit unmerged in that merge, and the record
//!   stays, so the refusal that follows still finds the intent;
//! - its running context refuses it: [`rebuild_refused_commit`] takes the
//!   refused Commit's bytes, discards that Commit with no state change,
//!   re-checks governance at the group's head through [`CommitGovernance`],
//!   and stages a Commit rebuilt from the record's intent;
//! - the committer abandons it: [`discard_staged_commit`] returns the record,
//!   intent included.
//!
//! # The caller's contract
//!
//! The caller persists the group's snapshot after [`stage_commit`] or
//! [`rebuild_refused_commit`] returns and before it submits the record's
//! `commit_bytes`. After a restart it re-submits the restored record's bytes
//! ([`staged_commit`]) and does not stage again at that epoch, which
//! [`stage_commit`] refuses while a record exists. Each handshake generation
//! then frames one Commit only (RFC 9420 §6.3): bytes the device never
//! persisted never left it.
//!
//! Which Commit merges at each epoch is the member client's chain reading
//! (SCP-351); this module holds the committer's side only.

use openmls::prelude::{KeyPackageIn, LeafNodeIndex};
use openmls_traits::OpenMlsProvider as _;
use scp_clock::Clock;
use sha2::{Digest as _, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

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

/// The record of the Commit this member staged, kept in the group's storage
/// until the Commit merges, is rebuilt or is discarded.
#[derive(Debug, Clone)]
pub struct StagedCommitRecord {
    /// The epoch the Commit names: the group's epoch when it was staged.
    pub epoch: u64,
    /// The serialized Commit, the submission's `mls`.
    pub commit_bytes: Vec<u8>,
    /// The serialized Welcome of an Add, the `welcome` of the submission's
    /// `side` (`05-contexts.md` §5.16.5 "Submission"); `None` for a Commit
    /// that adds no leaf.
    pub welcome_bytes: Option<Vec<u8>>,
    /// The intent the Commit was built from.
    pub intent: CommitIntent,
}

impl StagedCommitRecord {
    /// `SHA-256(commit_bytes)`: what identifies the staged Commit.
    #[must_use]
    pub fn commit_digest(&self) -> [u8; 32] {
        Sha256::digest(&self.commit_bytes).into()
    }
}

/// A Commit this member built, admitted and left staged.
#[derive(Debug)]
pub struct StagedOwnCommit {
    /// The record [`stage_commit`] wrote beside the pending Commit.
    pub record: StagedCommitRecord,
    /// The serialized `GroupInfo`, when openmls made one.
    pub group_info_bytes: Option<Vec<u8>>,
    /// The tree's leaves once the Commit merges.
    pub members: MemberLeaves,
}

/// Builds the Commit `intent` asks for at the group's head, admits it, keeps
/// it staged and unmerged, and writes its [`StagedCommitRecord`].
///
/// `governance` checks `intent` at the head first and returns the block body
/// the Commit carries under `context_id`.
///
/// # Errors
///
/// - [`MlsError::GroupDestroyed`];
/// - [`MlsError::CommitAlreadyPending`] when the group already holds a
///   pending Commit or a staged-Commit record, before `governance` runs;
/// - the refusal `governance` returns;
/// - every error [`super::add_member`] or [`super::remove_member`] returns
///   before its merge, and [`MlsError::StorageError`] when the record cannot
///   be written; the group then holds no staged Commit and stays in its
///   epoch.
pub fn stage_commit(
    group: &mut ScpMlsGroup,
    context_id: &str,
    intent: CommitIntent,
    governance: &dyn CommitGovernance,
    clock: &dyn Clock,
) -> Result<StagedOwnCommit, MlsError> {
    if group.inner()?.pending_commit().is_some() || staged_commit(group)?.is_some() {
        return Err(MlsError::CommitAlreadyPending);
    }
    build_and_record(group, context_id, intent, governance, clock)
}

/// The group's staged-Commit record, or `None` when it holds none.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`], and [`MlsError::StorageError`] when the
/// storage lock is poisoned or the stored record does not decode.
pub fn staged_commit(group: &ScpMlsGroup) -> Result<Option<StagedCommitRecord>, MlsError> {
    let key = record_key(group.group_id()?)?;
    let values = group
        .provider()
        .storage()
        .values()
        .read()
        .map_err(|e| storage_error(format!("storage lock poisoned: {e}")))?;
    values
        .get(&key)
        .map(|bytes| decode_record(bytes))
        .transpose()
}

/// Merges the group's staged Commit at the chain position whose entry holds
/// `chain_commit`, that entry's Commit bytes.
///
/// The group moves to the next epoch, and the record is removed and
/// returned.
///
/// # Errors
///
/// - [`MlsError::NoStagedCommit`] when the group holds no record, or openmls
///   no longer holds the Commit pending at the record's epoch (another
///   Commit for that epoch merged first);
/// - [`MlsError::StagedCommitNotOnChain`] when `chain_commit`'s SHA-256 is
///   not the record's: the chain holds another Commit, and the group, its
///   staged Commit and its record are unchanged;
/// - [`MlsError::InvalidSigner`] when the Commit's `UpdatePath` leaf carries
///   a key the group holds no key pair for, and
///   [`MlsError::MergePendingCommitFailed`] when openmls cannot merge;
/// - [`MlsError::StorageError`] when the record cannot be read or removed.
pub fn merge_staged_commit(
    group: &mut ScpMlsGroup,
    chain_commit: &[u8],
) -> Result<StagedCommitRecord, MlsError> {
    let record = pending_record(group)?.ok_or(MlsError::NoStagedCommit)?;
    if digest(chain_commit) != record.commit_digest() {
        return Err(MlsError::StagedCommitNotOnChain);
    }
    crate::leaf_signer::merge_own_pending(group)?;
    remove_record(group)?;
    Ok(record)
}

/// Discards the group's staged Commit unmerged, removes its record, and
/// returns the record, so the caller keeps the intent. The group stays in
/// its epoch with its tree and secrets unchanged.
///
/// # Errors
///
/// [`MlsError::NoStagedCommit`] when the group holds no record, and
/// [`MlsError::StorageError`] when openmls cannot clear the Commit or the
/// record cannot be read or removed.
pub fn discard_staged_commit(group: &mut ScpMlsGroup) -> Result<StagedCommitRecord, MlsError> {
    let record = staged_commit(group)?.ok_or(MlsError::NoStagedCommit)?;
    clear_pending(group, &record)?;
    remove_record(group)?;
    Ok(record)
}

/// Answers the running context's refusal of the Commit whose bytes are
/// `refused_commit`.
///
/// It discards that Commit with no state change, then stages a Commit
/// rebuilt from the record's intent after `governance` re-checks the intent
/// at the group's head, and replaces the record.
///
/// The group may already have left the record's epoch through another
/// member's Commit, which dropped the staged Commit in its merge; the
/// rebuild then runs at that new head.
///
/// # Errors
///
/// - [`MlsError::NoStagedCommit`] when the group holds no record;
/// - [`MlsError::RefusedCommitNotStaged`] when `refused_commit`'s SHA-256
///   is not the record's: the group, its staged Commit and its record are
///   unchanged;
/// - the refusal `governance` returns, and every build error of
///   [`stage_commit`]: the refused Commit is then discarded and its record
///   kept, so the intent survives for [`discard_staged_commit`] or a later
///   call with the same bytes;
/// - [`MlsError::StorageError`] when openmls cannot clear the refused
///   Commit or the record cannot be read or written.
pub fn rebuild_refused_commit(
    group: &mut ScpMlsGroup,
    context_id: &str,
    refused_commit: &[u8],
    governance: &dyn CommitGovernance,
    clock: &dyn Clock,
) -> Result<StagedOwnCommit, MlsError> {
    let record = staged_commit(group)?.ok_or(MlsError::NoStagedCommit)?;
    if digest(refused_commit) != record.commit_digest() {
        return Err(MlsError::RefusedCommitNotStaged);
    }
    clear_pending(group, &record)?;
    build_and_record(group, context_id, record.intent, governance, clock)
}

/// Builds and admits the Commit `intent` asks for, leaves it pending, and
/// writes its record over any record the group holds.
fn build_and_record(
    group: &mut ScpMlsGroup,
    context_id: &str,
    intent: CommitIntent,
    governance: &dyn CommitGovernance,
    clock: &dyn Clock,
) -> Result<StagedOwnCommit, MlsError> {
    let epoch = group.epoch()?;
    let body = governance.authorize(group, &intent)?;
    let block = GovernanceLeafBlockInput {
        context_id,
        body: &body,
    };
    let (commit_bytes, welcome_bytes, group_info_bytes, members) = match &intent {
        CommitIntent::AddMember { key_package } => {
            let added = add_member_with_aad(
                group,
                (**key_package).clone(),
                clock,
                OwnCommitEnd::Stage,
                |g| seal_block(g, &block),
            )?;
            (
                added.commit_bytes,
                Some(added.welcome_bytes),
                added.group_info_bytes,
                added.members,
            )
        }
        CommitIntent::RemoveMember { leaf_index } => {
            let removed =
                remove_member_with_end(group, *leaf_index, &block, clock, OwnCommitEnd::Stage)?;
            (
                removed.commit_bytes,
                None,
                removed.group_info_bytes,
                removed.members,
            )
        }
    };
    let record = StagedCommitRecord {
        epoch,
        commit_bytes,
        welcome_bytes,
        intent,
    };
    if let Err(error) = write_record(group, &record) {
        crate::leaf_signer::clear_own_pending(group)
            .map_err(|clear| storage_error(format!("{clear}; after the record failed: {error}")))?;
        return Err(error);
    }
    Ok(StagedOwnCommit {
        record,
        group_info_bytes,
        members,
    })
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The record, when openmls still holds the Commit pending at its epoch.
fn pending_record(group: &ScpMlsGroup) -> Result<Option<StagedCommitRecord>, MlsError> {
    let g = group.inner()?;
    let pending_epoch = g.pending_commit().map(|_| g.epoch().as_u64());
    Ok(staged_commit(group)?.filter(|record| pending_epoch == Some(record.epoch)))
}

/// Clears openmls's pending Commit when the group still holds it at the
/// record's epoch; another member's merge may already have dropped it.
fn clear_pending(group: &mut ScpMlsGroup, record: &StagedCommitRecord) -> Result<(), MlsError> {
    let g = group.inner()?;
    if g.pending_commit().is_some() && g.epoch().as_u64() == record.epoch {
        crate::leaf_signer::clear_own_pending(group)
            .map_err(|e| storage_error(format!("discarding the staged commit: {e}")))?;
    }
    Ok(())
}

/// The storage label of a staged-Commit record. It shares no prefix with
/// openmls's storage labels or with the leaf-map label.
const LABEL: &[u8] = b"SCP-STAGED-COMMIT\x00";

/// The intent tag of an Add.
const INTENT_ADD: u8 = 0x01;

/// The intent tag of a Remove.
const INTENT_REMOVE: u8 = 0x02;

/// `LABEL ‖ BE32(len(group_id)) ‖ group_id`.
fn record_key(group_id: &[u8]) -> Result<Vec<u8>, MlsError> {
    let len =
        u32::try_from(group_id.len()).map_err(|_| storage_error("group id over 2^32 bytes"))?;
    let mut key = Vec::with_capacity(LABEL.len() + 4 + group_id.len());
    key.extend_from_slice(LABEL);
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(group_id);
    Ok(key)
}

fn write_record(group: &ScpMlsGroup, record: &StagedCommitRecord) -> Result<(), MlsError> {
    let key = record_key(group.group_id()?)?;
    let value = encode_record(record)?;
    group
        .provider()
        .storage()
        .values()
        .write()
        .map_err(|e| storage_error(format!("storage lock poisoned: {e}")))?
        .insert(key, value);
    Ok(())
}

fn remove_record(group: &ScpMlsGroup) -> Result<(), MlsError> {
    let key = record_key(group.group_id()?)?;
    group
        .provider()
        .storage()
        .values()
        .write()
        .map_err(|e| storage_error(format!("storage lock poisoned: {e}")))?
        .remove(&key);
    Ok(())
}

/// `BE32(len(bytes)) ‖ bytes`.
fn push_var(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), MlsError> {
    let len =
        u32::try_from(bytes.len()).map_err(|_| storage_error("record field over 2^32 bytes"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// `BE64(epoch) ‖ var(commit) ‖ var(welcome) ‖ tag ‖ intent`: an absent
/// Welcome is a zero length; an Add's intent is `var(KeyPackage)` in its TLS
/// encoding and a Remove's is `BE32(leaf_index)`.
fn encode_record(record: &StagedCommitRecord) -> Result<Vec<u8>, MlsError> {
    let mut out = Vec::new();
    out.extend_from_slice(&record.epoch.to_be_bytes());
    push_var(&mut out, &record.commit_bytes)?;
    push_var(
        &mut out,
        record.welcome_bytes.as_deref().unwrap_or_default(),
    )?;
    match &record.intent {
        CommitIntent::AddMember { key_package } => {
            out.push(INTENT_ADD);
            let encoded = key_package
                .tls_serialize_detached()
                .map_err(|e| storage_error(format!("encoding the intent's KeyPackage: {e}")))?;
            push_var(&mut out, &encoded)?;
        }
        CommitIntent::RemoveMember { leaf_index } => {
            out.push(INTENT_REMOVE);
            out.extend_from_slice(&leaf_index.u32().to_be_bytes());
        }
    }
    Ok(out)
}

/// A reader over [`encode_record`]'s bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], MlsError> {
        if self.0.len() < len {
            return Err(storage_error("staged-commit record is truncated"));
        }
        let (head, tail) = self.0.split_at(len);
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], MlsError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| storage_error("staged-commit field length"))
    }

    fn var(&mut self) -> Result<&'a [u8], MlsError> {
        let len = usize::try_from(u32::from_be_bytes(self.array()?))
            .map_err(|_| storage_error("staged-commit length over usize"))?;
        self.take(len)
    }
}

/// Decodes [`encode_record`]'s bytes, refusing a truncated record, an
/// unknown intent tag and trailing bytes.
fn decode_record(bytes: &[u8]) -> Result<StagedCommitRecord, MlsError> {
    let mut reader = Reader(bytes);
    let epoch = u64::from_be_bytes(reader.array()?);
    let commit_bytes = reader.var()?.to_vec();
    let welcome = reader.var()?.to_vec();
    let intent = match reader.array::<1>()? {
        [INTENT_ADD] => {
            let key_package = KeyPackageIn::tls_deserialize_exact(reader.var()?)
                .map_err(|e| storage_error(format!("decoding the intent's KeyPackage: {e}")))?;
            CommitIntent::AddMember {
                key_package: Box::new(key_package),
            }
        }
        [INTENT_REMOVE] => CommitIntent::RemoveMember {
            leaf_index: LeafNodeIndex::new(u32::from_be_bytes(reader.array()?)),
        },
        _ => return Err(storage_error("staged-commit record has an unknown intent")),
    };
    if !reader.0.is_empty() {
        return Err(storage_error("staged-commit record has trailing bytes"));
    }
    Ok(StagedCommitRecord {
        epoch,
        commit_bytes,
        welcome_bytes: (!welcome.is_empty()).then_some(welcome),
        intent,
    })
}

fn storage_error(message: impl Into<String>) -> MlsError {
    MlsError::StorageError(message.into())
}

#[cfg(test)]
mod tests;
