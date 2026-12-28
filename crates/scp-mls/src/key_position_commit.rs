//! The committer of a key-position Commit and its packer
//! (`09-security-model.md` §9.7.1 "Where advances ride" and "Packing (sender
//! rule)"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
//!
//! [`commit_key_positions`] commits a member's `KeyHistoryAdvance`s as custom
//! proposals of type `0xF000`, in order, beside the one
//! `GroupContextExtensions` proposal rule 11 derives (`05-contexts.md`
//! §5.13.3) and a forced self-update. It carries the longest prefix of the
//! advances within `MAX_KEY_ADVANCES_PER_COMMIT` advances and
//! `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` body bytes; the rest wait for the
//! member's next Commit. The Commit travels as a chain item over a context
//! link (`05-contexts.md` §5.16.7), so no node's `max_blob_size` bounds it;
//! its submission is bounded by `MAX_ITEM_BYTES` (§5.16.5 "Submission").
//!
//! The caller derives what a prefix of `n` advances needs (its
//! `KeyPositionRecorded` leaves and its rule-11 extensions) through the
//! `prefix` callback, which runs `KeyPositions::apply_commit` and `merge`.
//! This module decodes no advance body and reads no key position.

use openmls::prelude::{
    Capabilities, CustomProposal, Extensions, GroupContext, LeafNodeParameters, Proposal,
};
use openmls_traits::OpenMlsProvider;
use scp_clock::Clock;
use scp_protocol::context::key_positions::{
    KEY_HISTORY_ADVANCE_PROPOSAL_TYPE, KeyHistoryAdvance, MAX_KEY_ADVANCE_BYTES_PER_COMMIT,
    MAX_KEY_ADVANCES_PER_COMMIT,
};
use scp_protocol::context::submission_len;
use scp_protocol::node::key_events::KeyEventFrame;

use crate::admission::MemberLeaves;
use crate::error::MlsError;
use crate::governance_leaf_block::{GovernanceLeafBlockInput, seal_block};
use crate::group::{ScpMlsGroup, admit_and_merge_own_commit, build_own_commit, serialize_out};

/// What [`commit_key_positions`] commits.
#[derive(Debug, Clone)]
pub struct KeyPositionCommitInput<'a> {
    /// The advances to carry, in order. Each is committed as the body
    /// `KeyHistoryAdvance::encode` builds from its frame.
    pub advances: &'a [KeyEventFrame<'a>],
    /// The committer's replacement leaf, for a re-seated leaf's first
    /// Commit; `None` keeps the committer's leaf as a self-update does. A
    /// replacement that sets capabilities sets exactly
    /// [`scp_leaf_capabilities`](crate::capabilities::scp_leaf_capabilities).
    pub replace_own_leaf: Option<LeafNodeParameters>,
}

/// What the caller derives for the first `n` advances.
#[derive(Debug, Clone)]
pub struct KeyPositionPrefix {
    /// The governance block body: `GovernanceBody::NoProposal` with the
    /// prefix's `KeyPositionRecorded` leaves, encoded.
    pub block_body: Vec<u8>,
    /// The rule-11 group context extensions (`05-contexts.md` §5.13.3), whose
    /// `key_positions_hash` is that of the positions the prefix merges into.
    pub group_context_extensions: Extensions<GroupContext>,
}

/// A key-position Commit built, admitted and merged.
#[derive(Debug)]
pub struct KeyPositionCommitResult {
    /// How many of the input's advances, from the first, the Commit carries.
    pub carried: usize,
    /// The length of the submission that carries the Commit: its `mls` is
    /// [`Self::commit_bytes`] and its `side` the Commit's `side`, which for
    /// a key-position Commit holds no Welcome, re-seat request or re-join
    /// proof (`05-contexts.md` §5.16.5 "Submission"). At most
    /// `MAX_ITEM_BYTES`.
    pub submission_len: usize,
    /// The serialized Commit, the submission's `mls`.
    pub commit_bytes: Vec<u8>,
    /// The `GroupInfo` openmls built with the Commit, serialized, if any.
    pub group_info_bytes: Option<Vec<u8>>,
    /// The tree's leaves after the Commit.
    pub members: MemberLeaves,
}

/// Commits, admits and merges the longest prefix of the advances within the
/// two limits (`09-security-model.md` §9.7.1 "Packing (sender rule)").
///
/// The prefix is the longest within `MAX_KEY_ADVANCES_PER_COMMIT` advances
/// and `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` body bytes. It calls `prefix(n)`
/// for that length `n`, seals the returned block body, and builds the Commit
/// with the `n` advance proposals, the returned extensions and a forced
/// self-update. Carrying fewer advances than the input holds is no error: the
/// caller sends the rest in its next Commit.
///
/// # Errors
///
/// - [`MlsError::CommitAlreadyPending`] when the group already holds a
///   pending Commit, before any build and leaving that Commit in place;
/// - [`MlsError::NoKeyAdvance`] when `advances` is empty, before any build;
/// - [`MlsError::KeyAdvanceBody`] when an advance's body would pass
///   `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`;
/// - [`MlsError::RepeatedKeyAdvance`] when two advances are the same frame,
///   which openmls would commit as one proposal;
/// - [`MlsError::ReplacedLeafCapabilities`] when `replace_own_leaf` sets
///   capabilities other than SCP's;
/// - [`MlsError::KeyPositionSubmissionTooLong`] when the submission carrying
///   the Commit would be longer than `MAX_ITEM_BYTES`;
/// - any error of `prefix`, of [`seal_block`], of the Commit build, of the
///   Commit's admission, or of the merge.
///
/// Every other error leaves the group in its epoch with no pending Commit:
/// every step from the Commit build to the merge returns through one arm
/// that clears the pending Commit.
pub fn commit_key_positions(
    group: &mut ScpMlsGroup,
    context_id: &str,
    input: KeyPositionCommitInput<'_>,
    prefix: &mut dyn FnMut(usize) -> Result<KeyPositionPrefix, MlsError>,
    clock: &dyn Clock,
) -> Result<KeyPositionCommitResult, MlsError> {
    let KeyPositionCommitInput {
        advances,
        replace_own_leaf,
    } = input;
    if group.inner()?.pending_commit().is_some() {
        return Err(MlsError::CommitAlreadyPending);
    }
    if advances.is_empty() {
        return Err(MlsError::NoKeyAdvance);
    }
    let bodies = advance_bodies(advances)?;
    if let Some(capabilities) = replace_own_leaf
        .as_ref()
        .and_then(LeafNodeParameters::capabilities)
    {
        check_replaced_capabilities(capabilities)?;
    }
    let leaf = replace_own_leaf.unwrap_or_default();
    let n = first_prefix_len(&bodies);
    let derived = prefix(n)?;
    let prefix_bodies = bodies.get(..n).ok_or_else(|| {
        MlsError::CommitProcessingFailed(format!("prefix of {n} past the advances"))
    })?;
    let attempt = (|| {
        let built = build_prefix_commit(group, context_id, &leaf, prefix_bodies, derived)?;
        let submission_len = submission_len(KEY_POSITION_SIDE.len(), built.commit_bytes.len())
            .map_err(MlsError::KeyPositionSubmissionTooLong)?;
        let (admission, ()) = admit_and_merge_own_commit(group, clock, || Ok(()))?;
        Ok(KeyPositionCommitResult {
            carried: n,
            submission_len,
            commit_bytes: built.commit_bytes,
            group_info_bytes: built.group_info_bytes,
            members: admission.members,
        })
    })();
    // The one exit for every error from the build to the merge. openmls
    // records the pending Commit inside `stage_commit`, before steps that
    // can still fail, so any of them can leave it in place; with none
    // pending at entry, every pending Commit here is this call's.
    attempt.or_else(|error| {
        clear_pending_commit(group).map_err(|clear| {
            MlsError::StorageError(format!("{clear}; after the commit failed: {error}"))
        })?;
        Err(error)
    })
}

/// A key-position Commit's `side` (`05-contexts.md` §5.16.5 "Submission"):
/// it adds no leaf, so its `welcome` is empty; it is no re-seat, so it
/// carries no re-seat request; it carries no Add, so it carries no re-join
/// proof; and its `signatures` field is empty. Each of the four fields is a
/// zero `BE32` length.
// Stub — see SCP-336. A block whose `KeyPositionRecorded` leaves name
// signature digests needs those signatures in `signatures`
// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside the
// block"), and a receiver refuses the Commit without them. The `#active`
// signer of a member-authored leaf, `MemberSigner`, is SCP-336's; the leaf-key
// signer `ScpMlsGroup::sign_leaf_record` signs only proposal and vote records.
// Until SCP-336 the committer seals no signature into the side.
const KEY_POSITION_SIDE: [u8; 16] = [0; 16];

/// Each advance's `KeyHistoryAdvance` body, refusing an oversized body and
/// a frame that repeats an earlier one.
fn advance_bodies(advances: &[KeyEventFrame<'_>]) -> Result<Vec<Vec<u8>>, MlsError> {
    let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(advances.len());
    for (index, frame) in advances.iter().enumerate() {
        let body = KeyHistoryAdvance::encode(frame).map_err(MlsError::KeyAdvanceBody)?;
        if bodies.contains(&body) {
            return Err(MlsError::RepeatedKeyAdvance { index });
        }
        bodies.push(body);
    }
    Ok(bodies)
}

/// Refuses replacement capabilities other than SCP's, which every leaf
/// declares so that every member accepts the next key-position Commit.
fn check_replaced_capabilities(capabilities: &Capabilities) -> Result<(), MlsError> {
    if *capabilities == crate::capabilities::scp_leaf_capabilities() {
        Ok(())
    } else {
        Err(MlsError::ReplacedLeafCapabilities)
    }
}

/// The longest prefix within `MAX_KEY_ADVANCES_PER_COMMIT` advances and
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` body bytes. At least 1, because every
/// body passed [`KeyHistoryAdvance::encode`]'s own bound.
fn first_prefix_len(bodies: &[Vec<u8>]) -> usize {
    let mut total = 0usize;
    bodies
        .iter()
        .take(MAX_KEY_ADVANCES_PER_COMMIT)
        .take_while(|body| {
            total = total.saturating_add(body.len());
            total <= MAX_KEY_ADVANCE_BYTES_PER_COMMIT
        })
        .count()
}

/// A Commit built and pending, not yet admitted.
struct BuiltCommit {
    commit_bytes: Vec<u8>,
    group_info_bytes: Option<Vec<u8>>,
}

/// Seals `derived.block_body` and builds the pending Commit carrying
/// `bodies`, `derived.group_context_extensions` and a forced self-update.
/// An error can leave the Commit pending; the caller clears it.
fn build_prefix_commit(
    group: &mut ScpMlsGroup,
    context_id: &str,
    leaf: &LeafNodeParameters,
    bodies: &[Vec<u8>],
    derived: KeyPositionPrefix,
) -> Result<BuiltCommit, MlsError> {
    let aad = seal_block(
        group,
        &GovernanceLeafBlockInput {
            context_id,
            body: &derived.block_body,
        },
    )?;
    let proposals = bodies.iter().map(|body| {
        Proposal::Custom(Box::new(CustomProposal::new(
            KEY_HISTORY_ADVANCE_PROPOSAL_TYPE,
            body.clone(),
        )))
    });
    let leaf = leaf.clone();
    let failed = |e: String| MlsError::CommitProcessingFailed(format!("key-position commit: {e}"));
    let bundle = build_own_commit(group, aad, |g, provider, signer| {
        g.commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .leaf_node_parameters(leaf)
            .add_proposals(proposals)
            .propose_group_context_extensions(derived.group_context_extensions)
            .map_err(|e| failed(e.to_string()))?
            .load_psks(provider.storage())
            .map_err(|e| failed(e.to_string()))?
            // Every proposal is this committer's own: none comes from the
            // proposal store, and none is filtered out.
            .build(provider.rand(), provider.crypto(), signer, |_| true)
            .map_err(|e| failed(e.to_string()))?
            .stage_commit(provider)
            .map_err(|e| failed(e.to_string()))
    })?;
    let (commit, _welcome, group_info) = bundle.into_contents();
    Ok(BuiltCommit {
        commit_bytes: serialize_out(&commit, "key-position commit")?,
        group_info_bytes: group_info
            .as_ref()
            .map(|info| serialize_out(info, "key-position group info"))
            .transpose()?,
    })
}

/// Clears the group's pending Commit, leaving it in its epoch.
fn clear_pending_commit(group: &mut ScpMlsGroup) -> Result<(), MlsError> {
    if group.group.is_none() {
        return Err(MlsError::GroupDestroyed);
    }
    crate::leaf_signer::clear_own_pending(group)
        .map_err(|e| MlsError::StorageError(format!("clearing the pending commit: {e}")))
}

#[cfg(test)]
mod tests;
