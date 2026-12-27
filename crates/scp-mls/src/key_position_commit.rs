//! The committer of a key-position Commit and its packer
//! (`09-security-model.md` §9.7.1 "Where advances ride" and "Packing (sender
//! rule)"; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6).
//!
//! [`commit_key_positions`] commits a member's `KeyHistoryAdvance`s as custom
//! proposals of type `0xF000`, in order, beside the one
//! `GroupContextExtensions` proposal rule 11 derives (`05-contexts.md`
//! §5.13.3) and a forced self-update. It carries the longest prefix of the
//! advances whose framed Commit fits the smallest blob size among the nodes
//! the Commit is published to; the rest wait for the member's next Commit.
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
use scp_protocol::envelope::outer::{BlobTtl, MalformedFrame, OuterEnvelope};
use scp_protocol::node::key_events::KeyEventFrame;

use crate::admission::MemberLeaves;
use crate::error::MlsError;
use crate::governance_leaf_block::{GovernanceLeafBlockInput, seal_block};
use crate::group::{ScpMlsGroup, admit_and_merge_own_commit, build_own_commit, serialize_out};

/// The blob size counted for a node that advertises no `max_blob_size`.
///
/// It is the 262,144-byte "Max blob size" of `09-security-model.md`
/// §9.18.11 (§9.7.1 "Packing (sender rule)"), the protocol's
/// `MAX_BLOB_SIZE`.
pub const UNADVERTISED_NODE_BLOB_SIZE: u64 = 262_144;

/// What [`commit_key_positions`] commits and where it publishes.
#[derive(Debug, Clone)]
pub struct KeyPositionCommitInput<'a> {
    /// The advances to carry, in order. Each is committed as the body
    /// `KeyHistoryAdvance::encode` builds from its frame.
    pub advances: &'a [KeyEventFrame<'a>],
    /// One entry per node the Commit is published to: the node's advertised
    /// `max_blob_size` (`18-addressability-and-deployment.md` §18.3.3), or
    /// `None` when it advertises none.
    pub node_blob_sizes: &'a [Option<u64>],
    /// The routing id the Commit's outer envelope carries (32 bytes).
    pub routing_id: &'a [u8],
    /// The outer envelope's recipient hint (32 bytes), if any.
    pub recipient_hint: Option<&'a [u8]>,
    /// The blob TTL the outer envelope carries.
    pub blob_ttl: BlobTtl,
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
    /// The length of [`Self::blob`].
    pub blob_len: usize,
    /// The smallest blob size among the input's nodes.
    pub budget: u64,
    /// The serialized Commit.
    pub commit_bytes: Vec<u8>,
    /// The Commit framed in its outer envelope: the bytes to publish, whose
    /// length was checked against [`Self::budget`].
    pub blob: Vec<u8>,
    /// The `GroupInfo` openmls built with the Commit, serialized, if any.
    pub group_info_bytes: Option<Vec<u8>>,
    /// The tree's leaves after the Commit.
    pub members: MemberLeaves,
}

/// Commits, admits and merges the longest prefix of the advances that fits.
///
/// The prefix fits when its framed Commit is no longer than the smallest
/// blob size among `input.node_blob_sizes` (`09-security-model.md` §9.7.1
/// "Packing (sender rule)"). The first prefix tried is the longest within
/// `MAX_KEY_ADVANCES_PER_COMMIT` advances and
/// `MAX_KEY_ADVANCE_BYTES_PER_COMMIT` body bytes. For each prefix length `n`
/// it calls `prefix(n)`, seals the returned block body, builds the Commit
/// with the `n` advance proposals, the returned extensions and a forced
/// self-update, and frames it. A framed Commit over the budget is cleared and
/// `n − 1` is tried. Carrying fewer advances than the input holds is no
/// error: the caller sends the rest in its next Commit.
///
/// # Errors
///
/// - [`MlsError::CommitAlreadyPending`] when the group already holds a
///   pending Commit, before any build and leaving that Commit in place;
/// - [`MlsError::NoPublishNode`] when `node_blob_sizes` is empty, and
///   [`MlsError::NoKeyAdvance`] when `advances` is, both before any build;
/// - [`MlsError::KeyAdvanceBody`] when an advance's body would pass
///   `MAX_KEY_ADVANCE_BYTES_PER_COMMIT`;
/// - [`MlsError::RepeatedKeyAdvance`] when two advances are the same frame,
///   which openmls would commit as one proposal;
/// - [`MlsError::ReplacedLeafCapabilities`] when `replace_own_leaf` sets
///   capabilities other than SCP's;
/// - [`MlsError::KeyAdvanceDoesNotFit`] when the Commit carrying the first
///   advance alone is over the budget;
/// - [`MlsError::KeyPositionCommitFrame`] when the outer envelope cannot be
///   built;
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
        node_blob_sizes,
        routing_id,
        recipient_hint,
        blob_ttl,
        replace_own_leaf,
    } = input;
    if group.inner()?.pending_commit().is_some() {
        return Err(MlsError::CommitAlreadyPending);
    }
    let budget = budget(node_blob_sizes)?;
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
    let mut n = first_prefix_len(&bodies);
    loop {
        let derived = prefix(n)?;
        let prefix_bodies = bodies.get(..n).ok_or_else(|| {
            MlsError::CommitProcessingFailed(format!("prefix of {n} past the advances"))
        })?;
        let attempt = (|| {
            let built = build_prefix_commit(group, context_id, &leaf, prefix_bodies, derived)?;
            let blob = frame(routing_id, recipient_hint, blob_ttl, &built.commit_bytes)?;
            if !fits(blob.len(), budget) {
                return Ok(Attempt::OverBudget {
                    blob_len: blob.len(),
                });
            }
            let (admission, ()) = admit_and_merge_own_commit(group, clock, || Ok(()))?;
            Ok(Attempt::Merged(KeyPositionCommitResult {
                carried: n,
                blob_len: blob.len(),
                budget,
                commit_bytes: built.commit_bytes,
                blob,
                group_info_bytes: built.group_info_bytes,
                members: admission.members,
            }))
        })();
        match attempt {
            Ok(Attempt::Merged(result)) => return Ok(result),
            Ok(Attempt::OverBudget { blob_len }) => {
                clear_pending_commit(group)?;
                if n == 1 {
                    return Err(MlsError::KeyAdvanceDoesNotFit { budget, blob_len });
                }
                n -= 1;
            }
            // The one exit for every error from the build to the merge.
            // openmls records the pending Commit inside `stage_commit`, before
            // steps that can still fail, so any of them can leave it in place;
            // with none pending at entry, every pending Commit here is this
            // call's.
            Err(error) => {
                clear_pending_commit(group).map_err(|clear| {
                    MlsError::StorageError(format!("{clear}; after the commit failed: {error}"))
                })?;
                return Err(error);
            }
        }
    }
}

/// One prefix length's outcome.
enum Attempt {
    /// The Commit fit and merged.
    Merged(KeyPositionCommitResult),
    /// The framed Commit was over the budget; it is still pending.
    OverBudget { blob_len: usize },
}

/// The smallest of `node_blob_sizes`, each `None` counted as
/// [`UNADVERTISED_NODE_BLOB_SIZE`].
fn budget(node_blob_sizes: &[Option<u64>]) -> Result<u64, MlsError> {
    node_blob_sizes
        .iter()
        .map(|size| size.unwrap_or(UNADVERTISED_NODE_BLOB_SIZE))
        .min()
        .ok_or(MlsError::NoPublishNode)
}

/// Whether a framed Commit of `blob_len` bytes fits `budget`.
fn fits(blob_len: usize, budget: u64) -> bool {
    u64::try_from(blob_len).is_ok_and(|len| len <= budget)
}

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

/// The Commit framed in its outer envelope, as the node receives it.
fn frame(
    routing_id: &[u8],
    recipient_hint: Option<&[u8]>,
    blob_ttl: BlobTtl,
    commit_bytes: &[u8],
) -> Result<Vec<u8>, MlsError> {
    OuterEnvelope::frame_mls_message(routing_id, recipient_hint, blob_ttl, commit_bytes.to_vec())
        .and_then(|envelope| envelope.to_bytes().map_err(MalformedFrame::from))
        .map_err(MlsError::KeyPositionCommitFrame)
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
