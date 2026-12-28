//! Governance interface contract for SCP contexts (ADR-031).
//!
//! Every context declares a governance model at creation time. All governance
//! models implement the [`GovernanceEngine`] trait, which defines the
//! three-method contract: [`propose_signed`](GovernanceEngine::propose_signed),
//! [`approve_signed`](GovernanceEngine::approve_signed), and
//! [`reject_signed`](GovernanceEngine::reject_signed), each behind a
//! precheck.
//!
//! Proposals follow a state machine lifecycle:
//! `Pending -> Approved | Rejected | Expired | Cancelled | Invalidated`.
//! The [`ProposalStatus`] enum encodes these states. Transitions are enforced
//! by the governance engine -- callers cannot set status directly.
//!
//! This module provides:
//!
//! - [`GovernanceEngine`] -- The pluggable governance trait (object-safe,
//!   `Send + Sync`).
//! - [`GovernanceAction`] -- Typed proposal variants covering role changes,
//!   membership changes, settings changes, ceiling expansion, and interface
//!   decisions per spec section 5.9.
//! - [`GovernanceProposal`] -- A proposal with lifecycle tracking.
//! - [`ProposalStatus`] -- The proposal state machine.
//! - [`GovernanceContext`] -- Read-only snapshot provided to the engine.
//! - [`GovernanceModelConfig`] -- Model selection enum set at context creation.
//! - [`SingleAdminEngine`] -- Phase 2 baseline: single-admin auto-approve.
//! - [`GovernanceEvent`] -- Events recorded in the Merkle log for auditability.
//! - [`multisig::ThresholdEngine`] -- M-of-N threshold governance (ADR-031 §4b).
//! - [`unanimity::UnanimityEngine`] -- Unanimity governance (ADR-031 §4d).
//!
//! # Exit-as-veto
//!
//! Per spec section 9.2.1, members can leave during a voting window as a form
//! of veto. The governance engine does not prevent departure -- it only tracks
//! votes. Departure handling (vote removal, quorum recalculation) is the
//! responsibility of the `ContextManager`.
//!
//! # Pluggability
//!
//! Different governance models implement the same [`GovernanceEngine`] trait.
//! The trait is object-safe for dynamic dispatch via `Box<dyn GovernanceEngine>`.
//! `ThresholdEngine` (Phase 6, ADR-031 §4b) is in [`multisig`].
//! `UnanimityEngine` (Phase 6, ADR-031 §4d) is in [`unanimity`].
//!
//! See ADR-031 in `.docs/adrs/phase-6.md` for the full specification.

pub mod child_params;
pub mod commit_check;
pub use child_params::{ProposalInput, ProposalInputError};
pub mod event_leaf;
pub mod every_member;
pub mod executability;
pub mod in_group;
pub mod intake;
pub mod majority;
pub mod mls_integration;
pub mod multisig;
pub mod state;
pub mod unanimity;
pub mod wire;

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::ContextError;
use super::outlets::OutletId;
use super::outlets::interface::OutletInterface;
use super::params::{Capability, ContextParams, OutletRegistrationTerms, PseudonymRotationPolicy};
use crate::economy::antispam::HardRateLimitConfig;
use crate::economy::types::{Amount, EconomicPolicy};
use scp_did::{DID, SigningKeyId};
use scp_event_log::{ContextId, Ed25519Signature};

// ---------------------------------------------------------------------------
// KeyResolver
// ---------------------------------------------------------------------------

/// Resolves a `(DID, verification method)` pair to its Ed25519 verifying key.
///
/// The second argument names the verification method to resolve:
/// [`SigningKeyId::Active`] (`#active`), the one operational role ADR-063
/// leaves an identity. Resolvers return the key of that verification method.
///
/// Governance engines use this to verify vote signatures against the voter's
/// actual public key (derived from their DID), rather than trusting the
/// signing key provided by the caller. This prevents forged votes where an
/// attacker supplies a valid DID but signs with a different key.
///
/// Returns `None` if the DID or the requested verification method cannot be
/// resolved (e.g., non-did:dht method with no fallback, or unknown DID).
pub type KeyResolver =
    Arc<dyn Fn(&DID, SigningKeyId) -> Option<ed25519_dalek::VerifyingKey> + Send + Sync>;

// ---------------------------------------------------------------------------
// ProposalId
// ---------------------------------------------------------------------------

/// Unique identifier for a governance proposal: the 32-byte output of either
/// proposal-ID construction.
///
/// [`wire::ProposalPreimage::proposal_id`] computes the `"SCP-PROPOSAL-V2:"`
/// construction of `09-security-model.md` §9.5.2, over the context, the
/// proposer, the action bytes, `anchor_seq` and `expires_epoch`.
/// [`compute_proposal_id`] computes the retired `"SCP-PROPOSAL-V1:"`
/// construction over a timestamp, which the shipped engine still uses until
/// RCTX-043 deletes it.
pub type ProposalId = [u8; 32];

/// The retired `"SCP-PROPOSAL-V1:"` proposal ID.
///
/// `09-security-model.md` §9.5.2 replaces it with `"SCP-PROPOSAL-V2:"`. New code calls
/// [`wire::ProposalPreimage::proposal_id`]; RCTX-043 deletes this function, and
/// SCP-332 is the V2 intake.
///
/// Uses SHA-256 with a domain separator and length-prefixed variable-length
/// fields. Fixed-width fields (timestamp) need no prefix.
///
/// **Canonicalization:** The `action_bytes` parameter is the RFC 8785 JCS form
/// of the action under [`crate::jcs::IntegerBound::Exact`], which is what the
/// shipped V1 engine hashes. JCS is used — not
/// `MessagePack` — because `GovernanceAction` is a complex enum whose
/// serialized form must be deterministic across all SDK implementations
/// (Rust, Python, TypeScript, Kotlin, Swift). `MessagePack` has no canonical
/// form standard. This is consistent with all other cross-implementation
/// canonical hashing in the protocol: handle outlet signing (§22), app
/// declarations (§8), DID documents (§18), and
/// `ParentGovernanceConfig::content_hash()` in nesting.rs. See §9.5.2.
#[must_use]
pub fn compute_proposal_id(
    context_id: &str,
    proposer_did: &DID,
    action_bytes: &[u8],
    timestamp: u64,
) -> ProposalId {
    let mut hasher = Sha256::new();
    hasher.update(b"SCP-PROPOSAL-V1:");
    // Length-prefix closure for variable-length fields. Field values (DIDs,
    // context IDs) are short strings; truncation is not a concern.
    #[allow(clippy::cast_possible_truncation)]
    let length_prefix = |hasher: &mut Sha256, bytes: &[u8]| {
        hasher.update((bytes.len() as u32).to_be_bytes());
        hasher.update(bytes);
    };
    length_prefix(&mut hasher, context_id.as_bytes());
    length_prefix(&mut hasher, proposer_did.as_ref().as_bytes());
    length_prefix(&mut hasher, action_bytes);
    hasher.update(timestamp.to_be_bytes());
    let result = hasher.finalize();
    let mut id = [0u8; 32];
    id.copy_from_slice(&result);
    id
}

// ---------------------------------------------------------------------------
// Vote signing
// ---------------------------------------------------------------------------

/// Domain separator prepended to the vote hash input to prevent
/// cross-protocol signature confusion. Because the same Ed25519 key may be
/// used for multiple signing purposes (envelope, UCAN, DID auth, votes),
/// a unique prefix ensures that a signature produced for one purpose can
/// never be replayed as valid in another.
const VOTE_DOMAIN_SEPARATOR: &[u8] = b"SCP-VOTE-V1:";

/// The retired `"SCP-VOTE-V1:"` vote hash.
///
/// `09-security-model.md` §9.5.2 replaces it with `"SCP-VOTE-V2:"`. New code calls
/// [`wire::VotePreimage::digest`]; RCTX-043 deletes this function, and SCP-332
/// is the V2 intake.
///
/// Uses SHA-256 with a domain separator and length-prefixed fields:
/// ```text
/// SHA-256(VOTE_DOMAIN_SEPARATOR
///         || proposal_id (32 bytes, fixed-length)
///         || len(voter_did) as u32 BE || voter_did
///         || len(vote_json) as u32 BE || vote_json
///         || timestamp BE)
/// ```
///
/// `proposal_id` is included first (after the domain separator) to bind
/// the vote signature to a specific proposal, preventing cross-proposal
/// replay attacks.
///
/// Length prefixes prevent ambiguity when concatenating variable-length fields.
///
/// The voter signs this digest through its signer (ADR-049 Decision 7a), and
/// [`verify_vote`] checks the signature over it.
///
/// # Errors
///
/// Returns [`GovernanceError::SerializationFailed`] if the vote type cannot
/// be serialized.
#[allow(clippy::similar_names)] // voter_did_bytes vs vote_type_bytes are semantically distinct
pub fn vote_signing_digest(
    proposal_id: &ProposalId,
    voter_did: &str,
    vote: &VoteType,
    timestamp: u64,
) -> Result<[u8; 32], GovernanceError> {
    // RFC 8785 JCS canonical serialization for cross-implementation
    // deterministic vote hashing (§9.5.2). Both vote_type and action_bytes
    // (in compute_proposal_id) use JCS — not MessagePack — for canonical
    // hashing. See compute_proposal_id() doc comment for full rationale.
    let vote_type_bytes = crate::jcs::to_vec(vote, crate::jcs::IntegerBound::Exact)
        .map_err(GovernanceError::SerializationFailed)?;

    let voter_did_bytes = voter_did.as_bytes();

    let mut hasher = Sha256::new();
    hasher.update(VOTE_DOMAIN_SEPARATOR);
    // Proposal ID (32-byte SHA-256 hash, fixed-length — no length prefix needed).
    hasher.update(proposal_id);
    // Length-prefixed voter DID.
    #[allow(clippy::cast_possible_truncation)] // DID strings are always < 4 GiB
    let voter_len = voter_did_bytes.len() as u32;
    hasher.update(voter_len.to_be_bytes());
    hasher.update(voter_did_bytes);
    // Length-prefixed vote type.
    #[allow(clippy::cast_possible_truncation)] // serialized VoteType is a few bytes
    let vote_len = vote_type_bytes.len() as u32;
    hasher.update(vote_len.to_be_bytes());
    hasher.update(&vote_type_bytes);
    // Timestamp.
    hasher.update(timestamp.to_be_bytes());
    Ok(hasher.finalize().into())
}

/// Assembles the [`SignedVote`] for a signature the voter produced over
/// [`vote_signing_digest`] of the proposal id, voter DID, vote and timestamp.
///
/// The engine that records the vote verifies the signature, so a caller
/// cannot make an engine count a vote by assembling one here.
#[must_use]
pub fn signed_vote(
    vote: &VoteType,
    voter_did: &DID,
    timestamp: u64,
    signature: [u8; 64],
) -> SignedVote {
    SignedVote {
        voter_did: voter_did.clone(),
        vote: vote.clone(),
        timestamp,
        signature: signature.to_vec(),
        rule: VoteRule::Ed25519,
    }
}

/// Creates a signed vote with a local Ed25519 key, for tests.
///
/// Production signs [`vote_signing_digest`] through the voter's signer and
/// assembles the vote with [`signed_vote`].
///
/// # Errors
///
/// Returns [`GovernanceError::SerializationFailed`] if the vote type cannot
/// be serialized.
#[cfg(any(test, feature = "testing"))]
pub fn sign_vote(
    proposal_id: &ProposalId,
    vote: &VoteType,
    voter_did: &str,
    timestamp: u64,
    signing_key: &ed25519_dalek::SigningKey,
) -> Result<SignedVote, GovernanceError> {
    let digest = vote_signing_digest(proposal_id, voter_did, vote, timestamp)?;
    let signature = ed25519_dalek::Signer::sign(signing_key, &digest);
    Ok(signed_vote(
        vote,
        &DID::from(voter_did),
        timestamp,
        signature.to_bytes(),
    ))
}

/// Resolves `did`'s `#active` key, the key every vote verifies against.
///
/// Votes resolve `#active`, the one operational role ADR-063 leaves an
/// identity.
fn resolve_voter_key(
    key_resolver: &KeyResolver,
    did: &DID,
) -> Result<ed25519_dalek::VerifyingKey, GovernanceError> {
    key_resolver(did, SigningKeyId::Active).ok_or_else(|| GovernanceError::UnknownVoter {
        did: did.to_string(),
    })
}

/// The digest `voter` signs for `vote` at `context.now`.
///
/// Resolves the voter's key first, so a voter with no resolvable key fails
/// with `UnknownVoter` before anyone is asked to sign.
///
/// # Errors
///
/// `UnknownVoter` when the voter's key does not resolve, or
/// `SerializationFailed` when the vote type cannot be serialized.
pub(super) fn vote_sign_digest(
    key_resolver: &KeyResolver,
    proposal_id: &ProposalId,
    voter: &DID,
    vote: &VoteType,
    context: &GovernanceContext,
) -> Result<[u8; 32], GovernanceError> {
    resolve_voter_key(key_resolver, voter)?;
    vote_signing_digest(proposal_id, voter.as_ref(), vote, context.now)
}

/// Checks that `vote` is `voter`'s `expected` vote on `proposal_id`, cast at
/// `context.now`, and that its signature verifies against the voter's
/// `#active` key.
///
/// # Errors
///
/// `InvalidSignature` when the voter, the vote or the timestamp differs from
/// the call, or when the signature does not verify; `UnknownVoter` when the
/// voter's key does not resolve.
pub(super) fn check_signed_vote(
    key_resolver: &KeyResolver,
    proposal_id: &ProposalId,
    voter: &DID,
    expected: &VoteType,
    context: &GovernanceContext,
    vote: &SignedVote,
) -> Result<(), GovernanceError> {
    let invalid = || GovernanceError::InvalidSignature {
        voter_did: voter.to_string(),
        proposal_id: hex::encode(proposal_id),
    };
    if vote.voter_did != *voter || vote.vote != *expected || vote.timestamp != context.now {
        return Err(invalid());
    }
    let key = resolve_voter_key(key_resolver, voter)?;
    verify_vote(proposal_id, vote, &key).map_err(|_| invalid())
}

/// Checks that a proposer vote is present exactly when the engine's
/// [`ProposeIntent`] asks for one, and returns it.
///
/// # Errors
///
/// `ProposerVoteMismatch` when the presence differs from the intent.
pub(super) fn proposer_vote_for(
    intent: &ProposeIntent,
    proposer_vote: Option<SignedVote>,
) -> Result<Option<SignedVote>, GovernanceError> {
    let expected_signed = matches!(intent, ProposeIntent::SignApproval { .. });
    if expected_signed == proposer_vote.is_some() {
        Ok(proposer_vote)
    } else {
        Err(GovernanceError::ProposerVoteMismatch { expected_signed })
    }
}

/// Drops `voter`'s votes from every proposal of `proposals` whose status is
/// `Pending` or `Approved`, the one body of every engine's
/// [`GovernanceEngine::discard_votes_of_departed_member`].
pub(super) fn discard_member_votes_in(
    proposals: &mut HashMap<ProposalId, GovernanceProposal>,
    voter: &DID,
) {
    for proposal in proposals.values_mut() {
        if matches!(
            proposal.status,
            ProposalStatus::Pending | ProposalStatus::Approved
        ) {
            proposal.approvals.retain(|v| v.voter_did != *voter);
            proposal.rejections.retain(|v| v.voter_did != *voter);
        }
    }
}

/// Marks the `Pending` or `Approved` proposal `proposal_id` of `proposals`
/// `Invalidated`, the one body of every engine's
/// [`GovernanceEngine::invalidate_proposal`].
///
/// # Errors
///
/// The errors of [`end_unexecuted_in`].
pub(super) fn invalidate_in(
    proposals: &mut HashMap<ProposalId, GovernanceProposal>,
    proposal_id: &ProposalId,
    reason: String,
) -> Result<Vec<GovernanceEvent>, GovernanceError> {
    end_unexecuted_in(
        proposals,
        proposal_id,
        ProposalStatus::Invalidated { reason },
    )
}

/// Marks the `Pending` or `Approved` proposal `proposal_id` of `proposals`
/// `Expired`, the one body of every engine's
/// [`GovernanceEngine::expire_proposal`].
///
/// # Errors
///
/// The errors of [`end_unexecuted_in`].
pub(super) fn expire_in(
    proposals: &mut HashMap<ProposalId, GovernanceProposal>,
    proposal_id: &ProposalId,
) -> Result<Vec<GovernanceEvent>, GovernanceError> {
    end_unexecuted_in(proposals, proposal_id, ProposalStatus::Expired)
}

/// Gives the `Pending` or `Approved` proposal `proposal_id` of `proposals`
/// the terminal `status`, which ends it unexecuted.
///
/// # Errors
///
/// `ProposalNotFound` when `proposals` lacks the id, `ProposalNotPending` when
/// the proposal is neither `Pending` nor `Approved`.
fn end_unexecuted_in(
    proposals: &mut HashMap<ProposalId, GovernanceProposal>,
    proposal_id: &ProposalId,
    status: ProposalStatus,
) -> Result<Vec<GovernanceEvent>, GovernanceError> {
    let proposal =
        proposals
            .get_mut(proposal_id)
            .ok_or_else(|| GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            })?;
    if !matches!(
        proposal.status,
        ProposalStatus::Pending | ProposalStatus::Approved
    ) {
        return Err(GovernanceError::ProposalNotPending {
            status: format!("{:?}", proposal.status),
        });
    }
    proposal.status = status.clone();
    Ok(vec![GovernanceEvent::ProposalResolved {
        proposal_id: *proposal_id,
        status,
    }])
}

/// The proposal id for `proposer`'s `action` at `context.now`.
///
/// RFC 8785 JCS canonical serialization makes the id deterministic across
/// every SDK language (§9.5.2); see [`compute_proposal_id`].
///
/// # Errors
///
/// `SerializationFailed` when the action cannot be serialized.
pub(super) fn proposal_id_for(
    proposer: &DID,
    action: &GovernanceAction,
    context: &GovernanceContext,
) -> Result<ProposalId, GovernanceError> {
    let action_bytes = crate::jcs::to_vec(action, crate::jcs::IntegerBound::Exact)
        .map_err(GovernanceError::SerializationFailed)?;
    Ok(compute_proposal_id(
        &context.context_id,
        proposer,
        &action_bytes,
        context.now,
    ))
}

/// Verifies the Ed25519 signature on a signed vote.
///
/// Recomputes the canonical hash from the vote's fields using the same
/// domain separator and layout as [`vote_signing_digest`], then verifies the
/// signature against the provided public key.
///
/// # Errors
///
/// Returns [`GovernanceError::VerificationFailed`] if:
/// - The signature bytes are not exactly 64 bytes.
/// - The signature does not match the recomputed hash.
/// - The vote type cannot be serialized for hash recomputation.
/// - The vote's rule is not [`VoteRule::Ed25519`], so an engine never
///   records a vote it verified under Ed25519 as a tree-key vote.
pub fn verify_vote(
    proposal_id: &ProposalId,
    vote: &SignedVote,
    voter_public_key: &ed25519_dalek::VerifyingKey,
) -> Result<(), GovernanceError> {
    if vote.rule != VoteRule::Ed25519 {
        return Err(GovernanceError::VerificationFailed(
            "the vote names the tree-key rule, not Ed25519".to_owned(),
        ));
    }
    let hash = vote_signing_digest(
        proposal_id,
        vote.voter_did.as_ref(),
        &vote.vote,
        vote.timestamp,
    )?;

    let sig_bytes: [u8; 64] = vote.signature.as_slice().try_into().map_err(|_| {
        GovernanceError::VerificationFailed(format!(
            "signature must be 64 bytes, got {}",
            vote.signature.len()
        ))
    })?;

    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

    voter_public_key
        .verify_strict(&hash, &signature)
        .map_err(|e| GovernanceError::VerificationFailed(e.to_string()))
}

/// Verifies all vote signatures in a governance proposal.
///
/// Checks every vote in the proposal's `approvals` and `rejections` lists
/// under the rule it was recorded on. This function should be called after
/// deserializing a proposal from untrusted input (persistence or network
/// sync) to ensure that no vote signatures have been tampered with.
///
/// A [`VoteRule::Ed25519`] vote verifies under the key `key_resolver` maps
/// the voter's DID to. A [`VoteRule::InGroup`] vote verifies as
/// [`in_group::verify_vote_in_group`] verified it, in `context_id` under
/// the sender leaf's `signature_key` in `maps`, the verifier's own leaf
/// maps, at the MLS epoch, sender leaf and governance epoch of its
/// acceptance record in `acceptances`. `acceptances` holds the
/// [`in_group::VerifiedVote`] verdicts the caller kept when it accepted
/// each vote from the MLS message that carried it; only
/// [`in_group::verify_vote_in_group`] builds one. No epoch, leaf or key the
/// stored vote carries is read.
///
/// A tree-key vote therefore re-verifies only in the process that still
/// holds its acceptance record. A restarted process, or a member that
/// received the proposal by sync, holds no record for it and refuses it
/// with [`GovernanceError::VoteAcceptanceMissing`].
///
/// # Errors
///
/// Returns [`GovernanceError::VerificationFailed`] if any vote signature is
/// invalid, if a voter's public key cannot be resolved, or if an in-group
/// vote's leaf is not in `maps`;
/// [`GovernanceError::VoteAcceptanceMissing`] if a tree-key vote has no
/// acceptance record in `acceptances`;
/// [`GovernanceError::VotingWindowExpired`] if a tree-key vote's
/// `expires_epoch` lies below the governance epoch its record names
/// (`05-contexts.md` §5.9.1 check 4).
pub fn verify_proposal_votes<F>(
    proposal: &GovernanceProposal,
    context_id: &str,
    maps: &crate::context::tree_key::LeafMaps,
    acceptances: &[in_group::VerifiedVote],
    key_resolver: F,
) -> Result<(), GovernanceError>
where
    F: Fn(&DID) -> Option<ed25519_dalek::VerifyingKey>,
{
    for vote in proposal.approvals.iter().chain(&proposal.rejections) {
        match vote.rule {
            VoteRule::Ed25519 => {
                let vk = key_resolver(&vote.voter_did).ok_or_else(|| {
                    GovernanceError::VerificationFailed(format!(
                        "cannot resolve public key for voter {}",
                        vote.voter_did
                    ))
                })?;
                verify_vote(&proposal.proposal_id, vote, &vk)?;
            }
            VoteRule::InGroup { .. } => {
                verify_stored_in_group(&proposal.proposal_id, context_id, maps, acceptances, vote)?;
            }
        }
    }
    Ok(())
}

/// Verifies `vote`, a stored vote on `proposal_id` that a tally recorded
/// under [`VoteRule::InGroup`], against the verifier's own leaf maps at the
/// MLS epoch, sender leaf and governance epoch of its acceptance record in
/// `acceptances`, as [`in_group::verify_vote_in_group`] verified it when it
/// was recorded.
///
/// # Errors
///
/// [`GovernanceError::VoteAcceptanceMissing`] when no record in
/// `acceptances` names this vote;
/// [`GovernanceError::VotingWindowExpired`] when its `expires_epoch` lies
/// below the record's governance epoch;
/// [`GovernanceError::VerificationFailed`] when the stored voter is not an
/// identifier, the signature is longer than 4,730 bytes, or
/// [`in_group::verify_vote_in_group`] refuses it.
fn verify_stored_in_group(
    proposal_id: &ProposalId,
    context_id: &str,
    maps: &crate::context::tree_key::LeafMaps,
    acceptances: &[in_group::VerifiedVote],
    vote: &SignedVote,
) -> Result<(), GovernanceError> {
    let VoteRule::InGroup {
        leaf_key_hash,
        expires_epoch,
    } = vote.rule
    else {
        return Err(GovernanceError::VerificationFailed(
            "the vote was not recorded under the tree-key rule".to_owned(),
        ));
    };
    let failed = |reason: &str| {
        GovernanceError::VerificationFailed(format!(
            "tree-key vote of {}: {reason}",
            vote.voter_did
        ))
    };
    let choice = choice_of(&vote.vote);
    let accepted = acceptances
        .iter()
        .find(|accepted| {
            accepted.proposal_id() == proposal_id
                && accepted.context_id() == context_id
                && *accepted.voter() == vote.voter_did
                && accepted.choice() == choice
                && accepted.signature().as_bytes() == vote.signature.as_slice()
                && *accepted.leaf_key_hash() == leaf_key_hash
                && accepted.expires_epoch() == expires_epoch
        })
        .ok_or_else(|| GovernanceError::VoteAcceptanceMissing {
            voter_did: vote.voter_did.to_string(),
            proposal_id: hex::encode(proposal_id),
        })?;
    if expires_epoch < accepted.governance_epoch() {
        return Err(GovernanceError::VotingWindowExpired {
            id: hex::encode(proposal_id),
        });
    }
    let record = wire::VoteRecord {
        voter_did: <scp_did::Identifier as std::str::FromStr>::from_str(vote.voter_did.as_ref())
            .map_err(|_| failed("the voter is not an identifier"))?,
        vote: choice,
        leaf_key_hash,
        expires_epoch,
        signature: wire::LeafSignature::new(vote.signature.clone())
            .map_err(|_| failed("the signature is not a composite signature's length"))?,
    };
    in_group::verify_vote_in_group(
        &record,
        proposal_id,
        context_id,
        maps,
        accepted.at(),
        accepted.governance_epoch(),
    )
    .map(|_| ())
    .map_err(|e| failed(&e.to_string()))
}

/// The `"SCP-VOTE-V2:"` choice of an approve or reject vote.
const fn choice_of(vote: &VoteType) -> wire::VoteChoice {
    match vote {
        VoteType::Approve => wire::VoteChoice::Approve,
        VoteType::Reject => wire::VoteChoice::Reject,
    }
}

impl in_group::VerifiedVote {
    /// The signed vote a tally records, when this is an `expected` vote on
    /// `proposal_id` in `context`, cast at `context.now`. The stored vote
    /// records the tree-key rule it was accepted on
    /// ([`VoteRule::InGroup`]) and only the fields its signature covers;
    /// [`verify_proposal_votes`] checks it under that rule at the epoch,
    /// leaf and governance epoch this verdict, its acceptance record, holds.
    ///
    /// # Errors
    ///
    /// [`GovernanceError::InvalidSignature`] when the vote was verified for
    /// another proposal or another context, or carries another choice;
    /// [`GovernanceError::VotingWindowExpired`] when its `expires_epoch`
    /// lies below the `governance_epoch` of the message that carried it
    /// (`05-contexts.md` §5.9.1 check 4).
    pub(crate) fn into_signed(
        self,
        proposal_id: &ProposalId,
        expected: &VoteType,
        context: &GovernanceContext,
    ) -> Result<SignedVote, GovernanceError> {
        if self.proposal_id() != proposal_id
            || self.choice() != choice_of(expected)
            || self.context_id() != context.context_id
        {
            return Err(GovernanceError::InvalidSignature {
                voter_did: self.voter().to_string(),
                proposal_id: hex::encode(proposal_id),
            });
        }
        if self.expires_epoch() < self.governance_epoch() {
            return Err(GovernanceError::VotingWindowExpired {
                id: hex::encode(proposal_id),
            });
        }
        Ok(SignedVote {
            voter_did: self.voter().clone(),
            vote: expected.clone(),
            timestamp: context.now,
            signature: self.signature().as_bytes().to_vec(),
            rule: VoteRule::InGroup {
                leaf_key_hash: *self.leaf_key_hash(),
                expires_epoch: self.expires_epoch(),
            },
        })
    }
}

// ---------------------------------------------------------------------------
// GovernanceAction
// ---------------------------------------------------------------------------

/// Scope of cryptographic access revocation (§5.9, ADR-031).
///
/// Determines whether revocation targets read access, write access, or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccessScope {
    /// Revoke read access only.
    Read,
    /// Revoke write access only.
    Write,
    /// Revoke both read and write access.
    Both,
}

// ---------------------------------------------------------------------------
// PruningPolicy (ADR-030 §6)
// ---------------------------------------------------------------------------

/// Time-based pruning configuration (ADR-030 §2a).
///
/// Protocol minimum: 30 days (2,592,000 seconds). Contexts may set higher.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeBasedPolicy {
    /// Minimum age (seconds) before an event becomes prunable.
    pub retention_secs: u64,
}

/// Size-based pruning configuration (ADR-030 §2b).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeBasedPolicy {
    /// Maximum number of events to retain locally.
    pub max_event_count: u64,
    /// Maximum total storage bytes for event log data.
    pub max_storage_bytes: u64,
}

/// Event-type retention multipliers (ADR-030 §2c).
///
/// Structural events (governance, membership) are retained longer than
/// operational events (messages, outlet invocations).
///
/// Multipliers are expressed in basis points where 10000 = 1.0x multiplier.
/// E.g. 30000 = 3.0x.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventTypeRetention {
    /// Basis points where 10000 = 1.0x multiplier. E.g. 30000 = 3.0x.
    /// Default: 30000 (3.0x).
    pub structural_retention_multiplier: u32,
    /// Basis points where 10000 = 1.0x multiplier. E.g. 30000 = 3.0x.
    /// Default: 10000 (1.0x).
    pub operational_retention_multiplier: u32,
}

/// Checkpoint creation schedule (ADR-030 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointSchedule {
    /// Create a checkpoint every N events. Default: 10,000.
    pub event_interval: u64,
    /// Create a checkpoint every N seconds. Default: 86,400 (24 hours).
    pub time_interval_secs: u64,
    /// Minimum events since last checkpoint before a new one is created.
    /// Default: 100.
    pub min_events_since_last: u64,
}

// ---------------------------------------------------------------------------
// Checkpoint cosignature types (ADR-031 §9)
// ---------------------------------------------------------------------------

/// A cosigned checkpoint from a governance quorum member (ADR-031 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignedCheckpoint {
    /// The DID of the signer.
    pub signer_did: DID,
    /// Ed25519 signature over the checkpoint hash (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// Attestation status for a checkpoint (ADR-031 §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointAttestationStatus {
    /// Checkpoint has full governance quorum cosignatures.
    FullyAttested,
    /// Checkpoint valid with creator's signature only (insufficient cosignatures).
    PartiallyAttested,
}

/// Context checkpoint with governance cosignatures (ADR-031 §9, ADR-030 §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextCheckpoint {
    /// Sequence number in the event log.
    pub checkpoint_seq: u64,
    /// Merkle root at this sequence number.
    pub merkle_root: [u8; 32],
    /// Number of events included in this checkpoint.
    pub event_count: u64,
    /// Hash of the last event before this checkpoint.
    pub last_event_hash: [u8; 32],
    /// Deterministic hash of the context state snapshot.
    pub state_snapshot_hash: [u8; 32],
    /// Timestamp when checkpoint was created.
    pub created_at: u64,
    /// Creator's DID and signature.
    pub creator_did: DID,
    /// Creator's Ed25519 signature over checkpoint data (64 bytes).
    #[serde(with = "serde_bytes")]
    pub creator_signature: Vec<u8>,
    /// Governance quorum cosignatures (ADR-031 §9).
    /// Empty for `SingleAdmin` contexts, populated for multi-admin contexts.
    pub cosignatures: Vec<CosignedCheckpoint>,
    /// Attestation status based on cosignature quorum.
    pub attestation_status: CheckpointAttestationStatus,
}

/// Pruning policy for a context's event log (ADR-030 §6).
///
/// Set at context creation or modified via governance. Included in
/// publicly visible metadata (§5.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruningPolicy {
    /// Time-based pruning. `None` = no time-based pruning.
    pub time_based: Option<TimeBasedPolicy>,
    /// Size-based pruning. `None` = no size-based pruning.
    pub size_based: Option<SizeBasedPolicy>,
    /// Event-type retention multipliers.
    pub event_type_retention: EventTypeRetention,
    /// Checkpoint creation schedule.
    pub checkpoint_schedule: CheckpointSchedule,
    /// Whether members may request full log history from peers.
    pub allow_full_history_requests: bool,
}

impl Default for PruningPolicy {
    fn default() -> Self {
        Self {
            time_based: None,
            size_based: None,
            event_type_retention: EventTypeRetention {
                structural_retention_multiplier: 30_000,
                operational_retention_multiplier: 10_000,
            },
            checkpoint_schedule: CheckpointSchedule {
                event_interval: 10_000,
                time_interval_secs: 86_400,
                min_events_since_last: 100,
            },
            allow_full_history_requests: true,
        }
    }
}

// ---------------------------------------------------------------------------
// ConflictResolution (ADR-031 §7)
// ---------------------------------------------------------------------------

/// Governance-level conflict resolution for simultaneous-commit scenarios
/// (ADR-031 §7).
///
/// When two conflicting proposals land at the same event log sequence,
/// governance enters a freeze. A `ResolveConflict` action with this payload
/// specifies how to lift the freeze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictResolution {
    /// Accept one proposal, invalidate the other.
    AcceptProposal {
        /// The winning proposal ID.
        winner_id: ProposalId,
    },
    /// Invalidate both proposals, return to pre-proposal state.
    InvalidateBoth,
}

// ---------------------------------------------------------------------------
// Deadlock recovery types (ADR-031 §10)
// ---------------------------------------------------------------------------

/// Actions that can be taken during deadlock recovery (ADR-031 §10).
///
/// These modify governance parameters without changing the model type.
/// Used by `ReconfigureGovernance`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceReconfigAction {
    /// Remove an inactive signer (Threshold model).
    RemoveInactiveSigner {
        /// The DID of the inactive signer.
        did: DID,
    },
    /// Reduce the threshold (Threshold model). New value must be
    /// >= 1 and <= remaining active signers.
    ReduceThreshold {
        /// The new threshold value.
        new_threshold: u32,
    },
}

/// Justification for a deadlock recovery action (ADR-031 §10).
///
/// Attached to `ReconfigureGovernance` to record evidence of deadlock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadlockJustification {
    /// DIDs that are unavailable.
    pub unavailable_dids: Vec<DID>,
    /// Evidence of unavailability: (DID, consecutive missed voting windows).
    pub missed_windows: Vec<(DID, u32)>,
    /// Timestamp of deadlock detection (Unix seconds).
    pub detected_at: u64,
}

// ---------------------------------------------------------------------------
// GovernanceAction
// ---------------------------------------------------------------------------

/// Typed governance actions (ADR-031 §2). Every governance change is one of
/// these variants.
///
/// The governance engine evaluates proposals containing these actions. This
/// covers: membership, roles, settings, ceiling, content access, outlet
/// interfaces, pruning, conflict resolution, and deadlock recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GovernanceAction {
    /// Add a member to the context with a specified role.
    AddMember {
        /// The DID of the member to add.
        did: DID,
        /// The role to assign to the new member.
        role: String,
    },
    /// MLS ejection — irreversible, governance only.
    ///
    /// Session-approved name (B1): corresponds to
    /// [`EnforcementSeverity::RemoveMember`](crate::trust::consequence::EnforcementSeverity::RemoveMember).
    RemoveMember {
        /// The DID of the member to eject.
        did: DID,
        /// Optional reason for ejection.
        reason: Option<String>,
    },
    /// Change a member's role.
    ChangeRole {
        /// The DID of the member whose role is changing.
        did: DID,
        /// The new role to assign.
        new_role: String,
    },
    /// Register a new outlet in the context.
    RegisterOutlet {
        /// The terms of the outlet registration.
        // Stub — see SCP-342: the action carries terms where spec 05 §5.4
        // makes it carry the signed registration header; members verify a
        // signed body once SCP-342 replaces this path.
        registration: Box<OutletRegistrationTerms>,
    },
    /// Remove a outlet from the context.
    RemoveOutlet {
        /// The identifier of the outlet to remove.
        outlet_id: OutletId,
    },
    /// Modify the capability ceiling (only if `ceiling_policy` is `Governed`).
    ModifyCeiling {
        /// The new capability ceiling to apply.
        new_ceiling: Vec<Capability>,
    },
    /// Close the context.
    CloseContext {
        /// Optional reason for closure.
        reason: Option<String>,
    },
    /// Extend context TTL (requires unanimous consent per spec section 5.10).
    ExtendTtl {
        /// Additional seconds to add to the context TTL.
        additional_secs: u64,
    },
    /// Transfer single-admin authority (`SingleAdmin` model only).
    TransferAdmin {
        /// The DID of the new admin.
        new_admin: DID,
    },
    /// Create a child context (`05-contexts.md` §5.13.3). The action
    /// carries only `match_hash`; the proposal record carries the
    /// `child_params` it hashes (§5.9.1 item 7), and a proposer builds the
    /// action from them with [`ProposalInput::create_child_context`].
    CreateChildContext {
        /// SHA-256("SCP-CHILD-MATCH-V1:" ‖ `child_params`)
        /// ([`child_params::ChildParams::match_hash`]), in `action_bytes`
        /// the JSON string of its lowercase hexadecimal (§5.9.1).
        #[serde(with = "crate::identity::scpid::hex_serde_32")]
        match_hash: [u8; 32],
    },
    /// Suspend specific capabilities for a member (application-level gate
    /// block).
    ///
    /// Session-approved name (B1): corresponds to
    /// [`EnforcementSeverity::SuspendCapability`](crate::trust::consequence::EnforcementSeverity::SuspendCapability).
    SuspendCapability {
        /// The DID of the member whose capabilities are suspended.
        did: DID,
        /// The capabilities to suspend.
        capabilities: Vec<Capability>,
    },
    /// Suspend ALL member capabilities (application-level enforcement).
    ///
    /// Session-approved name (B1): corresponds to
    /// [`EnforcementSeverity::SuspendAccess`](crate::trust::consequence::EnforcementSeverity::SuspendAccess).
    SuspendAccess {
        /// The DID of the member whose full capability set is suspended.
        did: DID,
    },
    /// Cryptographic revocation — destroy keys. Forward-restore only.
    ///
    /// Session-approved name (B1): corresponds to
    /// [`EnforcementSeverity::RevokeAccess`](crate::trust::consequence::EnforcementSeverity::RevokeAccess).
    RevokeAccess {
        /// The DID whose access is revoked.
        did: DID,
        /// The scope of access to revoke (read, write, or both).
        access: AccessScope,
    },
    /// Restore suspended capabilities or forward-restore after revocation.
    RestoreAccess {
        /// The DID whose access is restored.
        did: DID,
        /// The capabilities to restore.
        capabilities: Vec<Capability>,
    },
    /// Modify the context's event log pruning policy (ADR-030 §6).
    ModifyPruningPolicy {
        /// The new pruning policy to apply.
        new_policy: PruningPolicy,
    },
    /// Add a signer to the threshold set (Threshold model only, ADR-031 §4b).
    AddSigner {
        /// The DID of the new signer.
        did: DID,
    },
    /// Remove a signer from the threshold set (Threshold model only, ADR-031 §4b).
    RemoveSigner {
        /// The DID of the signer to remove.
        did: DID,
    },
    /// Modify the threshold value (Threshold model only, ADR-031 §4b).
    ///
    /// New value must be >= 1 and <= the number of signers.
    ModifyThreshold {
        /// The new threshold value.
        new_threshold: u32,
    },
    /// Establish a outlet interface with another context (§6.2).
    EstablishOutletInterface {
        /// The outlet interface to establish.
        interface: OutletInterface,
    },
    /// Governance-triggered member reset (ADR-029, Tier 3).
    ///
    /// Forces a group state reset for the target member. Invalidates any
    /// pending proposals. The member must re-sync after the reset.
    ResetMember {
        /// The DID of the member to reset.
        did: DID,
        /// Reason for the reset.
        reason: String,
    },
    /// Resolve a governance conflict (ADR-031 §7).
    ///
    /// Used when two conflicting proposals land at the same event log
    /// sequence. Exempt from governance freeze — this is the designated
    /// mechanism for lifting the freeze.
    ResolveConflict {
        /// The first conflicting proposal ID.
        proposal_a: ProposalId,
        /// The second conflicting proposal ID.
        proposal_b: ProposalId,
        /// How to resolve the conflict.
        resolution: ConflictResolution,
    },
    /// Promote a context from ephemeral to persistent (§5.10).
    ///
    /// Requires unanimous consent from ALL current members regardless of
    /// governance model — protocol-level override enforced by
    /// `ContextManager`.
    PromoteContext,
    /// Context-wide content key rotation (§9.17, ADR-038).
    ///
    /// Not DID-targeted — rotates keys for all members. Use after compromise
    /// detection, bulk revocations, or periodic key hygiene.
    RotateContentKeys {
        /// Optional reason for the rotation.
        reason: Option<String>,
    },
    /// Deadlock recovery: modify governance parameters without changing model
    /// type (ADR-031 §10).
    ///
    /// Under `Threshold`, takes the fallback quorum (majority of the active
    /// signers, at least 2) only when fewer than `threshold` signers are
    /// members holding a current leaf in the receiver's state; the
    /// `justification` narrows no count (spec 07 §7.3.1.1, the approval
    /// table). 48-hour voting window.
    ReconfigureGovernance {
        /// The reconfiguration actions to apply.
        changes: Vec<GovernanceReconfigAction>,
        /// Justification for the deadlock recovery.
        justification: DeadlockJustification,
    },
    /// Set or update the context's economic policy (§19.3, ADR-033).
    ///
    /// Requires the economic policy to not be locked. If the new policy has
    /// `locked: true`, the policy becomes immutable after this action.
    SetEconomicPolicy {
        /// The new economic policy to apply.
        policy: EconomicPolicy,
    },
    /// Approve a spending authorization for a member (§19.5, ADR-033).
    ///
    /// Grants the specified member permission to spend up to `amount` in the
    /// context's currency. The `purpose` field documents the reason for the
    /// spend authorization.
    ApproveSpend {
        /// The DID of the member authorized to spend.
        spender: DID,
        /// The maximum amount authorized.
        amount: Amount,
        /// Human-readable purpose for the spending authorization.
        purpose: String,
    },
    /// Lock the context's economic policy, making it immutable (§19.3).
    ///
    /// Once locked, the economic policy cannot be changed through governance.
    /// The lock is itself immutable: once set, it cannot be reverted.
    /// Requires an economic policy to already be set on the context.
    LockEconomicPolicy,
    /// Propose migrating this context to a new destination context (§5.11A).
    ///
    /// On approval, the source context enters a read-only grace period.
    /// If `auto_invite` is true, the initiating admin sends bulk invitations
    /// to all current members. Members accept or decline individually.
    ProposeContextMigration {
        /// Parameters for the destination context.
        new_context_params: Box<ContextParams>,
        /// Human-readable migration rationale.
        reason: String,
        /// Grace period duration in seconds. RECOMMENDED: 604,800 (7 days).
        grace_period_secs: u64,
        /// Whether to bulk-invite all current members to the destination.
        auto_invite: bool,
    },
    /// Cancel an in-progress context migration (§5.11A).
    ///
    /// Only valid while the source context is in `MigratingOut` state
    /// (during the grace period). Returns the context to `Active`.
    CancelContextMigration,
    /// Modify the Matrix Synapse–style hard rate limit configuration
    /// (D4, defense-in-depth anti-spam cap — §19.7).
    ///
    /// The hard rate limit is a token bucket layered on top of the
    /// per-DID economic escalation, enforced on messaging, join, and
    /// outlet invocation paths. Allows governance to tighten or loosen
    /// the cap in response to observed abuse patterns without having
    /// to close and recreate the context.
    ///
    /// The new config is validated at execution time (burst > 0,
    /// `refill_per_kilosec` within bounds) and applied atomically.
    /// Per-sender token bucket entries are preserved — only the
    /// refill/burst parameters change.
    ///
    /// This action is distinct from [`Self::SetEconomicPolicy`] on
    /// purpose: rate limiting is a bounded-capacity protection layer,
    /// not a pricing lever, so conflating them under a single
    /// governance action would force clients to bundle unrelated
    /// policy decisions.
    ModifyHardRateLimit {
        /// The new hard rate limit configuration.
        new_config: HardRateLimitConfig,
    },
    /// Set, change or remove the context's pseudonym rotation policy
    /// (`ContextParams.pseudonym_rotation`, 09-security-model.md §9.10.4.1;
    /// ADR-031 amendment of 2026-10-12).
    ///
    /// `None` stops every later rotation, and each member keeps the routing
    /// ID it holds. A `Some` policy must pass
    /// [`PseudonymRotationPolicy::validate`]; execution rejects one that does
    /// not. The action changes no MLS state.
    ModifyPseudonymRotationPolicy {
        /// The new value of `ContextParams.pseudonym_rotation`.
        new_policy: Option<PseudonymRotationPolicy>,
    },
}

/// Who may vote on a governance proposal, by its action
/// ([`GovernanceAction::approval_eligibility`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalEligibility {
    /// Any current member, whether or not it holds `GovernanceVote` and
    /// whether or not that capability is suspended: `ExtendTtl` and
    /// `PromoteContext`.
    AnyMember,
    /// A member the governance model counts, which holds `GovernanceVote`:
    /// every other action.
    HoldsGovernanceVote,
}

impl GovernanceAction {
    /// Whether the action executes only with an approval from every current
    /// member, in every governance model: `ExtendTtl` and `PromoteContext`
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, the approvals
    /// table; `05-contexts.md` §5.10.1 step 2). [`every_member`] decides
    /// their proposals, and no model engine holds one.
    #[must_use]
    pub const fn requires_every_member(&self) -> bool {
        matches!(self, Self::ExtendTtl { .. } | Self::PromoteContext)
    }

    /// Who may vote on a proposal of this action (`05-contexts.md` §5.9.1
    /// check 4; `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.4).
    #[must_use]
    pub const fn approval_eligibility(&self) -> ApprovalEligibility {
        if self.requires_every_member() {
            ApprovalEligibility::AnyMember
        } else {
            ApprovalEligibility::HoldsGovernanceVote
        }
    }

    /// The model table (ADR-031 §6 amendment): refuses this action when the
    /// context's governance `model` is not one the action is valid under.
    /// `AddSigner`, `RemoveSigner`, `ModifyThreshold` and
    /// `ReconfigureGovernance` change the signer set or the threshold, which
    /// only a `Threshold` model keeps; `TransferAdmin` sets `admin_did`, which
    /// only a `SingleAdmin` model keeps (ADR-031 §2, "`SingleAdmin` model
    /// only"); every other action is valid under every model. The `match`
    /// has no wildcard arm, so a new variant does not compile until it is
    /// given a row.
    ///
    /// Under `Threshold` a `ModifyCeiling` must keep `governance:vote` in the
    /// ceiling, as context creation requires: a signer votes only while it
    /// holds `GovernanceVote`, so a ceiling without it leaves no signer able
    /// to vote and the context could never govern again (ADR-031 §6).
    ///
    /// # Errors
    ///
    /// [`ContextError::GovernanceModelForbidsAction`] naming the action and
    /// the model, or [`ContextError::CeilingExcludesSignerCapability`] for a
    /// `Threshold` `ModifyCeiling` whose ceiling lacks `governance:vote`.
    pub fn check_model(&self, model: &GovernanceModelConfig) -> Result<(), ContextError> {
        if matches!(self, Self::TransferAdmin { .. })
            && !matches!(model, GovernanceModelConfig::SingleAdmin { .. })
        {
            return Err(ContextError::GovernanceModelForbidsAction {
                action: self.variant_name(),
                model: model.model_name(),
            });
        }
        let threshold_only = match self {
            Self::AddSigner { .. }
            | Self::RemoveSigner { .. }
            | Self::ModifyThreshold { .. }
            | Self::ReconfigureGovernance { .. } => true,
            Self::AddMember { .. }
            | Self::RemoveMember { .. }
            | Self::ChangeRole { .. }
            | Self::RegisterOutlet { .. }
            | Self::RemoveOutlet { .. }
            | Self::ModifyCeiling { .. }
            | Self::CloseContext { .. }
            | Self::ExtendTtl { .. }
            | Self::TransferAdmin { .. }
            | Self::CreateChildContext { .. }
            | Self::SuspendCapability { .. }
            | Self::SuspendAccess { .. }
            | Self::RevokeAccess { .. }
            | Self::RestoreAccess { .. }
            | Self::ModifyPruningPolicy { .. }
            | Self::EstablishOutletInterface { .. }
            | Self::ResetMember { .. }
            | Self::ResolveConflict { .. }
            | Self::PromoteContext
            | Self::RotateContentKeys { .. }
            | Self::SetEconomicPolicy { .. }
            | Self::ApproveSpend { .. }
            | Self::LockEconomicPolicy
            | Self::ProposeContextMigration { .. }
            | Self::CancelContextMigration
            | Self::ModifyHardRateLimit { .. }
            | Self::ModifyPseudonymRotationPolicy { .. } => false,
        };
        let model_name = match model {
            GovernanceModelConfig::Threshold { .. } => {
                // A Threshold context always holds signers, so the ceiling
                // it would move to must meet the signer-ceiling rule.
                return match self {
                    Self::ModifyCeiling { new_ceiling } => {
                        crate::context::roles::ContextRoleState::check_signer_ceiling(
                            true,
                            &crate::context::roles::CapabilityCeiling::new(
                                new_ceiling.iter().cloned(),
                            ),
                        )
                    }
                    _ => Ok(()),
                };
            }
            GovernanceModelConfig::SingleAdmin { .. }
            | GovernanceModelConfig::Majority { .. }
            | GovernanceModelConfig::Unanimity { .. } => model.model_name(),
        };
        if threshold_only {
            Err(ContextError::GovernanceModelForbidsAction {
                action: self.variant_name(),
                model: model_name,
            })
        } else {
            Ok(())
        }
    }

    /// Returns the variant name as a static string for logging and event summaries.
    #[must_use]
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::AddMember { .. } => "AddMember",
            Self::RemoveMember { .. } => "RemoveMember",
            Self::ChangeRole { .. } => "ChangeRole",
            Self::RegisterOutlet { .. } => "RegisterOutlet",
            Self::RemoveOutlet { .. } => "RemoveOutlet",
            Self::ModifyCeiling { .. } => "ModifyCeiling",
            Self::CloseContext { .. } => "CloseContext",
            Self::ExtendTtl { .. } => "ExtendTtl",
            Self::TransferAdmin { .. } => "TransferAdmin",
            Self::CreateChildContext { .. } => "CreateChildContext",
            Self::SuspendCapability { .. } => "SuspendCapability",
            Self::SuspendAccess { .. } => "SuspendAccess",
            Self::RevokeAccess { .. } => "RevokeAccess",
            Self::RestoreAccess { .. } => "RestoreAccess",
            Self::ModifyPruningPolicy { .. } => "ModifyPruningPolicy",
            Self::AddSigner { .. } => "AddSigner",
            Self::RemoveSigner { .. } => "RemoveSigner",
            Self::ModifyThreshold { .. } => "ModifyThreshold",
            Self::EstablishOutletInterface { .. } => "EstablishOutletInterface",
            Self::ResetMember { .. } => "ResetMember",
            Self::ResolveConflict { .. } => "ResolveConflict",
            Self::PromoteContext => "PromoteContext",
            Self::RotateContentKeys { .. } => "RotateContentKeys",
            Self::ReconfigureGovernance { .. } => "ReconfigureGovernance",
            Self::SetEconomicPolicy { .. } => "SetEconomicPolicy",
            Self::ApproveSpend { .. } => "ApproveSpend",
            Self::LockEconomicPolicy => "LockEconomicPolicy",
            Self::ProposeContextMigration { .. } => "ProposeContextMigration",
            Self::CancelContextMigration => "CancelContextMigration",
            Self::ModifyHardRateLimit { .. } => "ModifyHardRateLimit",
            Self::ModifyPseudonymRotationPolicy { .. } => "ModifyPseudonymRotationPolicy",
        }
    }

    /// Returns `true` if this action is unambiguously **adverse** toward its
    /// target — i.e., a punitive/capability-reducing action that should be
    /// counted in `governance_actions_against` for the H18 standing-deflation
    /// defense (`trust::participation`).
    ///
    /// This is the **single, compile-enforced source of truth** for
    /// adverseness. The `match` has **no wildcard arm on purpose**: adding a
    /// new [`GovernanceAction`] variant fails to compile until it is explicitly
    /// classified here, so a new punitive variant can never silently fall
    /// through as "not adverse" (the exact drift #2000 guards against).
    ///
    /// Only actions whose adverseness is determinable **from the action type
    /// alone** return `true`. Actions whose adverseness depends on a role delta
    /// — `ChangeRole` (a demotion is adverse, a promotion is not) and
    /// `RemoveSigner` — return `false`, so `governance_actions_against` stays a
    /// conservative LOWER BOUND that undercounts rather than over-counts (never
    /// mis-scoring a promotion or beneficial action as adverse). Beneficial
    /// actions (`RestoreAccess`, `AddMember`, …) are likewise `false`.
    #[must_use]
    pub const fn is_adverse(&self) -> bool {
        match self {
            // Punitive / capability-reducing — adverse toward the target.
            Self::RemoveMember { .. }
            | Self::SuspendCapability { .. }
            | Self::SuspendAccess { .. }
            | Self::RevokeAccess { .. }
            | Self::ResetMember { .. } => true,

            // Not adverse from the action type alone (beneficial, neutral, or
            // role-delta-dependent → conservatively excluded).
            Self::AddMember { .. }
            | Self::ChangeRole { .. }
            | Self::RegisterOutlet { .. }
            | Self::RemoveOutlet { .. }
            | Self::ModifyCeiling { .. }
            | Self::CloseContext { .. }
            | Self::ExtendTtl { .. }
            | Self::TransferAdmin { .. }
            | Self::CreateChildContext { .. }
            | Self::RestoreAccess { .. }
            | Self::ModifyPruningPolicy { .. }
            | Self::AddSigner { .. }
            | Self::RemoveSigner { .. }
            | Self::ModifyThreshold { .. }
            | Self::EstablishOutletInterface { .. }
            | Self::ResolveConflict { .. }
            | Self::PromoteContext
            | Self::RotateContentKeys { .. }
            | Self::ReconfigureGovernance { .. }
            | Self::SetEconomicPolicy { .. }
            | Self::ApproveSpend { .. }
            | Self::LockEconomicPolicy
            | Self::ProposeContextMigration { .. }
            | Self::CancelContextMigration
            | Self::ModifyHardRateLimit { .. }
            | Self::ModifyPseudonymRotationPolicy { .. } => false,
        }
    }

    /// Classifies a governance action by its [`Self::variant_name`] string,
    /// routing through the exhaustive [`Self::is_adverse`] classification.
    ///
    /// The participation read path (`trust::participation`) only has the
    /// `action_type` **string** from the decoded event payload, not the typed
    /// action. This maps that string back through the typed classifier: it
    /// builds a representative instance for the name and calls
    /// [`Self::is_adverse`], so [`Self::is_adverse`] remains the sole authority
    /// for the decision. A name matching no known adverse variant resolves to
    /// `false` (non-adverse), the documented lower-bound direction.
    #[must_use]
    pub fn is_adverse_variant_name(action_type: &str) -> bool {
        Self::adverse_representative(action_type).is_some_and(|a| a.is_adverse())
    }

    /// Builds a representative (dummy-data) instance for an action-type name so
    /// [`Self::is_adverse_variant_name`] can route a string through the typed
    /// [`Self::is_adverse`] classifier. Only the adverse variants need an arm:
    /// every other name resolves to `None` → non-adverse, which is what
    /// [`Self::is_adverse`] returns for them anyway. When you add a new
    /// **adverse** variant, [`Self::is_adverse`] (no wildcard) forces you to
    /// return `true` there; add its arm here too so the string-keyed event path
    /// counts it. The `is_adverse_variant_name_matches_is_adverse` test
    /// constructs every variant and fails until the two agree.
    fn adverse_representative(action_type: &str) -> Option<Self> {
        let did = || DID::from("did:scp:adverse-representative");
        Some(match action_type {
            "RemoveMember" => Self::RemoveMember {
                did: did(),
                reason: None,
            },
            "SuspendCapability" => Self::SuspendCapability {
                did: did(),
                capabilities: Vec::new(),
            },
            "SuspendAccess" => Self::SuspendAccess { did: did() },
            "RevokeAccess" => Self::RevokeAccess {
                did: did(),
                access: AccessScope::Both,
            },
            "ResetMember" => Self::ResetMember {
                did: did(),
                reason: String::new(),
            },
            _ => return None,
        })
    }

    /// The member the action targets: the identifier in the action's `did`
    /// field, or its `new_admin` field for `TransferAdmin`, and `None` for an
    /// action with neither (`07-trust-validation-and-capabilities.md`
    /// §7.3.1.1 step 1.6). `ApproveSpend` names a `spender`, which is neither
    /// field, so it targets no member.
    ///
    /// This one rule fills the `GovernanceActionExecuted` leaf's `target_did`
    /// (as the empty string for `None`), the `ContextEvent`'s `target_did`, and
    /// the member the consequence triggers (e.g. `WarningCount`) and the
    /// participation record attribute the action to, so the committer, every
    /// receiver deriving the leaf, and every reader of it agree. The match
    /// names every variant, so a new variant does not compile until it takes a
    /// side.
    #[must_use]
    pub const fn target_did(&self) -> Option<&DID> {
        match self {
            Self::AddMember { did, .. }
            | Self::RemoveMember { did, .. }
            | Self::ChangeRole { did, .. }
            | Self::SuspendCapability { did, .. }
            | Self::SuspendAccess { did, .. }
            | Self::RevokeAccess { did, .. }
            | Self::RestoreAccess { did, .. }
            | Self::ResetMember { did, .. }
            | Self::AddSigner { did }
            | Self::RemoveSigner { did } => Some(did),
            Self::TransferAdmin { new_admin } => Some(new_admin),
            Self::ApproveSpend { .. }
            | Self::RegisterOutlet { .. }
            | Self::RemoveOutlet { .. }
            | Self::ModifyCeiling { .. }
            | Self::CloseContext { .. }
            | Self::ExtendTtl { .. }
            | Self::CreateChildContext { .. }
            | Self::ModifyPruningPolicy { .. }
            | Self::ModifyThreshold { .. }
            | Self::EstablishOutletInterface { .. }
            | Self::ResolveConflict { .. }
            | Self::PromoteContext
            | Self::RotateContentKeys { .. }
            | Self::ReconfigureGovernance { .. }
            | Self::SetEconomicPolicy { .. }
            | Self::LockEconomicPolicy
            | Self::ProposeContextMigration { .. }
            | Self::CancelContextMigration
            | Self::ModifyHardRateLimit { .. }
            | Self::ModifyPseudonymRotationPolicy { .. } => None,
        }
    }
}

// ---------------------------------------------------------------------------
// VoteType / SignedVote
// ---------------------------------------------------------------------------

/// The type of vote cast on a proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteType {
    /// Approval vote.
    Approve,
    /// Rejection vote.
    Reject,
}

/// The rule a stored vote was accepted on, which
/// [`verify_proposal_votes`] checks it under again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoteRule {
    /// An Ed25519 signature under the voter's identity key over
    /// [`vote_signing_digest`] of the vote's fields.
    Ed25519,
    /// A composite signature under the voter's MLS leaf `signature_key` over
    /// the whole `"SCP-VOTE-V2:"` preimage (`05-contexts.md` §5.9.1;
    /// [`in_group::verify_vote_in_group`]). It holds only the vote record's
    /// fields the signature covers; the MLS epoch, sender leaf and
    /// governance epoch a verifier checks it at come from the verifier's own
    /// acceptance record ([`in_group::VerifiedVote`]), never from the stored
    /// vote.
    InGroup {
        /// The record's `leaf_key_hash`.
        leaf_key_hash: [u8; 32],
        /// The record's `expires_epoch`.
        expires_epoch: u64,
    },
}

/// A signed vote on a governance proposal.
///
/// Each vote records who voted, what they voted, when, the signature over
/// the vote content, and the rule the signature was accepted on.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedVote {
    /// The DID of the voter.
    pub voter_did: DID,
    /// The vote type (approve or reject).
    pub vote: VoteType,
    /// Unix timestamp (seconds) when the vote was cast.
    pub timestamp: u64,
    /// The signature over the vote content: Ed25519 under
    /// [`VoteRule::Ed25519`], P-256 `r ‖ s` under [`VoteRule::InGroup`].
    pub signature: Ed25519Signature,
    /// The rule the signature was accepted on.
    pub rule: VoteRule,
}

/// Outcome of an engine's pre-vote guard checks (`guard_vote`).
///
/// The guard checks (eligibility, proposal existence, pending state, deadline,
/// single-vote dedup) run **before** any signing or signature verification, so
/// that a double vote is caught as `AlreadyVoted` regardless of which key signed
/// it. Most engines only ever return [`Proceed`](PrecheckOutcome::Proceed) from
/// a successful guard. The majority engine additionally short-circuits a
/// past-deadline vote by auto-resolving the proposal **without recording a vote
/// and without signing** — that case is carried by
/// [`Resolved`](PrecheckOutcome::Resolved) so the caller returns the resolution
/// directly.
pub(super) enum PrecheckOutcome {
    /// Guards passed; the vote may be signed, verified and recorded.
    Proceed,
    /// The proposal was auto-resolved during the guard (majority past-deadline).
    /// The caller returns this status and its events directly, recording no
    /// vote and performing no signing or verification.
    Resolved((ProposalStatus, Vec<GovernanceEvent>)),
}

/// What [`GovernanceEngine::precheck_propose`] asks of the proposer before
/// [`GovernanceEngine::propose_signed`] records the proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposeIntent {
    /// The proposer signs `digest`, its implicit approval of `proposal_id` at
    /// `timestamp`, and passes the [`signed_vote`] to `propose_signed`.
    /// `SingleAdmin`, `Threshold` and `Unanimity` ask for it.
    SignApproval {
        /// The id the proposal will carry.
        proposal_id: ProposalId,
        /// The vote's timestamp, the governance context's `now`.
        timestamp: u64,
        /// [`vote_signing_digest`] of the proposer's approval.
        digest: [u8; 32],
    },
    /// The proposer casts no vote; `propose_signed` takes `None`. `Majority`
    /// asks for it.
    NoSignature {
        /// The id the proposal will carry.
        proposal_id: ProposalId,
    },
}

impl ProposeIntent {
    /// The id the proposal will carry.
    #[must_use]
    pub const fn proposal_id(&self) -> ProposalId {
        match self {
            Self::SignApproval { proposal_id, .. } | Self::NoSignature { proposal_id } => {
                *proposal_id
            }
        }
    }
}

/// What [`GovernanceEngine::precheck_vote`] asks of the voter.
#[derive(Debug, Clone)]
pub enum VoteIntent {
    /// The voter signs `digest`, its vote at `timestamp`, and passes the
    /// [`signed_vote`] to `approve_signed` or `reject_signed`.
    Sign {
        /// The vote's timestamp, the governance context's `now`.
        timestamp: u64,
        /// [`vote_signing_digest`] of the vote.
        digest: [u8; 32],
    },
    /// The precheck resolved the proposal (`Majority` past its deadline). No
    /// vote is recorded and nothing is signed; the caller applies this result.
    Resolved(ProposalStatus, Vec<GovernanceEvent>),
    /// The vote changes nothing (`SingleAdmin`, where proposing already
    /// resolved the proposal); nothing is signed.
    NoOp(ProposalStatus),
}

// ---------------------------------------------------------------------------
// RejectionReason
// ---------------------------------------------------------------------------

/// Reason a proposal was rejected.
///
/// Different governance models produce different rejection reasons. The
/// single-admin model uses `AdminRejected`. Multi-admin models use the
/// model-specific variants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RejectionReason {
    /// The single admin explicitly rejected (`SingleAdmin` model).
    AdminRejected,
    /// Majority of voters rejected (Majority model).
    MajorityRejected,
    /// Any single voter rejected (Unanimity model).
    UnanimityBroken {
        /// The DID of the voter who broke unanimity.
        rejector: DID,
    },
    /// Threshold of rejections reached, making approval impossible
    /// (Threshold model: rejections > signers - threshold).
    ApprovalImpossible,
    /// Insufficient participation within voting window (Majority model).
    InsufficientParticipation,
}

// ---------------------------------------------------------------------------
// ProposalStatus
// ---------------------------------------------------------------------------

/// The lifecycle status of a governance proposal.
///
/// State machine: `Pending -> Approved | Rejected | Expired | Cancelled | Invalidated`.
/// Only `Pending` proposals accept votes. All other states are terminal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProposalStatus {
    /// Proposal is open for voting.
    Pending,
    /// Proposal reached quorum and was approved. The action will be executed.
    Approved,
    /// Proposal was rejected (explicit rejection or failed to reach quorum).
    Rejected {
        /// The specific reason the proposal was rejected.
        reason: RejectionReason,
    },
    /// Proposal expired before reaching quorum.
    Expired,
    /// Proposal was cancelled by the proposer before resolution.
    Cancelled,
    /// Proposal was invalidated (e.g., epoch reset, proposer removed).
    Invalidated {
        /// Human-readable reason for invalidation.
        reason: String,
    },
}

impl ProposalStatus {
    /// Returns `true` if the proposal is still accepting votes.
    #[must_use]
    pub const fn is_pending(&self) -> bool {
        matches!(self, Self::Pending)
    }

    /// Returns `true` if the proposal has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        !self.is_pending()
    }
}

// ---------------------------------------------------------------------------
// GovernanceProposal
// ---------------------------------------------------------------------------

/// A governance proposal with full lifecycle tracking.
///
/// Created by [`GovernanceEngine::propose_signed`], stored in the event log and in
/// the protocol repository for active tracking. The proposal tracks all votes and
/// the current status.
///
/// The action and its `child_params` are one private [`ProposalInput`], so no
/// proposal pairs a `CreateChildContext`'s `match_hash` with other bytes:
/// [`GovernanceProposal::new`] takes the input, and the serde form keeps the
/// `action` and `child_params` members and refuses a pair that does not
/// match.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(into = "GovernanceProposalWire", try_from = "GovernanceProposalWire")]
pub struct GovernanceProposal {
    /// Unique proposal identifier (SHA-256 of components).
    pub proposal_id: ProposalId,
    /// The context this proposal belongs to.
    pub context_id: ContextId,
    /// The DID of the proposer.
    pub proposer_did: DID,
    /// The governance action being proposed and, for a
    /// `CreateChildContext`, the `child_params` the proposal record carries
    /// (`05-contexts.md` §5.9.1 item 7).
    input: ProposalInput,
    /// Current lifecycle status.
    ///
    /// **Invariant:** When `status` is [`ProposalStatus::Approved`], all vote
    /// signatures in [`approvals`](Self::approvals) have been cryptographically
    /// verified against the voter's DID-resolved public key via the engine's
    /// [`KeyResolver`]. Code that receives an `Approved` proposal can trust
    /// that every approval vote is authentic — no further signature checks
    /// are needed.
    pub status: ProposalStatus,
    /// Unix timestamp (seconds) when the proposal was created.
    pub created_at: u64,
    /// Unix timestamp (seconds) after which the proposal expires.
    pub voting_deadline: u64,
    /// Approval votes collected so far.
    pub approvals: Vec<SignedVote>,
    /// Rejection votes collected so far.
    pub rejections: Vec<SignedVote>,
    /// MLS epoch at which the proposal was created. Proposals are valid only
    /// for the epoch in which they were created and subsequent epochs. If the
    /// group resets (ADR-029 Tier 3), pending proposals are invalidated.
    pub created_at_epoch: Option<u64>,
}

/// The fields of a [`GovernanceProposal`], the input of
/// [`GovernanceProposal::new`] (`.docs/standards/construction.md`).
#[derive(Debug, Clone)]
pub struct GovernanceProposalConfig {
    /// Unique proposal identifier (SHA-256 of components).
    pub proposal_id: ProposalId,
    /// The context this proposal belongs to.
    pub context_id: ContextId,
    /// The DID of the proposer.
    pub proposer_did: DID,
    /// The action and, for a `CreateChildContext`, its `child_params`.
    pub input: ProposalInput,
    /// Current lifecycle status.
    pub status: ProposalStatus,
    /// Unix timestamp (seconds) when the proposal was created.
    pub created_at: u64,
    /// Unix timestamp (seconds) after which the proposal expires.
    pub voting_deadline: u64,
    /// Approval votes collected so far.
    pub approvals: Vec<SignedVote>,
    /// Rejection votes collected so far.
    pub rejections: Vec<SignedVote>,
    /// MLS epoch at which the proposal was created.
    pub created_at_epoch: Option<u64>,
}

/// The serde form of a [`GovernanceProposal`]: every field, with the input
/// as its `action` and `child_params` members.
#[derive(Serialize, Deserialize)]
struct GovernanceProposalWire {
    proposal_id: ProposalId,
    context_id: ContextId,
    proposer_did: DID,
    action: GovernanceAction,
    child_params: Option<child_params::ChildParams>,
    status: ProposalStatus,
    created_at: u64,
    voting_deadline: u64,
    approvals: Vec<SignedVote>,
    rejections: Vec<SignedVote>,
    created_at_epoch: Option<u64>,
}

impl From<GovernanceProposal> for GovernanceProposalWire {
    fn from(proposal: GovernanceProposal) -> Self {
        let (action, child_params) = proposal.input.into_parts();
        Self {
            proposal_id: proposal.proposal_id,
            context_id: proposal.context_id,
            proposer_did: proposal.proposer_did,
            action,
            child_params,
            status: proposal.status,
            created_at: proposal.created_at,
            voting_deadline: proposal.voting_deadline,
            approvals: proposal.approvals,
            rejections: proposal.rejections,
            created_at_epoch: proposal.created_at_epoch,
        }
    }
}

impl TryFrom<GovernanceProposalWire> for GovernanceProposal {
    type Error = ProposalInputError;

    fn try_from(wire: GovernanceProposalWire) -> Result<Self, Self::Error> {
        Ok(Self {
            proposal_id: wire.proposal_id,
            context_id: wire.context_id,
            proposer_did: wire.proposer_did,
            input: ProposalInput::from_parts(wire.action, wire.child_params)?,
            status: wire.status,
            created_at: wire.created_at,
            voting_deadline: wire.voting_deadline,
            approvals: wire.approvals,
            rejections: wire.rejections,
            created_at_epoch: wire.created_at_epoch,
        })
    }
}

impl GovernanceProposal {
    /// The proposal `config` describes.
    #[must_use]
    pub fn new(config: GovernanceProposalConfig) -> Self {
        let GovernanceProposalConfig {
            proposal_id,
            context_id,
            proposer_did,
            input,
            status,
            created_at,
            voting_deadline,
            approvals,
            rejections,
            created_at_epoch,
        } = config;
        Self {
            proposal_id,
            context_id,
            proposer_did,
            input,
            status,
            created_at,
            voting_deadline,
            approvals,
            rejections,
            created_at_epoch,
        }
    }

    /// The governance action being proposed.
    #[must_use]
    pub const fn action(&self) -> &GovernanceAction {
        self.input.action()
    }

    /// The `child_params` the proposal record carries (`05-contexts.md`
    /// §5.9.1 item 7): `Some` exactly when the action is
    /// `CreateChildContext`, and then its `match_hash` is the action's.
    #[must_use]
    pub const fn child_params(&self) -> Option<&child_params::ChildParams> {
        self.input.child_params()
    }

    /// The action with its `child_params`.
    #[must_use]
    pub const fn input(&self) -> &ProposalInput {
        &self.input
    }

    /// Replaces the proposal's input, leaving its id, for a test of a check
    /// that refuses an action its id does not hash. Compiled only under
    /// `test` or the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    pub fn replace_input_for_test(&mut self, input: ProposalInput) {
        self.input = input;
    }

    /// The proposal's RFC 8785 action bytes: the bytes the proposer hashed
    /// into [`proposal_id`](Self::proposal_id).
    ///
    /// The bytes are the RFC 8785 serialization of [`action`](Self::action),
    /// the encoding [`compute_proposal_id`] requires, and are returned only
    /// after the identifier [`compute_proposal_id`] recomputes from them equals
    /// the stored one. That identifier is the `"SCP-PROPOSAL-V1:"` construction
    /// over the context, the proposer, the action bytes, and `created_at`, not
    /// the `"SCP-PROPOSAL-V2:"` construction over `anchor_seq` that
    /// `09-security-model.md` §9.5.2 defines, which
    /// [`wire::ProposalPreimage::proposal_id`] computes. RCTX-043 deletes this
    /// V1 identifier; SCP-332 is the V2 intake. A proposal whose action does not hash to its own
    /// identifier yields no bytes, so no leaf records an action other than the
    /// one the proposer and the voters signed (ADR-031 acceptance criterion 7,
    /// as ADR-066 amends it).
    ///
    /// # Errors
    ///
    /// - [`GovernanceError::SerializationFailed`] when the action cannot be
    ///   serialized.
    /// - [`GovernanceError::ProposalIdMismatch`] when the recomputed
    ///   identifier differs from `proposal_id`.
    pub fn action_bytes(&self) -> Result<Vec<u8>, GovernanceError> {
        let action_bytes = crate::jcs::to_vec(self.action(), crate::jcs::IntegerBound::Exact)
            .map_err(GovernanceError::SerializationFailed)?;
        // Stub — see RCTX-043: the V1 identifier over `created_at`, not the
        // §9.5.2 V2 identifier over `anchor_seq` that
        // `wire::ProposalPreimage::proposal_id` computes.
        let recomputed = compute_proposal_id(
            &self.context_id,
            &self.proposer_did,
            &action_bytes,
            self.created_at,
        );
        if recomputed != self.proposal_id {
            return Err(GovernanceError::ProposalIdMismatch {
                id: hex::encode(self.proposal_id),
                recomputed: hex::encode(recomputed),
            });
        }
        Ok(action_bytes)
    }

    /// The payload of the `GovernanceActionExecuted` leaf that records this
    /// proposal's execution: `[target_did, action_type, proposal_id,
    /// action_bytes]` (`07-trust-validation-and-capabilities.md` §7.3.1.1
    /// step 1.6), with `action_bytes` from [`action_bytes`](Self::action_bytes).
    ///
    /// # Errors
    ///
    /// The errors of [`action_bytes`](Self::action_bytes).
    pub fn executed_payload(
        &self,
    ) -> Result<scp_event_log::payload::GovernanceActionExecutedPayload, GovernanceError> {
        Ok(scp_event_log::payload::GovernanceActionExecutedPayload {
            target_did: self
                .action()
                .target_did()
                .map_or_default(|d| d.as_ref().to_owned()),
            action_type: self.action().variant_name().to_owned(),
            proposal_id: self.proposal_id,
            action_bytes: self.action_bytes()?,
        })
    }
}

/// The admin that proposes every [`executed_payload_fixture`] proposal.
#[cfg(any(test, feature = "testing"))]
pub const EXECUTED_PAYLOAD_FIXTURE_ADMIN: &str = "did:key:executed-payload-fixture-admin";

/// The `GovernanceActionExecuted` leaf payload a committer writes for
/// `input`'s action.
///
/// The admin [`EXECUTED_PAYLOAD_FIXTURE_ADMIN`] proposes it through
/// a [`SingleAdminEngine`], which approves it at once, and the payload is that
/// proposal's [`GovernanceProposal::executed_payload`]. A test that needs a
/// leaf payload builds it here, so its `target_did`, `action_type`,
/// `proposal_id`, and `action_bytes` are the ones a real proposal of `action`
/// carries and agree with each other.
///
/// # Errors
///
/// The errors of [`GovernanceEngineRawKey::propose`] and
/// [`GovernanceProposal::executed_payload`].
#[cfg(any(test, feature = "testing"))]
pub fn executed_payload_fixture(
    input: ProposalInput,
) -> Result<scp_event_log::payload::GovernanceActionExecutedPayload, GovernanceError> {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x5e; 32]);
    let verifying_key = signing_key.verifying_key();
    let admin = DID::from(EXECUTED_PAYLOAD_FIXTURE_ADMIN);
    let resolver: KeyResolver = Arc::new(move |did: &DID, kid: SigningKeyId| {
        (did.as_ref() == EXECUTED_PAYLOAD_FIXTURE_ADMIN && kid == SigningKeyId::Active)
            .then_some(verifying_key)
    });
    let mut engine = SingleAdminEngine::new(resolver);
    let context = GovernanceContext {
        context_id: "ctx-executed-payload-fixture".to_owned(),
        quorum: GovernanceRoster::single_admin(admin.clone()),
        members: vec![(admin.clone(), "admin".to_owned())],
        current_epoch: Some(0),
        now: 1_700_000_000,
    };
    let (proposal, _events) = engine.propose(&admin, input, &context, &signing_key)?;
    proposal.executed_payload()
}

// ---------------------------------------------------------------------------
// GovernanceModelConfig
// ---------------------------------------------------------------------------

/// A context's governance policy (spec 05 §5.13.3, "Governance policy";
/// ADR-031 §2): the `governance` member of its genesis params and the
/// configuration its governance engine decides under.
///
/// Included in context metadata (spec section 5.7) -- visible before opt-in.
/// Its RFC 8785 form is what `governance_policy_hash` commits. It holds no
/// list that membership determines: the voters of `Majority` and
/// `Unanimity` are the members that hold `GovernanceVote`.
///
/// Decoding rejects a `Threshold` policy whose `signers` repeat an
/// identifier or are not in ascending order of their text forms' UTF-8
/// bytes ([`GovernancePolicyError`]); [`Self::sort_signers`] puts a policy
/// built in code into that order.
///
/// Uses `u32` basis points for `min_participation_bps` (ADR-031) so this
/// type derives `Eq`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "GovernanceModelConfigFields")]
pub enum GovernanceModelConfig {
    /// Single admin holds all governance authority. At creation the admin
    /// is the creator; a `TransferAdmin` names another.
    SingleAdmin {
        /// The DID of the sole administrator.
        admin_did: DID,
    },

    /// M-of-N threshold approval. A fixed set of designated signers;
    /// a proposal passes when at least `threshold` of them approve.
    Threshold {
        /// The set of DIDs authorized to vote.
        signers: Vec<DID>,
        /// Minimum number of approvals required (`1 <= threshold <= signers.len()`).
        threshold: u32,
        /// Voting window in seconds. Default: `86_400` (24 hours).
        voting_window_secs: u64,
    },

    /// Majority vote among all context members holding `GovernanceVote`
    /// capability. Proposal passes when approvals > 50% of eligible voters.
    Majority {
        /// Voting window in seconds. Default: `86_400` (24 hours).
        voting_window_secs: u64,
        /// Minimum participation in basis points (1–10000, where 10000 = 100%).
        /// Default: `5000` (50%). Per ADR-031.
        min_participation_bps: u32,
    },

    /// Unanimity among all context members holding `GovernanceVote`
    /// capability. Every eligible voter must approve. A single rejection
    /// defeats the proposal immediately.
    Unanimity {
        /// Voting window in seconds. Default: `172_800` (48 hours).
        voting_window_secs: u64,
    },
}

/// The decoded fields of a [`GovernanceModelConfig`] before the signer rule
/// of spec 05 §5.13.3 is checked.
#[derive(Deserialize)]
enum GovernanceModelConfigFields {
    SingleAdmin {
        admin_did: DID,
    },
    Threshold {
        signers: Vec<DID>,
        threshold: u32,
        voting_window_secs: u64,
    },
    Majority {
        voting_window_secs: u64,
        min_participation_bps: u32,
    },
    Unanimity {
        voting_window_secs: u64,
    },
}

/// A governance policy that breaks the signer rule of spec 05 §5.13.3:
/// `signers` names each signer once, in ascending order of the UTF-8 bytes
/// of their text forms.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GovernancePolicyError {
    /// `signers` names `did` more than once.
    #[error("the governance policy names signer {did} more than once")]
    RepeatedSigner {
        /// The repeated signer.
        did: String,
    },
    /// `signers` is not in ascending order; `did` follows a signer that
    /// sorts after it.
    #[error("the governance policy lists signer {did} out of ascending order")]
    UnsortedSigners {
        /// The first signer out of order.
        did: String,
    },
}

impl TryFrom<GovernanceModelConfigFields> for GovernanceModelConfig {
    type Error = GovernancePolicyError;

    fn try_from(fields: GovernanceModelConfigFields) -> Result<Self, Self::Error> {
        let config = match fields {
            GovernanceModelConfigFields::SingleAdmin { admin_did } => {
                Self::SingleAdmin { admin_did }
            }
            GovernanceModelConfigFields::Threshold {
                signers,
                threshold,
                voting_window_secs,
            } => Self::Threshold {
                signers,
                threshold,
                voting_window_secs,
            },
            GovernanceModelConfigFields::Majority {
                voting_window_secs,
                min_participation_bps,
            } => Self::Majority {
                voting_window_secs,
                min_participation_bps,
            },
            GovernanceModelConfigFields::Unanimity { voting_window_secs } => {
                Self::Unanimity { voting_window_secs }
            }
        };
        config.check_signer_order()?;
        Ok(config)
    }
}

impl GovernanceModelConfig {
    /// The signers of a `Threshold` policy; empty under every other model.
    #[must_use]
    pub fn signers(&self) -> &[DID] {
        match self {
            Self::Threshold { signers, .. } => signers,
            Self::SingleAdmin { .. } | Self::Majority { .. } | Self::Unanimity { .. } => &[],
        }
    }

    /// The approvals a `Threshold` policy requires; zero under every other
    /// model.
    #[must_use]
    pub const fn threshold(&self) -> u32 {
        match self {
            Self::Threshold { threshold, .. } => *threshold,
            Self::SingleAdmin { .. } | Self::Majority { .. } | Self::Unanimity { .. } => 0,
        }
    }

    /// The model's name, as `GovernanceModelForbidsAction` reports it.
    #[must_use]
    pub const fn model_name(&self) -> &'static str {
        match self {
            Self::SingleAdmin { .. } => "SingleAdmin",
            Self::Threshold { .. } => "Threshold",
            Self::Majority { .. } => "Majority",
            Self::Unanimity { .. } => "Unanimity",
        }
    }

    /// Checks the signer rule of spec 05 §5.13.3: each signer once, in
    /// ascending order of the UTF-8 bytes of their text forms.
    ///
    /// # Errors
    ///
    /// [`GovernancePolicyError::RepeatedSigner`] or
    /// [`GovernancePolicyError::UnsortedSigners`] for the first signer that
    /// breaks it.
    pub fn check_signer_order(&self) -> Result<(), GovernancePolicyError> {
        for pair in self.signers().windows(2) {
            let (before, after) = (pair[0].as_ref().as_bytes(), pair[1].as_ref().as_bytes());
            match before.cmp(after) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => {
                    return Err(GovernancePolicyError::RepeatedSigner {
                        did: pair[1].as_ref().to_owned(),
                    });
                }
                std::cmp::Ordering::Greater => {
                    return Err(GovernancePolicyError::UnsortedSigners {
                        did: pair[1].as_ref().to_owned(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Sorts a `Threshold` policy's signers into ascending order of the
    /// UTF-8 bytes of their text forms, the order creation writes. A
    /// repeated signer stays repeated, for creation to reject.
    pub fn sort_signers(&mut self) {
        if let Self::Threshold { signers, .. } = self {
            signers.sort_by(|a, b| a.as_ref().as_bytes().cmp(b.as_ref().as_bytes()));
        }
    }
}

// ---------------------------------------------------------------------------
// GovernanceContext
// ---------------------------------------------------------------------------

/// Read-only context snapshot provided to the governance engine.
///
/// The engine never mutates context state directly -- it returns decisions
/// that the `ContextManager` executes.
#[derive(Debug, Clone)]
pub struct GovernanceContext {
    /// The context identifier.
    pub context_id: ContextId,
    /// The admin a `SingleAdmin` engine decides with, and the signer set and
    /// threshold a `Threshold` engine decides with, built from the role state
    /// on every call.
    pub quorum: GovernanceRoster,
    /// Current members and their role names.
    pub members: Vec<(DID, String)>,
    /// Current MLS epoch, if applicable.
    pub current_epoch: Option<u64>,
    /// Current unix timestamp (seconds).
    pub now: u64,
}

// ---------------------------------------------------------------------------
// GovernanceRoster
// ---------------------------------------------------------------------------

/// The governance parties a governance engine reads.
///
/// They are the admin of a `SingleAdmin` model, the signer set and threshold
/// of a `Threshold` model, and the vote holders of a `Majority` or
/// `Unanimity` model (ADR-031 §2, §4b, §6; spec 05 §5.13.3, "Governance
/// policy").
///
/// The context's role state holds the one stored admin, signer set and
/// membership, and the runtime stores the one threshold;
/// `ContextRoleState::governance_roster` builds this value from them for each
/// call, so no engine keeps a copy that a `TransferAdmin`, a signer change, a
/// threshold change, a membership change or a `GovernanceVote` grant could
/// leave stale. Under every model but `Threshold` both signer lists are empty
/// and the threshold is zero.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceRoster {
    /// The context's admin, member or not: the `admin_did` of a `SingleAdmin`
    /// governance policy. `None` only in a test roster that names none.
    pub admin: Option<DID>,
    /// Whether the admin is a member. A `SingleAdmin` admin proposes and acts
    /// only while it is one.
    pub admin_is_member: bool,
    /// Every DID in the signer set, member or not, in sorted order. A departed
    /// member stays in the signer set (spec 05 §5.13.3, "Governance policy").
    pub signers: Vec<DID>,
    /// The signers that hold `GovernanceVote` (a member whose vote no
    /// suspension, block or ceiling denies), in sorted order: the only DIDs
    /// whose proposal, vote, withdrawal or checkpoint cosignature counts
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1).
    pub voting: Vec<DID>,
    /// The members that hold `GovernanceVote` (a member whose vote no
    /// suspension, block or ceiling denies), in sorted order: the voters of a
    /// `Majority` or `Unanimity` model. An epoch reset leaves a member here
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1).
    pub vote_holders: Vec<DID>,
    /// Approvals required. A zero threshold approves nothing.
    pub threshold: u32,
}

impl GovernanceRoster {
    /// Whether `did` is a signer whose vote counts.
    #[must_use]
    pub fn can_sign(&self, did: &DID) -> bool {
        self.voting.contains(did)
    }

    /// Whether `did` is the admin and a member, the only identity a
    /// `SingleAdmin` engine lets act.
    #[must_use]
    pub fn admin_acts(&self, did: &DID) -> bool {
        self.admin_is_member && self.admin.as_ref() == Some(did)
    }

    /// A quorum whose every signer votes, for a test fixture. Compiled only
    /// under `test` or the `testing` feature; production builds the roster
    /// from the role state (`ContextRoleState::governance_roster`).
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn all_members(signers: &[DID], threshold: u32) -> Self {
        let mut signers = signers.to_vec();
        signers.sort();
        signers.dedup();
        Self {
            voting: signers.clone(),
            signers,
            threshold,
            ..Self::default()
        }
    }

    /// A roster whose vote holders are `holders`, for a `Majority` or
    /// `Unanimity` test fixture. Compiled only under `test` or the `testing`
    /// feature.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn vote_holders(holders: &[DID]) -> Self {
        let mut vote_holders = holders.to_vec();
        vote_holders.sort();
        vote_holders.dedup();
        Self {
            vote_holders,
            ..Self::default()
        }
    }

    /// A roster naming `admin`, a member, for a `SingleAdmin` test fixture.
    /// Compiled only under `test` or the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn single_admin(admin: DID) -> Self {
        Self {
            admin: Some(admin),
            admin_is_member: true,
            ..Self::default()
        }
    }
}

impl GovernanceContext {
    /// This context with `quorum`, for a test fixture. Compiled only under
    /// `test` or the `testing` feature.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn with_quorum(mut self, quorum: GovernanceRoster) -> Self {
        self.quorum = quorum;
        self
    }
}

// ---------------------------------------------------------------------------
// GovernanceLimit
// ---------------------------------------------------------------------------

/// The limits of `05-contexts.md` §5.9 invariant 4 and
/// `07-trust-validation-and-capabilities.md` §7.3.1.1 "The approval cap",
/// each of which [`GovernanceError::LimitExceeded`] names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GovernanceLimit {
    /// At most 191 eligible voters under `Majority`, because
    /// floor(191 / 2) + 1 = 96.
    MajorityVoters,
    /// At most 96 eligible voters under `Unanimity`.
    UnanimityVoters,
    /// At most 96 members in a context with a TTL, under every model,
    /// because `ExtendTtl` and `PromoteContext` need every member.
    TtlMembers,
    /// At most `MAX_GOVERNANCE_APPROVALS` (96) approvals for one action.
    MaxGovernanceApprovals,
}

impl GovernanceLimit {
    /// The limit's value.
    #[must_use]
    pub const fn value(self) -> usize {
        match self {
            Self::MajorityVoters => 191,
            Self::UnanimityVoters | Self::TtlMembers => 96,
            Self::MaxGovernanceApprovals => wire::MAX_GOVERNANCE_APPROVALS,
        }
    }

    /// The limit's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MajorityVoters => "Majority eligible voters",
            Self::UnanimityVoters => "Unanimity eligible voters",
            Self::TtlMembers => "members of a context with a TTL",
            Self::MaxGovernanceApprovals => "MAX_GOVERNANCE_APPROVALS",
        }
    }
}

impl std::fmt::Display for GovernanceLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name(), self.value())
    }
}

// ---------------------------------------------------------------------------
// GovernanceError
// ---------------------------------------------------------------------------

/// Errors produced by governance operations.
#[derive(Debug, thiserror::Error)]
pub enum GovernanceError {
    /// The proposer is not the admin (`SingleAdmin` model).
    #[error("proposer is not the admin")]
    NotAdmin,

    /// The voter is not eligible to vote on this proposal.
    #[error("voter is not eligible: {0}")]
    NotEligible(String),

    /// The proposal was not found.
    #[error("proposal not found: {id}")]
    ProposalNotFound {
        /// Hex-encoded proposal ID.
        id: String,
    },

    /// The proposal is not in a state that accepts votes.
    #[error("proposal is not pending (current status: {status})")]
    ProposalNotPending {
        /// Human-readable current status.
        status: String,
    },

    /// The voter has already voted on this proposal.
    #[error("voter has already voted on this proposal")]
    AlreadyVoted,

    /// Serialization of the governance action failed.
    #[error("serialization failed: {0}")]
    SerializationFailed(String),

    /// A proposal with this ID already exists.
    #[error("duplicate proposal: {0}")]
    DuplicateProposal(String),

    /// The governance model configuration is invalid.
    #[error("invalid governance config: {0}")]
    InvalidConfig(String),

    /// The voting window has expired for this proposal.
    #[error("voting window has expired for proposal: {id}")]
    VotingWindowExpired {
        /// Hex-encoded proposal ID.
        id: String,
    },

    /// The requested operation is not supported by this governance model.
    #[error("operation not supported: {0}")]
    OperationNotSupported(String),

    /// Vote signing failed.
    #[error("vote signing failed: {0}")]
    SigningFailed(String),

    /// Vote signature verification failed.
    #[error("vote verification failed: {0}")]
    VerificationFailed(String),

    /// A vote signature failed cryptographic verification against the voter's
    /// DID-resolved public key.
    ///
    /// This means the signature was not produced by the key associated with
    /// the claimed voter DID — the vote is forged or corrupted.
    #[error("invalid vote signature: voter {voter_did} on proposal {proposal_id}")]
    InvalidSignature {
        /// The DID of the voter whose signature failed verification.
        voter_did: String,
        /// Hex-encoded proposal ID the vote was for.
        proposal_id: String,
    },

    /// A proposal arrived with a proposer vote where the governance model
    /// casts none, or without one where the model casts the proposer's
    /// implicit approval.
    #[error(
        "proposer vote presence does not match the governance model (expected signed: {expected_signed})"
    )]
    ProposerVoteMismatch {
        /// Whether the model expects a signed proposer vote.
        expected_signed: bool,
    },

    /// A stored tree-key vote ([`VoteRule::InGroup`]) has no acceptance
    /// record among those the caller holds: no
    /// [`in_group::verify_vote_in_group`] verdict of valid names this voter,
    /// proposal, context, choice, signature, `leaf_key_hash` and
    /// `expires_epoch`. The MLS epoch, sender leaf and governance epoch a
    /// tree-key vote verifies at come only from that record, never from
    /// the stored vote, which no signature binds them to.
    #[error("no acceptance record for the tree-key vote of {voter_did} on proposal {proposal_id}")]
    VoteAcceptanceMissing {
        /// The voter the stored vote names.
        voter_did: String,
        /// Hex-encoded proposal ID.
        proposal_id: String,
    },

    /// The voter's DID could not be resolved to a public key.
    ///
    /// The key resolver returned `None` for this DID, meaning the voter's
    /// identity cannot be verified. The vote is rejected.
    #[error("unknown voter: cannot resolve public key for DID {did}")]
    UnknownVoter {
        /// The unresolvable DID.
        did: String,
    },

    /// An action would break a limit of `05-contexts.md` §5.9 invariant 4 or
    /// `07-trust-validation-and-capabilities.md` §7.3.1.1 "The approval cap":
    /// it would raise the eligible voters past the context's voter limit, add
    /// a 97th member to a context with a TTL, or need more than
    /// `MAX_GOVERNANCE_APPROVALS` approvals. The message names the limit and
    /// its value (§5.9, "The error message MUST include the limit value").
    #[error("governance limit exceeded: {limit}")]
    LimitExceeded {
        /// The limit the action would break.
        limit: GovernanceLimit,
    },

    /// A proposal's action does not hash to its own identifier: the
    /// `"SCP-PROPOSAL-V1:"` identifier [`compute_proposal_id`] recomputes from
    /// the context, the proposer, the action's RFC 8785 bytes, and
    /// `created_at` differs from the stored `proposal_id`. Its action bytes are
    /// not the ones the proposer and the voters signed, so no leaf may record
    /// them.
    #[error("proposal id mismatch: stored {id}, recomputed {recomputed}")]
    ProposalIdMismatch {
        /// Hex-encoded stored proposal ID.
        id: String,
        /// Hex-encoded proposal ID recomputed from the proposal's fields.
        recomputed: String,
    },
}

// ---------------------------------------------------------------------------
// GovernanceEvent
// ---------------------------------------------------------------------------

/// Events emitted by governance operations for recording in the Merkle log.
///
/// Every governance action produces one or more events that are appended to
/// the context's event log, providing a complete audit trail.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GovernanceEvent {
    /// A new proposal was created.
    ProposalCreated {
        /// Unique identifier for the proposal.
        proposal_id: ProposalId,
        /// The DID of the member who proposed the action.
        proposer_did: DID,
        /// The governance action being proposed.
        action: Box<GovernanceAction>,
        /// Unix timestamp (seconds) when voting closes.
        voting_deadline: u64,
    },
    /// A vote was cast on a proposal.
    VoteCast {
        /// The proposal being voted on.
        proposal_id: ProposalId,
        /// The DID of the voter.
        voter_did: DID,
        /// Whether the vote is an approval or rejection.
        vote: VoteType,
    },
    /// A vote was withdrawn from a proposal.
    VoteWithdrawn {
        /// The proposal from which the vote was withdrawn.
        proposal_id: ProposalId,
        /// The DID of the voter who withdrew.
        voter_did: DID,
    },
    /// A proposal was resolved (approved, rejected, expired, etc.).
    ProposalResolved {
        /// The proposal that was resolved.
        proposal_id: ProposalId,
        /// The terminal status the proposal reached.
        status: ProposalStatus,
    },
    /// Deadlock recovery was triggered (ADR-031 §10).
    ///
    /// Logged when a `ReconfigureGovernance` proposal is approved via
    /// fallback quorum (majority-of-active). Records the justification
    /// and the governance parameter changes applied.
    DeadlockRecovery {
        /// The justification for triggering deadlock recovery.
        justification: DeadlockJustification,
        /// The governance parameter changes applied.
        changes: Vec<GovernanceReconfigAction>,
    },
    /// A simultaneous governance conflict was detected (ADR-031 §7).
    ///
    /// Logged when two conflicting proposals land at the same event log
    /// sequence, triggering a governance freeze state.
    ConflictDetected {
        /// The first conflicting proposal.
        proposal_a: ProposalId,
        /// The second conflicting proposal.
        proposal_b: ProposalId,
    },
    /// A governance conflict was resolved (ADR-031 §7).
    ///
    /// Logged when a sequential conflict is resolved (lower sequence wins)
    /// or when a `ResolveConflict` action is executed.
    ConflictResolved {
        /// The proposal that won the conflict.
        winner_id: ProposalId,
        /// The proposal that lost the conflict.
        loser_id: ProposalId,
    },
    /// A governance action was successfully executed (ADR-031 §8).
    ///
    /// Emitted after every successful governance action execution in
    /// `execute_governance_action`. Records the proposal ID, the action
    /// that was executed, the DID of the executor (proposer), and the
    /// resulting MLS epoch (if applicable). This is the 8th governance
    /// event type per PRD SCP-269/SCP-270.
    GovernanceActionExecuted {
        /// The proposal that was executed.
        proposal_id: ProposalId,
        /// The governance action that was executed.
        action: Box<GovernanceAction>,
        /// The DID of the executor (proposer of the approved proposal).
        executor_did: DID,
        /// The MLS epoch after execution, if applicable.
        resulting_epoch: Option<u64>,
    },
}

// ---------------------------------------------------------------------------
// GovernanceEngine trait
// ---------------------------------------------------------------------------

/// The pluggable governance interface. All governance models implement this trait.
///
/// The trait is object-safe to enable dynamic dispatch via `Box<dyn GovernanceEngine>`.
/// The `ContextManager` delegates all governance
/// decisions to the engine.
///
/// # Contract
///
/// The engine signs nothing (ADR-049 Decision 7a). Each operation that needs
/// a vote is split in two: a precheck that runs every guard and returns the
/// digest to sign, and a `*_signed` method that takes the caller's signature
/// in, re-runs the guards, checks the vote against the call, verifies it, and
/// records it.
///
/// - `precheck_propose()` then `propose_signed()` create a new proposal. In
///   single-admin mode, this simultaneously approves it. In multi-admin
///   modes, it opens voting.
/// - `precheck_vote()` then `approve_signed()` cast an approval vote on a
///   pending proposal.
/// - `precheck_vote()` then `reject_signed()` cast a rejection vote on a
///   pending proposal.
/// - All methods return the resulting events for Merkle log recording.
pub trait GovernanceEngine: Send + Sync {
    /// Run every check `propose_signed` runs for `proposer`'s `action`,
    /// without recording anything, and say whether the proposer signs.
    ///
    /// The proposer must hold `GovernancePropose` capability (UCAN-validated).
    /// The caller computes `context` once and passes the same value to
    /// [`propose_signed`](Self::propose_signed): the proposal id and the
    /// proposer's vote timestamp both bind `context.now`.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError`] if the proposer lacks authority (`NotAdmin`
    /// in single-admin mode, `NotEligible` in the voting modes), the action
    /// cannot be serialized, the proposal already exists, or the proposer's
    /// key does not resolve (`UnknownVoter`) where the model asks for a
    /// signed approval.
    fn precheck_propose(
        &self,
        proposer: &DID,
        action: &GovernanceAction,
        context: &GovernanceContext,
    ) -> Result<ProposeIntent, GovernanceError>;

    /// Record `proposer`'s proposal of `input`'s action. Returns the
    /// proposal, which carries `input`'s `child_params`, and events.
    ///
    /// Re-runs [`precheck_propose`](Self::precheck_propose) on
    /// [`ProposalInput::action`]. `proposer_vote`
    /// is the proposer's implicit approval, signed over the digest the
    /// precheck returned; it is `Some` exactly when the precheck returned
    /// [`ProposeIntent::SignApproval`]. In single-admin mode the proposal is
    /// approved at once.
    ///
    /// # Errors
    ///
    /// Every [`precheck_propose`](Self::precheck_propose) error;
    /// `ProposerVoteMismatch` when the vote's presence differs from the
    /// model's; `InvalidSignature` when the vote's voter, vote type or
    /// timestamp differs from the call, or its signature does not verify.
    fn propose_signed(
        &mut self,
        proposer: &DID,
        input: ProposalInput,
        context: &GovernanceContext,
        proposer_vote: Option<SignedVote>,
    ) -> Result<(GovernanceProposal, Vec<GovernanceEvent>), GovernanceError>;

    /// Refuse a proposer this engine does not let propose, without recording
    /// anything. `precheck_propose` runs this same check before any other, so
    /// a caller that must refuse an ineligible proposer before validating the
    /// action payload calls it first.
    ///
    /// # Errors
    ///
    /// Returns the error `precheck_propose` would return for this proposer:
    /// `NotAdmin` in single-admin mode, `NotEligible` in the voting modes.
    fn check_proposer(
        &self,
        proposer: &DID,
        context: &GovernanceContext,
    ) -> Result<(), GovernanceError>;

    /// Run the vote guards for `voter`'s `vote`, and say what the voter signs.
    ///
    /// The voter must hold `GovernanceVote` capability (UCAN-validated). The
    /// guards run in the engine's fixed order, and the voter's key resolves
    /// last, so neither an ineligible nor an unknown voter is asked to sign.
    /// Takes `&mut self` because a majority vote past the deadline resolves
    /// the proposal here ([`VoteIntent::Resolved`]).
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError`] if the voter is not eligible, the proposal
    /// is not found or not pending, the voting window has closed, the voter
    /// has already voted, or the voter's key does not resolve.
    fn precheck_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        vote: &VoteType,
        context: &GovernanceContext,
    ) -> Result<VoteIntent, GovernanceError>;

    /// Record `voter`'s signed approval of a pending proposal.
    ///
    /// Re-runs the vote guards, then checks that `vote` is `voter`'s approval
    /// at `context.now` and that its signature verifies against the voter's
    /// key, before the vote counts. Returns the updated proposal status and
    /// any events produced.
    ///
    /// # Errors
    ///
    /// Every [`precheck_vote`](Self::precheck_vote) error, and
    /// `InvalidSignature` when the vote does not match the call or does not
    /// verify.
    fn approve_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError>;

    /// Record `voter`'s signed rejection of a pending proposal.
    ///
    /// The checks match [`approve_signed`](Self::approve_signed), with
    /// [`VoteType::Reject`] as the expected vote.
    ///
    /// # Errors
    ///
    /// Every [`precheck_vote`](Self::precheck_vote) error, and
    /// `InvalidSignature` when the vote does not match the call or does not
    /// verify.
    fn reject_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError>;

    /// Record `vote`, an approval the tree-key arm verified
    /// ([`in_group::verify_vote_in_group`]), on a pending proposal.
    ///
    /// Re-runs the vote guards for the vote's voter and records the vote
    /// without the key-resolver check: a [`in_group::VerifiedVote`] exists
    /// only after a verdict of valid under the voter's sender leaf
    /// (`05-contexts.md` §5.9.1 checks 1 and 2).
    ///
    /// # Errors
    ///
    /// Every [`precheck_vote`](Self::precheck_vote) guard error, and
    /// `InvalidSignature` when the vote was verified for another proposal or
    /// is not an approval.
    fn approve_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError>;

    /// Record `vote`, a rejection the tree-key arm verified, on a pending
    /// proposal, as [`approve_verified`](Self::approve_verified) records an
    /// approval.
    ///
    /// # Errors
    ///
    /// As [`approve_verified`](Self::approve_verified), with
    /// `InvalidSignature` when the vote is not a rejection.
    fn reject_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError>;

    /// Withdraw a previously cast vote on a pending proposal.
    ///
    /// The voter must have already voted on this proposal. The vote is removed,
    /// allowing the voter to re-vote (change from approve to reject or vice
    /// versa). Only valid while the proposal is `Pending`.
    ///
    /// # Default implementation
    ///
    /// Returns [`GovernanceError::OperationNotSupported`] for engines that do
    /// not support vote withdrawal (e.g., `SingleAdminEngine`).
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError`] if the proposal is not found, not pending,
    /// or the voter has not voted.
    fn withdraw_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let _ = (proposal_id, voter, context);
        Err(GovernanceError::OperationNotSupported(
            "withdraw_vote is not supported by this governance model".to_owned(),
        ))
    }

    /// Resolve a pending proposal based on current vote tallies and time.
    ///
    /// Checks whether the proposal has reached quorum (approved), become
    /// impossible to approve (rejected), or expired past the voting deadline.
    /// Returns the resulting status and any events that should be recorded.
    ///
    /// # Default implementation
    ///
    /// Returns [`GovernanceError::OperationNotSupported`] for engines that do
    /// not support explicit resolution (e.g., `SingleAdminEngine` where
    /// proposals are resolved immediately on creation).
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError`] if the proposal is not found or already
    /// resolved.
    fn resolve(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let _ = (proposal_id, context);
        Err(GovernanceError::OperationNotSupported(
            "resolve is not supported by this governance model".to_owned(),
        ))
    }

    /// A copy of this engine, proposals included, on which a caller runs a
    /// call to learn what it would record before recording anything: a
    /// migration's executor decides whether the call executes it before the
    /// first record (ADR-049 Decision 9).
    fn boxed_clone(&self) -> Box<dyn GovernanceEngine>;

    /// Return the governance model configuration for metadata publication
    /// and the snapshot. A `SingleAdmin` engine takes its admin, and a
    /// `Threshold` engine its signers and threshold, from `quorum`, which
    /// neither stores; `None` only when `quorum` names no admin under
    /// `SingleAdmin`, which a roster built from role state never does.
    fn model_config(&self, quorum: &GovernanceRoster) -> Option<GovernanceModelConfig>;

    /// Return the set of DIDs eligible to vote on proposals in this model.
    fn eligible_voters(&self, context: &GovernanceContext) -> Vec<DID>;

    /// Look up a proposal by ID. Returns `None` if not found.
    fn get_proposal(&self, proposal_id: &ProposalId) -> Option<&GovernanceProposal>;

    /// List all proposals tracked by this engine (pending and resolved).
    ///
    /// Returns cloned proposals. Engines only track proposals in memory;
    /// for durable access, proposals should be queried from the event log.
    fn list_proposals(&self) -> Vec<GovernanceProposal>;

    /// Return the IDs of all pending proposals.
    ///
    /// Used by the governance timeout task to find proposals that may need
    /// timeout processing.
    fn pending_proposal_ids(&self) -> Vec<ProposalId>;

    /// Remove a voter's vote from a pending proposal due to departure.
    ///
    /// When an eligible voter leaves the context, their vote is removed from
    /// the tally. This may change the resolution (ADR-031 §5). Returns the
    /// updated status and any events produced by automatic resolution.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError`] if the proposal cannot be found or
    /// the voter state is invalid.
    ///
    /// # Default implementation
    ///
    /// Returns `Ok(None)` for engines that do not support voter departure
    /// handling (e.g., `SingleAdminEngine`).
    fn remove_departed_voter(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(Option<ProposalStatus>, Vec<GovernanceEvent>), GovernanceError> {
        let _ = (proposal_id, voter, context);
        Ok((None, Vec::new()))
    }

    /// Invalidate a pending or approved proposal.
    ///
    /// Used for proposer departure and epoch reset (ADR-031 §5), and for an
    /// approved proposal that fails the running context's re-check before it
    /// executes (ADR-031 §7). Transitions a `Pending` or `Approved` proposal to
    /// `Invalidated` with the given reason.
    ///
    /// # Errors
    ///
    /// [`GovernanceError::ProposalNotFound`] if the proposal cannot be found,
    /// or [`GovernanceError::ProposalNotPending`] if it is neither `Pending`
    /// nor `Approved`.
    fn invalidate_proposal(
        &mut self,
        proposal_id: &ProposalId,
        reason: String,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError>;

    /// Marks a pending or approved proposal `Expired`, so it never executes:
    /// an approved `CreateChildContext` whose child the running context
    /// refuses when it would execute (`05-contexts.md` §5.2.1 "Child context
    /// creation failure", §5.13.2 item 2 (a)).
    ///
    /// # Errors
    ///
    /// [`GovernanceError::ProposalNotFound`] if the proposal cannot be found,
    /// or [`GovernanceError::ProposalNotPending`] if it is neither `Pending`
    /// nor `Approved`.
    fn expire_proposal(
        &mut self,
        proposal_id: &ProposalId,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError>;

    /// Drop every vote `voter` cast on a pending proposal, without resolving
    /// any, because `voter` left the signer set (`RemoveSigner`,
    /// `ReconfigureGovernance`; ADR-031 §6). The next vote, withdrawal or
    /// timeout tick resolves against the quorum in effect. A departure from
    /// the membership, or an epoch reset, is a different operation:
    /// [`GovernanceEngine::discard_votes_of_departed_member`].
    ///
    /// # Default implementation
    ///
    /// Does nothing, for an engine with no signer set to remove from.
    fn discard_votes_of_departed_signer(&mut self, voter: &DID) {
        let _ = voter;
    }

    /// Drop every vote `voter` cast on a proposal that has not executed,
    /// without resolving any, because `voter` left the membership or its epoch
    /// was reset (ADR-031 §5). A proposal that has not executed is one whose
    /// status is `Pending` or `Approved`: an engine has no executed status, so
    /// an `Approved` proposal loses the vote whether or not it has executed,
    /// and an executed one is unaffected because nothing reads its votes
    /// again. The running context's execute re-checks then count the
    /// approvals left (spec 07 §7.3.1.1). Every engine implements it, so no
    /// engine can keep such a vote by omission; the departure path and the
    /// tick's epoch-reset step both reach the votes through it.
    fn discard_votes_of_departed_member(&mut self, voter: &DID);

    /// Get checkpoint cosignature requirements for this governance model (ADR-031 §9).
    ///
    /// Returns the set of DIDs that must cosign checkpoints and the minimum
    /// number of cosignatures required for full attestation.
    ///
    /// # Returns
    ///
    /// Returns `(required_signers, minimum_count)`:
    /// - `required_signers`: Vec of DIDs eligible to cosign checkpoints
    /// - `minimum_count`: Minimum cosignatures needed for `FullyAttested` status
    ///
    /// For `SingleAdmin`: returns `(vec![], 0)` (no cosignatures required)
    /// For Threshold: returns `quorum`'s `(voting, threshold)`
    /// For Majority: returns `(eligible_voters, ceil(voters * 0.5) + 1)`
    /// For Unanimity: returns `(eligible_voters, eligible_voters.len())`
    fn checkpoint_cosignature_requirements(&self, quorum: &GovernanceRoster) -> (Vec<DID>, usize);

    /// Validate a checkpoint cosignature collection (ADR-031 §9).
    ///
    /// Verifies that cosignatures meet this governance model's requirements.
    /// Returns the appropriate attestation status.
    ///
    /// # Parameters
    ///
    /// - `quorum`: The signer set and threshold in effect (`Threshold` only)
    /// - `cosignatures`: Collected cosignatures for the checkpoint
    /// - `checkpoint_hash`: The checkpoint hash that was signed
    ///
    /// # Returns
    ///
    /// Returns `CheckpointAttestationStatus`:
    /// - `FullyAttested`: Required cosignature quorum reached
    /// - `PartiallyAttested`: Insufficient cosignatures but creator signature valid
    ///
    /// # Errors
    ///
    /// Returns `GovernanceError` if signature verification fails or invalid signers.
    fn validate_checkpoint_cosignatures(
        &self,
        quorum: &GovernanceRoster,
        cosignatures: &[CosignedCheckpoint],
        checkpoint_hash: &[u8; 32],
    ) -> Result<CheckpointAttestationStatus, GovernanceError>;
}

/// Raw-key `propose`, `approve` and `reject` over any [`GovernanceEngine`],
/// for tests.
///
/// Each method runs the engine's precheck, signs the digest it returns with
/// `signing_key`, and passes the vote to the matching `*_signed` method, so a
/// test drives the same checks production does. Production signs through a
/// custody signer in the actor turn and never holds the key (ADR-049
/// Decision 7a).
#[cfg(any(test, feature = "testing"))]
pub trait GovernanceEngineRawKey: GovernanceEngine {
    /// Propose `input` as `proposer`, signing any approval with
    /// `signing_key`. A test builds a plain action's input with
    /// `action.try_into()` and a child's with
    /// [`ProposalInput::create_child_context`].
    ///
    /// # Errors
    ///
    /// Every [`GovernanceEngine::propose_signed`] error.
    fn propose(
        &mut self,
        proposer: &DID,
        input: ProposalInput,
        context: &GovernanceContext,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<(GovernanceProposal, Vec<GovernanceEvent>), GovernanceError> {
        let proposer_vote = match self.precheck_propose(proposer, input.action(), context)? {
            ProposeIntent::SignApproval {
                timestamp, digest, ..
            } => Some(signed_vote(
                &VoteType::Approve,
                proposer,
                timestamp,
                ed25519_dalek::Signer::sign(signing_key, &digest).to_bytes(),
            )),
            ProposeIntent::NoSignature { .. } => None,
        };
        self.propose_signed(proposer, input, context, proposer_vote)
    }

    /// Approve `proposal_id` as `voter`, signing with `signing_key`.
    ///
    /// # Errors
    ///
    /// Every [`GovernanceEngine::approve_signed`] error.
    fn approve(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let vote = VoteType::Approve;
        match self.precheck_vote(proposal_id, voter, &vote, context)? {
            VoteIntent::Sign { timestamp, digest } => {
                let sig = ed25519_dalek::Signer::sign(signing_key, &digest).to_bytes();
                let signed = signed_vote(&vote, voter, timestamp, sig);
                self.approve_signed(proposal_id, voter, context, signed)
            }
            VoteIntent::Resolved(status, events) => Ok((status, events)),
            VoteIntent::NoOp(status) => Ok((status, Vec::new())),
        }
    }

    /// Reject `proposal_id` as `voter`, signing with `signing_key`.
    ///
    /// # Errors
    ///
    /// Every [`GovernanceEngine::reject_signed`] error.
    fn reject(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        signing_key: &ed25519_dalek::SigningKey,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let vote = VoteType::Reject;
        match self.precheck_vote(proposal_id, voter, &vote, context)? {
            VoteIntent::Sign { timestamp, digest } => {
                let sig = ed25519_dalek::Signer::sign(signing_key, &digest).to_bytes();
                let signed = signed_vote(&vote, voter, timestamp, sig);
                self.reject_signed(proposal_id, voter, context, signed)
            }
            VoteIntent::Resolved(status, events) => Ok((status, events)),
            VoteIntent::NoOp(status) => Ok((status, Vec::new())),
        }
    }
}

#[cfg(any(test, feature = "testing"))]
impl<E: GovernanceEngine + ?Sized> GovernanceEngineRawKey for E {}

// ---------------------------------------------------------------------------
// SingleAdminEngine
// ---------------------------------------------------------------------------

/// Single-admin governance engine (Phase 2 baseline from ADR-008).
///
/// The admin's `propose()` call simultaneously creates and approves the
/// proposal. The `approve()`/`reject()` methods return "not eligible" for
/// non-admin callers and are no-ops for the admin (proposal is already resolved).
///
/// This preserves backward compatibility with Phase 2 behavior -- single-admin
/// governance is immediate and serialized through one DID.
#[derive(Clone)]
pub struct SingleAdminEngine {
    /// Active and resolved proposals, keyed by proposal ID.
    proposals: HashMap<ProposalId, GovernanceProposal>,
    /// Resolves voter DIDs to their Ed25519 verifying keys for signature
    /// verification.
    key_resolver: KeyResolver,
}

impl SingleAdminEngine {
    /// Creates a new single-admin governance engine.
    ///
    /// The engine stores no admin: every call reads it from the
    /// [`GovernanceRoster`] in its [`GovernanceContext`], which the runtime
    /// builds from the role state (ADR-031 §6), so a `TransferAdmin` takes
    /// effect at the next call. The `key_resolver` maps DIDs to Ed25519
    /// verifying keys for vote signature verification.
    #[must_use]
    pub fn new(key_resolver: KeyResolver) -> Self {
        Self {
            proposals: HashMap::new(),
            key_resolver,
        }
    }

    /// The vote guards: the proposal exists (`ProposalNotFound`), then only
    /// the admin may act (`NotEligible`). Returns the proposal's status.
    fn guard_vote(
        &self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<ProposalStatus, GovernanceError> {
        let proposal =
            self.proposals
                .get(proposal_id)
                .ok_or_else(|| GovernanceError::ProposalNotFound {
                    id: hex::encode(proposal_id),
                })?;
        if !context.quorum.admin_acts(voter) {
            return Err(GovernanceError::NotEligible(
                "only the admin can act in single-admin governance".to_owned(),
            ));
        }
        Ok(proposal.status.clone())
    }

    /// Single-admin governance asks for no signed vote
    /// ([`VoteIntent::NoOp`]), so a signed vote is refused after the guards
    /// rather than ignored.
    fn refuse_signed_vote(
        &self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.guard_vote(proposal_id, voter, context)?;
        Err(GovernanceError::OperationNotSupported(
            "single-admin governance records no signed votes; proposing resolved the proposal"
                .to_owned(),
        ))
    }
}

impl GovernanceEngine for SingleAdminEngine {
    fn precheck_propose(
        &self,
        proposer: &DID,
        action: &GovernanceAction,
        context: &GovernanceContext,
    ) -> Result<ProposeIntent, GovernanceError> {
        self.check_proposer(proposer, context)?;
        let proposal_id = proposal_id_for(proposer, action, context)?;
        if self.proposals.contains_key(&proposal_id) {
            return Err(GovernanceError::DuplicateProposal(hex::encode(proposal_id)));
        }
        // The admin's implicit approval is signed; its key resolves before
        // anyone is asked to sign.
        let digest = vote_sign_digest(
            &self.key_resolver,
            &proposal_id,
            proposer,
            &VoteType::Approve,
            context,
        )?;
        Ok(ProposeIntent::SignApproval {
            proposal_id,
            timestamp: context.now,
            digest,
        })
    }

    fn propose_signed(
        &mut self,
        proposer: &DID,
        input: ProposalInput,
        context: &GovernanceContext,
        proposer_vote: Option<SignedVote>,
    ) -> Result<(GovernanceProposal, Vec<GovernanceEvent>), GovernanceError> {
        let action = input.action().clone();
        let intent = self.precheck_propose(proposer, &action, context)?;
        let proposal_id = intent.proposal_id();
        let admin_vote = proposer_vote_for(&intent, proposer_vote)?.ok_or(
            GovernanceError::ProposerVoteMismatch {
                expected_signed: true,
            },
        )?;
        check_signed_vote(
            &self.key_resolver,
            &proposal_id,
            proposer,
            &VoteType::Approve,
            context,
            &admin_vote,
        )?;

        // In single-admin mode, the proposal is immediately approved.
        let proposal = GovernanceProposal {
            proposal_id,
            context_id: context.context_id.clone(),
            proposer_did: proposer.clone(),
            input,
            status: ProposalStatus::Approved,
            created_at: context.now,
            voting_deadline: context.now, // Immediate resolution.
            approvals: vec![admin_vote],
            rejections: Vec::new(),
            created_at_epoch: context.current_epoch,
        };

        let events = vec![
            GovernanceEvent::ProposalCreated {
                proposal_id,
                proposer_did: proposer.clone(),
                action: Box::new(action),
                voting_deadline: context.now,
            },
            GovernanceEvent::VoteCast {
                proposal_id,
                voter_did: proposer.clone(),
                vote: VoteType::Approve,
            },
            GovernanceEvent::ProposalResolved {
                proposal_id,
                status: ProposalStatus::Approved,
            },
        ];

        self.proposals.insert(proposal_id, proposal.clone());

        Ok((proposal, events))
    }

    fn check_proposer(
        &self,
        proposer: &DID,
        context: &GovernanceContext,
    ) -> Result<(), GovernanceError> {
        // Only the admin, while a member, can propose in single-admin mode.
        if context.quorum.admin_acts(proposer) {
            Ok(())
        } else {
            Err(GovernanceError::NotAdmin)
        }
    }

    fn precheck_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        _vote: &VoteType,
        context: &GovernanceContext,
    ) -> Result<VoteIntent, GovernanceError> {
        // Proposing already resolved the proposal; a vote changes nothing and
        // signs nothing.
        Ok(VoteIntent::NoOp(self.guard_vote(
            proposal_id,
            voter,
            context,
        )?))
    }

    fn approve_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        _vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.refuse_signed_vote(proposal_id, voter, context)
    }

    fn reject_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        _vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.refuse_signed_vote(proposal_id, voter, context)
    }

    fn approve_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.refuse_signed_vote(proposal_id, vote.voter(), context)
    }

    fn reject_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.refuse_signed_vote(proposal_id, vote.voter(), context)
    }
    fn boxed_clone(&self) -> Box<dyn GovernanceEngine> {
        Box::new(self.clone())
    }

    fn model_config(&self, quorum: &GovernanceRoster) -> Option<GovernanceModelConfig> {
        quorum
            .admin
            .clone()
            .map(|admin_did| GovernanceModelConfig::SingleAdmin { admin_did })
    }

    fn eligible_voters(&self, context: &GovernanceContext) -> Vec<DID> {
        context
            .quorum
            .admin
            .iter()
            .filter(|admin| context.quorum.admin_acts(admin))
            .cloned()
            .collect()
    }

    fn get_proposal(&self, proposal_id: &ProposalId) -> Option<&GovernanceProposal> {
        self.proposals.get(proposal_id)
    }

    fn list_proposals(&self) -> Vec<GovernanceProposal> {
        self.proposals.values().cloned().collect()
    }

    fn pending_proposal_ids(&self) -> Vec<ProposalId> {
        self.proposals
            .iter()
            .filter(|(_, p)| p.status.is_pending())
            .map(|(id, _)| *id)
            .collect()
    }

    fn invalidate_proposal(
        &mut self,
        proposal_id: &ProposalId,
        reason: String,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError> {
        invalidate_in(&mut self.proposals, proposal_id, reason)
    }

    fn expire_proposal(
        &mut self,
        proposal_id: &ProposalId,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError> {
        expire_in(&mut self.proposals, proposal_id)
    }

    fn discard_votes_of_departed_member(&mut self, voter: &DID) {
        discard_member_votes_in(&mut self.proposals, voter);
    }

    fn checkpoint_cosignature_requirements(&self, _quorum: &GovernanceRoster) -> (Vec<DID>, usize) {
        // SingleAdmin: admin signature only, no cosignatures required (ADR-031 §9)
        (Vec::new(), 0)
    }

    fn validate_checkpoint_cosignatures(
        &self,
        _quorum: &GovernanceRoster,
        cosignatures: &[CosignedCheckpoint],
        _checkpoint_hash: &[u8; 32],
    ) -> Result<CheckpointAttestationStatus, GovernanceError> {
        // SingleAdmin: cosignatures should be empty, always FullyAttested with admin signature
        if cosignatures.is_empty() {
            Ok(CheckpointAttestationStatus::FullyAttested)
        } else {
            Err(GovernanceError::NotEligible(format!(
                "SingleAdmin checkpoints must have empty cosignatures, found {}",
                cosignatures.len()
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// Conflict Detection
// ---------------------------------------------------------------------------

/// Detects if two governance actions conflict with each other (ADR-031 §7).
///
/// Two approved proposals are considered conflicting if they cannot both be
/// executed without creating an inconsistent context state. This function
/// implements the conflict detection rules from ADR-031 section 7.
///
/// # Conflict types detected:
/// - Mutual `RemoveMember` proposals (each targeting the other's proposer)
/// - Competing `ChangeRole` proposals for the same DID with different roles
/// - Competing `ModifyCeiling` proposals with different ceiling sets
/// - `RemoveMember` + `ChangeRole` for the same DID
/// - `Revoke` + `RestoreAccess` for the same DID
/// - Multiple `Revoke` for same DID with different scopes
/// - Multiple `SuspendMember` for same DID
/// - `SuspendMember` + `RestoreAccess` for same DID
/// - `AddMember` + `RemoveMember` for the same DID, the pair the `member:X`
///   conflict key of `07-trust-validation-and-capabilities.md` §7.3.1.1
///   ("Conflicts") decides by anchor in the governance state
///
/// # Arguments
/// * `action_a` - The first governance action
/// * `proposer_a` - The DID of the proposer of `action_a`
/// * `action_b` - The second governance action
/// * `proposer_b` - The DID of the proposer of `action_b`
///
/// # Returns
/// `true` if the actions conflict, `false` otherwise.
#[must_use]
pub fn actions_conflict(
    action_a: &GovernanceAction,
    proposer_a: &DID,
    action_b: &GovernanceAction,
    proposer_b: &DID,
) -> bool {
    use GovernanceAction::{
        AddMember, AddSigner, ChangeRole, ModifyCeiling, ModifyPruningPolicy, ModifyThreshold,
        ReconfigureGovernance, RemoveMember, RemoveSigner, ResetMember, RestoreAccess,
        RevokeAccess, RotateContentKeys, SuspendAccess, SuspendCapability,
    };

    // Canonical conflict matrix. The sync module's `actions_conflict`
    // delegates here for offline-merge conflict detection (ADR-029 / ADR-031).

    match (action_a, action_b) {
        // Competing ChangeRole proposals for the same DID with different roles
        (
            ChangeRole {
                did: did_a,
                new_role: role_a,
            },
            ChangeRole {
                did: did_b,
                new_role: role_b,
            },
        ) => did_a == did_b && role_a != role_b,

        // Any two concurrent modifications to the same global context property
        // conflict — the values may or may not differ, but concurrent
        // modification is unsafe (ADR-031 §7).
        (ModifyCeiling { .. }, ModifyCeiling { .. })
        | (ModifyThreshold { .. }, ModifyThreshold { .. })
        | (ModifyPruningPolicy { .. }, ModifyPruningPolicy { .. })
        | (ReconfigureGovernance { .. }, ReconfigureGovernance { .. })
        // Concurrent context-wide key rotations conflict (global property mutation).
        | (RotateContentKeys { .. }, RotateContentKeys { .. }) => true,

        // Two concurrent ejections of the same member conflict (ADR-031 §7:
        // concurrent modifications to the same membership state).
        // Also catches mutual ejection (each proposer ejects the other).
        (RemoveMember { did: did_a, .. }, RemoveMember { did: did_b, .. }) => {
            did_a == did_b || (did_a == proposer_b && did_b == proposer_a)
        }

        // Any two concurrent enforcement actions targeting the same DID
        // conflict — they all modify the target's access or membership
        // state, and concurrent modification is unsafe (ADR-031 §7).
        // This covers same-type pairs AND cross-type pairs.
        (RemoveMember { did: did_a, .. }, ChangeRole { did: did_b, .. })
        | (ChangeRole { did: did_a, .. }, RemoveMember { did: did_b, .. })
        // Same-type pairs:
        | (RevokeAccess { did: did_a, .. }, RevokeAccess { did: did_b, .. })
        | (SuspendCapability { did: did_a, .. }, SuspendCapability { did: did_b, .. })
        | (SuspendAccess { did: did_a, .. }, SuspendAccess { did: did_b, .. })
        | (RestoreAccess { did: did_a, .. }, RestoreAccess { did: did_b, .. })
        // Cross-type enforcement pairs:
        | (SuspendCapability { did: did_a, .. }, SuspendAccess { did: did_b, .. })
        | (SuspendAccess { did: did_a, .. }, SuspendCapability { did: did_b, .. })
        | (SuspendCapability { did: did_a, .. }, RevokeAccess { did: did_b, .. })
        | (RevokeAccess { did: did_a, .. }, SuspendCapability { did: did_b, .. })
        | (SuspendAccess { did: did_a, .. }, RevokeAccess { did: did_b, .. })
        | (RevokeAccess { did: did_a, .. }, SuspendAccess { did: did_b, .. })
        | (RemoveMember { did: did_a, .. }, RevokeAccess { did: did_b, .. })
        | (RevokeAccess { did: did_a, .. }, RemoveMember { did: did_b, .. })
        | (RemoveMember { did: did_a, .. }, SuspendCapability { did: did_b, .. })
        | (SuspendCapability { did: did_a, .. }, RemoveMember { did: did_b, .. })
        | (RemoveMember { did: did_a, .. }, SuspendAccess { did: did_b, .. })
        | (SuspendAccess { did: did_a, .. }, RemoveMember { did: did_b, .. })
        // Enforcement + RestoreAccess:
        | (RevokeAccess { did: did_a, .. }, RestoreAccess { did: did_b, .. })
        | (RestoreAccess { did: did_a, .. }, RevokeAccess { did: did_b, .. })
        | (SuspendCapability { did: did_a, .. }, RestoreAccess { did: did_b, .. })
        | (RestoreAccess { did: did_a, .. }, SuspendCapability { did: did_b, .. })
        | (SuspendAccess { did: did_a, .. }, RestoreAccess { did: did_b, .. })
        | (RestoreAccess { did: did_a, .. }, SuspendAccess { did: did_b, .. })
        | (RemoveMember { did: did_a, .. }, RestoreAccess { did: did_b, .. })
        | (RestoreAccess { did: did_a, .. }, RemoveMember { did: did_b, .. })
        // An Add of X and a Remove of X both hold `member:X` (ADR-031 §7,
        // spec 07 §7.3.1.1 "Conflicts").
        | (AddMember { did: did_a, .. }, RemoveMember { did: did_b, .. })
        | (RemoveMember { did: did_a, .. }, AddMember { did: did_b, .. })
        // ResetMember forces a group state reset — concurrent modifications
        // to the same member's access/membership state are unsafe (ADR-031 §7).
        | (ResetMember { did: did_a, .. }, RemoveMember { did: did_b, .. })
        | (RemoveMember { did: did_a, .. }, ResetMember { did: did_b, .. })
        | (ResetMember { did: did_a, .. }, ChangeRole { did: did_b, .. })
        | (ChangeRole { did: did_a, .. }, ResetMember { did: did_b, .. })
        | (ResetMember { did: did_a, .. }, SuspendCapability { did: did_b, .. })
        | (SuspendCapability { did: did_a, .. }, ResetMember { did: did_b, .. })
        | (ResetMember { did: did_a, .. }, SuspendAccess { did: did_b, .. })
        | (SuspendAccess { did: did_a, .. }, ResetMember { did: did_b, .. })
        | (ResetMember { did: did_a, .. }, RevokeAccess { did: did_b, .. })
        | (RevokeAccess { did: did_a, .. }, ResetMember { did: did_b, .. })
        | (ResetMember { did: did_a, .. }, RestoreAccess { did: did_b, .. })
        | (RestoreAccess { did: did_a, .. }, ResetMember { did: did_b, .. })
        // Two concurrent ResetMember on the same DID conflict.
        | (ResetMember { did: did_a, .. }, ResetMember { did: did_b, .. }) => did_a == did_b,

        // AddSigner and RemoveSigner for the same DID conflict.
        (AddSigner { did: add_did }, RemoveSigner { did: remove_did })
        | (RemoveSigner { did: remove_did }, AddSigner { did: add_did }) => add_did == remove_did,

        // All other action pairs are non-conflicting.
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::doc_markdown
)]
mod tests {
    use super::majority::MajorityVoteEngine;
    use super::multisig::ThresholdEngine;
    use super::unanimity::UnanimityEngine;
    use super::*;

    fn alice() -> DID {
        DID::from("did:dht:z6MkAlice")
    }

    fn bob() -> DID {
        DID::from("did:dht:z6MkBob")
    }

    fn carol() -> DID {
        DID::from("did:dht:z6MkCarol")
    }

    /// Returns a deterministic signing key for use in governance tests.
    ///
    /// The seed is arbitrary -- tests only care that the key is valid,
    /// not that it corresponds to a real DID.
    fn test_signing_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
    }

    /// Returns a second deterministic signing key (different from
    /// [`test_signing_key`]) for multi-party test scenarios.
    fn test_signing_key_2() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[2u8; 32])
    }

    /// Returns the signing key for the given seed byte (deterministic).
    fn sk_for(seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    /// Signs `data` with the signing key seeded by `seed` and returns the
    /// signature bytes as a `Vec<u8>`.
    fn sign_with(seed: u8, data: &[u8]) -> Vec<u8> {
        use ed25519_dalek::Signer;
        sk_for(seed).sign(data).to_bytes().to_vec()
    }

    /// Mock key resolver that maps test DIDs to their corresponding signing
    /// key's verifying key. Alice -> [1u8;32], Bob -> [2u8;32], etc.
    fn mock_resolver() -> KeyResolver {
        Arc::new(|did: &DID, _kid: SigningKeyId| {
            let did_str: &str = did.as_ref();
            match did_str {
                "did:dht:z6MkAlice" => Some(sk_for(1).verifying_key()),
                "did:dht:z6MkBob" => Some(sk_for(2).verifying_key()),
                "did:dht:z6MkCarol" => Some(sk_for(3).verifying_key()),
                "did:dht:z6MkCharlie" => Some(sk_for(4).verifying_key()),
                "did:dht:z6MkDavid" => Some(sk_for(5).verifying_key()),
                "did:dht:z6MkEve" => Some(sk_for(6).verifying_key()),
                _ => None,
            }
        })
    }

    fn test_context(admin: &DID) -> GovernanceContext {
        GovernanceContext {
            quorum: crate::context::governance::GovernanceRoster::single_admin(admin.clone()),
            context_id: "ctx-test-001".to_owned(),
            members: vec![
                (admin.clone(), "admin".to_owned()),
                (bob(), "member".to_owned()),
                (carol(), "member".to_owned()),
            ],
            current_epoch: Some(1),
            now: 1_700_000_000,
        }
    }

    // -----------------------------------------------------------------------
    // AccessScope serialization roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn access_scope_read_roundtrip() {
        let scope = AccessScope::Read;
        let json = serde_json::to_string(&scope).unwrap();
        let deserialized: AccessScope = serde_json::from_str(&json).unwrap();
        assert_eq!(scope, deserialized);
    }

    #[test]
    fn access_scope_write_roundtrip() {
        let scope = AccessScope::Write;
        let json = serde_json::to_string(&scope).unwrap();
        let deserialized: AccessScope = serde_json::from_str(&json).unwrap();
        assert_eq!(scope, deserialized);
    }

    #[test]
    fn access_scope_both_roundtrip() {
        let scope = AccessScope::Both;
        let json = serde_json::to_string(&scope).unwrap();
        let deserialized: AccessScope = serde_json::from_str(&json).unwrap();
        assert_eq!(scope, deserialized);
    }

    #[test]
    fn access_scope_variants_are_distinct() {
        assert_ne!(AccessScope::Read, AccessScope::Write);
        assert_ne!(AccessScope::Read, AccessScope::Both);
        assert_ne!(AccessScope::Write, AccessScope::Both);
    }

    // -----------------------------------------------------------------------
    // ProposalStatus tests
    // -----------------------------------------------------------------------

    #[test]
    fn proposal_status_pending_is_not_terminal() {
        assert!(ProposalStatus::Pending.is_pending());
        assert!(!ProposalStatus::Pending.is_terminal());
    }

    #[test]
    fn proposal_status_approved_is_terminal() {
        assert!(ProposalStatus::Approved.is_terminal());
        assert!(!ProposalStatus::Approved.is_pending());
    }

    #[test]
    fn proposal_status_rejected_is_terminal() {
        let status = ProposalStatus::Rejected {
            reason: RejectionReason::AdminRejected,
        };
        assert!(status.is_terminal());
        assert!(!status.is_pending());
    }

    #[test]
    fn proposal_status_expired_is_terminal() {
        assert!(ProposalStatus::Expired.is_terminal());
    }

    #[test]
    fn proposal_status_cancelled_is_terminal() {
        assert!(ProposalStatus::Cancelled.is_terminal());
    }

    #[test]
    fn proposal_status_invalidated_is_terminal() {
        let status = ProposalStatus::Invalidated {
            reason: "epoch reset".to_owned(),
        };
        assert!(status.is_terminal());
    }

    // -----------------------------------------------------------------------
    // ProposalStatus serialization
    // -----------------------------------------------------------------------

    #[test]
    fn proposal_status_serialization_roundtrip() {
        let statuses = vec![
            ProposalStatus::Pending,
            ProposalStatus::Approved,
            ProposalStatus::Rejected {
                reason: RejectionReason::AdminRejected,
            },
            ProposalStatus::Rejected {
                reason: RejectionReason::MajorityRejected,
            },
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: bob() },
            },
            ProposalStatus::Rejected {
                reason: RejectionReason::ApprovalImpossible,
            },
            ProposalStatus::Rejected {
                reason: RejectionReason::InsufficientParticipation,
            },
            ProposalStatus::Expired,
            ProposalStatus::Cancelled,
            ProposalStatus::Invalidated {
                reason: "test".to_owned(),
            },
        ];

        for status in &statuses {
            let json = serde_json::to_string(status).expect("serialize");
            let deserialized: ProposalStatus = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(&deserialized, status);
        }
    }

    // -----------------------------------------------------------------------
    // GovernanceAction serialization
    // -----------------------------------------------------------------------

    /// Returns all 28 `GovernanceAction` variants for serialization testing.
    /// Split into two helpers to stay within the function line limit.
    fn all_governance_actions() -> Vec<GovernanceAction> {
        let mut actions = governance_actions_core();
        actions.extend(governance_actions_extended());
        actions
    }

    /// Core governance actions (membership, outlets, settings, access control).
    fn governance_actions_core() -> Vec<GovernanceAction> {
        vec![
            GovernanceAction::AddMember {
                did: bob(),
                role: "member".to_owned(),
            },
            GovernanceAction::RemoveMember {
                did: bob(),
                reason: Some("inactive".to_owned()),
            },
            GovernanceAction::ChangeRole {
                did: bob(),
                new_role: "observer".to_owned(),
            },
            GovernanceAction::RegisterOutlet {
                registration: Box::new(OutletRegistrationTerms {
                    outlet_id: "search".to_owned(),
                    kind: crate::context::outlets::OutletKind::Action,
                    reads_context: crate::context::outlets::ContextReadAreas::ALL,
                    declared_capabilities: Vec::new(),
                    name: "search".to_owned(),
                    description: "Search outlet".to_owned(),
                    schema: crate::context::outlets::OutletSchema {
                        input_schema: serde_json::json!({"type": "object"}),
                        output_schema: serde_json::json!({"type": "object"}),
                        aggregate_schema: None,
                    },
                    implementation_hash: [0u8; 32],
                    test_vectors: vec![],
                    message_catalog: Vec::new(),
                    operator_did: "did:dht:z6MkTestOperator".into(),
                    cost: None,
                    registered_at: 0,
                }),
            },
            GovernanceAction::RemoveOutlet {
                outlet_id: "search".to_owned(),
            },
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::MessagesRead],
            },
            GovernanceAction::CloseContext {
                reason: Some("done".to_owned()),
            },
            GovernanceAction::ExtendTtl {
                additional_secs: 3600,
            },
            GovernanceAction::TransferAdmin { new_admin: bob() },
            GovernanceAction::CreateChildContext {
                match_hash: [0x5c; 32],
            },
            GovernanceAction::SuspendCapability {
                did: bob(),
                capabilities: vec![Capability::MessagesWrite],
            },
            GovernanceAction::RevokeAccess {
                did: bob(),
                access: AccessScope::Both,
            },
            GovernanceAction::RestoreAccess {
                did: bob(),
                capabilities: vec![Capability::MessagesRead, Capability::MessagesWrite],
            },
            GovernanceAction::ModifyPruningPolicy {
                new_policy: PruningPolicy::default(),
            },
        ]
    }

    /// Extended governance actions (signers, interfaces, structural,
    /// content access, economic).
    fn governance_actions_extended() -> Vec<GovernanceAction> {
        use crate::context::outlets::interface::OutletInterface;

        vec![
            GovernanceAction::AddSigner { did: carol() },
            GovernanceAction::RemoveSigner { did: carol() },
            GovernanceAction::ModifyThreshold { new_threshold: 2 },
            GovernanceAction::EstablishOutletInterface {
                interface: OutletInterface {
                    source_context: "ctx-src".to_owned(),
                    target_context: "ctx-tgt".to_owned(),
                    outlet_id: "outlet-1".to_owned(),
                    rate_limit: None,
                    inbound_rate_limit: None,
                    per_caller_rate_limit: None,
                    approved_by_source: true,
                    approved_by_target: false,
                    outbound_policy: None,
                    inbound_policy: None,
                },
            },
            GovernanceAction::ResetMember {
                did: bob(),
                reason: "group state corruption".to_owned(),
            },
            GovernanceAction::ResolveConflict {
                proposal_a: [1u8; 32],
                proposal_b: [2u8; 32],
                resolution: ConflictResolution::AcceptProposal {
                    winner_id: [1u8; 32],
                },
            },
            GovernanceAction::PromoteContext,
            GovernanceAction::RotateContentKeys {
                reason: Some("periodic hygiene".to_owned()),
            },
            GovernanceAction::ReconfigureGovernance {
                changes: vec![
                    GovernanceReconfigAction::RemoveInactiveSigner { did: carol() },
                    GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 },
                ],
                justification: DeadlockJustification {
                    unavailable_dids: vec![carol()],
                    missed_windows: vec![(carol(), 5)],
                    detected_at: 1_700_000_000,
                },
            },
            GovernanceAction::SetEconomicPolicy {
                policy: crate::economy::types::EconomicPolicy {
                    locked: false,
                    cost_schedule: crate::economy::types::CostSchedule {
                        currency: crate::economy::types::CurrencyCode::from_code("USD").unwrap(),
                        per_message: Some(Amount::new(1)),
                        per_outlet_call: None,
                        per_join: None,
                        per_period: None,
                        per_byte_stored: None,
                    },
                    payment_adapters: vec![],
                    pricing_formula: None,
                    payee: DID::from("did:dht:z6MkPayee"),
                },
            },
            GovernanceAction::ApproveSpend {
                spender: bob(),
                amount: Amount::new(1000),
                purpose: "outlet costs".to_owned(),
            },
            GovernanceAction::LockEconomicPolicy,
            GovernanceAction::ProposeContextMigration {
                new_context_params: Box::new(crate::context::params::ContextParams::for_test()),
                reason: "protocol upgrade".to_owned(),
                grace_period_secs: 604_800,
                auto_invite: true,
            },
            GovernanceAction::CancelContextMigration,
        ]
    }

    #[test]
    fn governance_action_serialization_roundtrip() {
        let actions = all_governance_actions();

        // Verify all 28 variants are covered.
        assert_eq!(
            actions.len(),
            28,
            "all GovernanceAction variants must be tested"
        );

        for action in &actions {
            let json = serde_json::to_string(action).expect("serialize");
            let deserialized: GovernanceAction = serde_json::from_str(&json).expect("deserialize");
            let json2 = serde_json::to_string(&deserialized).expect("re-serialize");
            assert_eq!(json, json2, "round-trip mismatch for action");
        }
    }

    // -----------------------------------------------------------------------
    // GovernanceModelConfig serialization
    // -----------------------------------------------------------------------

    #[test]
    fn governance_model_config_serialization_roundtrip() {
        let configs = vec![
            GovernanceModelConfig::SingleAdmin { admin_did: alice() },
            GovernanceModelConfig::Threshold {
                signers: vec![alice(), bob(), carol()],
                threshold: 2,
                voting_window_secs: 86_400,
            },
            GovernanceModelConfig::Majority {
                voting_window_secs: 86_400,
                min_participation_bps: 5000,
            },
            GovernanceModelConfig::Unanimity {
                voting_window_secs: 172_800,
            },
        ];

        for config in &configs {
            let json = serde_json::to_string(config).expect("serialize");
            let deserialized: GovernanceModelConfig =
                serde_json::from_str(&json).expect("deserialize");
            assert_eq!(&deserialized, config);
        }
    }

    // -----------------------------------------------------------------------
    // GovernanceEvent serialization
    // -----------------------------------------------------------------------

    #[test]
    fn governance_event_serialization_roundtrip() {
        let events = vec![
            GovernanceEvent::ProposalCreated {
                proposal_id: [1u8; 32],
                proposer_did: alice(),
                action: Box::new(GovernanceAction::AddMember {
                    did: bob(),
                    role: "member".to_owned(),
                }),
                voting_deadline: 1_700_000_000,
            },
            GovernanceEvent::VoteCast {
                proposal_id: [1u8; 32],
                voter_did: alice(),
                vote: VoteType::Approve,
            },
            GovernanceEvent::ProposalResolved {
                proposal_id: [1u8; 32],
                status: ProposalStatus::Approved,
            },
        ];

        for event in &events {
            let json = serde_json::to_string(event).expect("serialize");
            let _deserialized: GovernanceEvent = serde_json::from_str(&json).expect("deserialize");
        }
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: propose auto-approves for admin
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_propose_auto_approves() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::AddMember {
            did: DID::from("did:dht:z6MkDave"),
            role: "member".to_owned(),
        };

        let (proposal, events) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        // Proposal should be immediately approved.
        assert_eq!(proposal.status, ProposalStatus::Approved);
        assert_eq!(proposal.proposer_did, admin);
        assert_eq!(proposal.context_id, "ctx-test-001");
        assert_eq!(proposal.approvals.len(), 1);
        assert_eq!(proposal.approvals[0].voter_did, admin);
        assert!(proposal.rejections.is_empty());
        assert_eq!(proposal.created_at_epoch, Some(1));

        // Three events: created, vote cast, resolved.
        assert_eq!(events.len(), 3);
        assert!(matches!(events[0], GovernanceEvent::ProposalCreated { .. }));
        assert!(matches!(events[1], GovernanceEvent::VoteCast { .. }));
        assert!(matches!(
            events[2],
            GovernanceEvent::ProposalResolved { .. }
        ));

        // Verify the resolved event has Approved status.
        if let GovernanceEvent::ProposalResolved { status, .. } = &events[2] {
            assert_eq!(status, &ProposalStatus::Approved);
        } else {
            panic!("expected ProposalResolved event");
        }
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: non-admin cannot propose
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_non_admin_cannot_propose() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::AddMember {
            did: DID::from("did:dht:z6MkDave"),
            role: "member".to_owned(),
        };

        let result = engine.propose(
            &bob(),
            action.try_into().expect("a plain action"),
            &ctx,
            &test_signing_key_2(),
        );
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), GovernanceError::NotAdmin));
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: approve is no-op for admin
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_approve_is_noop_for_admin() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        // Approve on an already-approved proposal returns the current status.
        let (status, events) = engine
            .approve(&proposal.proposal_id, &admin, &ctx, &test_signing_key())
            .expect("approve");
        assert_eq!(status, ProposalStatus::Approved);
        assert!(events.is_empty(), "no-op should produce no events");
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: reject is no-op for admin
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_reject_is_noop_for_admin() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        let (status, events) = engine
            .reject(&proposal.proposal_id, &admin, &ctx, &test_signing_key())
            .expect("reject");
        assert_eq!(status, ProposalStatus::Approved);
        assert!(events.is_empty());
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: non-admin cannot approve
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_non_admin_cannot_approve() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        let result = engine.approve(&proposal.proposal_id, &bob(), &ctx, &test_signing_key_2());
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: non-admin cannot reject
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_non_admin_cannot_reject() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        let result = engine.reject(&proposal.proposal_id, &bob(), &ctx, &test_signing_key_2());
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: approve/reject with unknown proposal ID
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_approve_unknown_proposal() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        let fake_id = [0u8; 32];

        let result = engine.approve(&fake_id, &admin, &ctx, &test_signing_key());
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotFound { .. }
        ));
    }

    #[test]
    fn single_admin_reject_unknown_proposal() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        let fake_id = [0u8; 32];

        let result = engine.reject(&fake_id, &admin, &ctx, &test_signing_key());
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotFound { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: model_config returns correct variant
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_model_config() {
        let admin = alice();
        let engine = SingleAdminEngine::new(mock_resolver());

        let config = engine.model_config(&GovernanceRoster::single_admin(admin.clone()));
        assert_eq!(
            config,
            Some(GovernanceModelConfig::SingleAdmin { admin_did: admin })
        );
        assert_eq!(engine.model_config(&GovernanceRoster::default()), None);
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: eligible_voters returns only admin
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_eligible_voters() {
        let admin = alice();
        let engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let voters = engine.eligible_voters(&ctx);
        assert_eq!(voters, vec![admin]);
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: get_proposal returns stored proposal
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_get_proposal() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::AddMember {
            did: bob(),
            role: "member".to_owned(),
        };

        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");
        let stored = engine.get_proposal(&proposal.proposal_id);
        assert!(stored.is_some());
        assert_eq!(stored.unwrap().proposal_id, proposal.proposal_id);
    }

    #[test]
    fn single_admin_get_proposal_not_found() {
        let engine = SingleAdminEngine::new(mock_resolver());
        let fake_id = [0u8; 32];
        assert!(engine.get_proposal(&fake_id).is_none());
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: admin transfer
    // -----------------------------------------------------------------------

    /// The engine stores no admin: it acts on the admin the roster names, so
    /// a `TransferAdmin` applied to the role state moves the authority at the
    /// next call, and an admin that is no longer a member cannot act.
    #[test]
    fn single_admin_reads_the_admin_from_the_roster() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::TransferAdmin { new_admin: bob() };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");
        assert_eq!(proposal.status, ProposalStatus::Approved);

        // The role state now names Bob.
        let after = test_context(&admin).with_quorum(GovernanceRoster::single_admin(bob()));
        assert_eq!(
            engine.model_config(&after.quorum),
            Some(GovernanceModelConfig::SingleAdmin { admin_did: bob() })
        );
        let action = GovernanceAction::CloseContext { reason: None };
        let result = engine.propose(
            &admin,
            action.try_into().expect("a plain action"),
            &after,
            &test_signing_key(),
        );
        assert!(matches!(result.unwrap_err(), GovernanceError::NotAdmin));
        let action = GovernanceAction::CloseContext { reason: None };
        assert!(
            engine
                .propose(
                    &bob(),
                    action.try_into().expect("a plain action"),
                    &after,
                    &test_signing_key_2()
                )
                .is_ok()
        );

        // An admin that is not a member neither proposes nor votes.
        let departed = test_context(&admin).with_quorum(GovernanceRoster {
            admin_is_member: false,
            ..GovernanceRoster::single_admin(admin.clone())
        });
        let action = GovernanceAction::RotateContentKeys { reason: None };
        let result = engine.propose(
            &admin,
            action.try_into().expect("a plain action"),
            &departed,
            &test_signing_key(),
        );
        assert!(matches!(result.unwrap_err(), GovernanceError::NotAdmin));
        assert_eq!(engine.eligible_voters(&departed), [] as [DID; 0]);
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: multiple proposals produce distinct IDs
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_distinct_proposal_ids() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());

        let ctx1 = GovernanceContext {
            quorum: crate::context::governance::GovernanceRoster::single_admin(admin.clone()),
            context_id: "ctx-1".to_owned(),
            members: vec![(admin.clone(), "admin".to_owned())],
            current_epoch: Some(1),
            now: 1_000,
        };

        let ctx2 = GovernanceContext {
            quorum: crate::context::governance::GovernanceRoster::single_admin(admin.clone()),
            context_id: "ctx-1".to_owned(),
            members: vec![(admin.clone(), "admin".to_owned())],
            current_epoch: Some(1),
            now: 1_001, // Different timestamp.
        };

        let action1 = GovernanceAction::CloseContext { reason: None };
        let action2 = GovernanceAction::CloseContext { reason: None };

        let sk = test_signing_key();
        let (p1, _) = engine
            .propose(
                &admin,
                action1.try_into().expect("a plain action"),
                &ctx1,
                &sk,
            )
            .expect("propose 1");
        let (p2, _) = engine
            .propose(
                &admin,
                action2.try_into().expect("a plain action"),
                &ctx2,
                &sk,
            )
            .expect("propose 2");

        assert_ne!(p1.proposal_id, p2.proposal_id);
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine: all GovernanceAction variants can be proposed
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_propose_all_action_variants() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let actions: Vec<GovernanceAction> = vec![
            GovernanceAction::AddMember {
                did: DID::from("did:dht:z6MkDave"),
                role: "member".to_owned(),
            },
            GovernanceAction::RemoveMember {
                did: bob(),
                reason: None,
            },
            GovernanceAction::ChangeRole {
                did: bob(),
                new_role: "observer".to_owned(),
            },
            GovernanceAction::RegisterOutlet {
                registration: Box::new(OutletRegistrationTerms {
                    outlet_id: "calc".to_owned(),
                    kind: crate::context::outlets::OutletKind::Action,
                    reads_context: crate::context::outlets::ContextReadAreas::ALL,
                    declared_capabilities: Vec::new(),
                    name: "calc".to_owned(),
                    description: "Calculator outlet".to_owned(),
                    schema: crate::context::outlets::OutletSchema {
                        input_schema: serde_json::json!({"type": "object"}),
                        output_schema: serde_json::json!({"type": "object"}),
                        aggregate_schema: None,
                    },
                    implementation_hash: [0u8; 32],
                    test_vectors: vec![],
                    message_catalog: Vec::new(),
                    operator_did: "did:dht:z6MkTestOperator".into(),
                    cost: None,
                    registered_at: 0,
                }),
            },
            GovernanceAction::RemoveOutlet {
                outlet_id: "calc".to_owned(),
            },
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::MessagesRead, Capability::MessagesWrite],
            },
            GovernanceAction::CloseContext {
                reason: Some("done".to_owned()),
            },
            GovernanceAction::ExtendTtl {
                additional_secs: 7200,
            },
            GovernanceAction::TransferAdmin { new_admin: carol() },
            GovernanceAction::SetEconomicPolicy {
                policy: crate::economy::types::EconomicPolicy {
                    locked: false,
                    cost_schedule: crate::economy::types::CostSchedule {
                        currency: crate::economy::types::CurrencyCode::from_code("USD").unwrap(),
                        per_message: Some(crate::economy::types::Amount::new(1)),
                        per_outlet_call: None,
                        per_join: None,
                        per_period: None,
                        per_byte_stored: None,
                    },
                    payment_adapters: vec![],
                    pricing_formula: None,
                    payee: DID::from("did:dht:z6MkPayee"),
                },
            },
            GovernanceAction::ApproveSpend {
                spender: bob(),
                amount: Amount::new(1000),
                purpose: "outlet costs".to_owned(),
            },
            GovernanceAction::LockEconomicPolicy,
        ];

        let sk = test_signing_key();
        for (i, action) in actions.into_iter().enumerate() {
            // Use different timestamps to get distinct proposal IDs.
            let mut ctx_i = ctx.clone();
            ctx_i.now = 1_700_000_000 + i as u64;

            let (proposal, events) = engine
                .propose(
                    &admin,
                    action.try_into().expect("a plain action"),
                    &ctx_i,
                    &sk,
                )
                .unwrap_or_else(|e| panic!("propose action {i} failed: {e}"));

            assert_eq!(proposal.status, ProposalStatus::Approved);
            assert_eq!(events.len(), 3);
            assert_eq!(proposal.child_params(), None);
        }
    }

    /// A `CreateChildContext` is proposed through its input, and the
    /// proposal carries the `child_params` its `match_hash` hashes; the bare
    /// action is refused.
    #[test]
    fn single_admin_propose_create_child_context_carries_child_params() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        let sk = test_signing_key();
        let child = child_params::ChildParams::for_test_of(&ContextParams::for_test())
            .expect("child_params");
        let (proposal, events) = engine
            .propose(
                &admin,
                ProposalInput::create_child_context(child.clone()),
                &ctx,
                &sk,
            )
            .expect("propose CreateChildContext");
        assert_eq!(proposal.status, ProposalStatus::Approved);
        assert_eq!(events.len(), 3);
        assert_eq!(
            proposal.action(),
            &GovernanceAction::CreateChildContext {
                match_hash: child.match_hash()
            }
        );
        assert_eq!(proposal.child_params(), Some(&child));
    }

    // -----------------------------------------------------------------------
    // GovernanceEngine is object-safe (compile-time check)
    // -----------------------------------------------------------------------

    #[test]
    fn governance_engine_is_object_safe() {
        fn assert_object_safe(_: &dyn GovernanceEngine) {}
        let engine = SingleAdminEngine::new(mock_resolver());
        assert_object_safe(&engine);
    }

    // -----------------------------------------------------------------------
    // SingleAdminEngine is Send + Sync (compile-time check)
    // -----------------------------------------------------------------------

    #[test]
    fn single_admin_engine_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SingleAdminEngine>();
    }

    // -----------------------------------------------------------------------
    // Proposal lifecycle state machine enforcement via SingleAdmin
    // -----------------------------------------------------------------------

    #[test]
    fn proposal_lifecycle_state_machine_single_admin() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        // 1. Propose -> immediately Approved (state: Pending -> Approved).
        let action = GovernanceAction::AddMember {
            did: DID::from("did:dht:z6MkDave"),
            role: "member".to_owned(),
        };
        let (proposal, events) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        // Verify the events trace the full lifecycle.
        assert!(matches!(
            &events[0],
            GovernanceEvent::ProposalCreated { .. }
        ));
        assert!(matches!(&events[1], GovernanceEvent::VoteCast { .. }));
        assert!(matches!(
            &events[2],
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Approved,
                ..
            }
        ));

        // 2. Subsequent approve/reject on resolved proposal are no-ops.
        let (status, events) = engine
            .approve(&proposal.proposal_id, &admin, &ctx, &test_signing_key())
            .expect("approve");
        assert_eq!(status, ProposalStatus::Approved);
        assert!(events.is_empty());

        let (status, events) = engine
            .reject(&proposal.proposal_id, &admin, &ctx, &test_signing_key())
            .expect("reject");
        assert_eq!(status, ProposalStatus::Approved);
        assert!(events.is_empty());
    }

    // -----------------------------------------------------------------------
    // compute_proposal_id is deterministic
    // -----------------------------------------------------------------------

    #[test]
    fn compute_proposal_id_deterministic() {
        let id1 = compute_proposal_id("ctx-1", &alice(), b"action", 1000);
        let id2 = compute_proposal_id("ctx-1", &alice(), b"action", 1000);
        assert_eq!(id1, id2);
    }

    #[test]
    fn compute_proposal_id_different_inputs() {
        let id1 = compute_proposal_id("ctx-1", &alice(), b"action", 1000);
        let id2 = compute_proposal_id("ctx-2", &alice(), b"action", 1000);
        let id3 = compute_proposal_id("ctx-1", &bob(), b"action", 1000);
        let id4 = compute_proposal_id("ctx-1", &alice(), b"other", 1000);
        let id5 = compute_proposal_id("ctx-1", &alice(), b"action", 1001);

        assert_ne!(id1, id2);
        assert_ne!(id1, id3);
        assert_ne!(id1, id4);
        assert_ne!(id1, id5);
    }

    // -----------------------------------------------------------------------
    // GovernanceError display messages
    // -----------------------------------------------------------------------

    #[test]
    fn governance_error_display() {
        assert_eq!(
            format!("{}", GovernanceError::NotAdmin),
            "proposer is not the admin"
        );

        assert_eq!(
            format!(
                "{}",
                GovernanceError::NotEligible("not a signer".to_owned())
            ),
            "voter is not eligible: not a signer"
        );

        assert_eq!(
            format!(
                "{}",
                GovernanceError::ProposalNotFound {
                    id: "abcd".to_owned()
                }
            ),
            "proposal not found: abcd"
        );

        assert_eq!(
            format!(
                "{}",
                GovernanceError::ProposalNotPending {
                    status: "Approved".to_owned()
                }
            ),
            "proposal is not pending (current status: Approved)"
        );

        assert_eq!(
            format!("{}", GovernanceError::AlreadyVoted),
            "voter has already voted on this proposal"
        );

        assert_eq!(
            format!(
                "{}",
                GovernanceError::VotingWindowExpired {
                    id: "abcd".to_owned()
                }
            ),
            "voting window has expired for proposal: abcd"
        );

        assert_eq!(
            format!(
                "{}",
                GovernanceError::OperationNotSupported("test op".to_owned())
            ),
            "operation not supported: test op"
        );
    }

    // -----------------------------------------------------------------------
    // Merkle log recording: events are structured and auditable
    // -----------------------------------------------------------------------

    #[test]
    fn governance_events_are_serializable_for_merkle_log() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::ChangeRole {
            did: bob(),
            new_role: "observer".to_owned(),
        };

        let (_, events) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        // All events must serialize to bytes for Merkle tree hashing.
        for event in &events {
            let bytes = serde_json::to_vec(event).expect("event should serialize");
            assert!(!bytes.is_empty(), "serialized event must not be empty");

            // Verify round-trip: bytes -> GovernanceEvent.
            let _roundtrip: GovernanceEvent =
                serde_json::from_slice(&bytes).expect("event should deserialize");
        }
    }

    // -----------------------------------------------------------------------
    // GovernanceProposal serialization
    // -----------------------------------------------------------------------

    #[test]
    fn governance_proposal_serialization_roundtrip() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::AddMember {
            did: bob(),
            role: "member".to_owned(),
        };

        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose");

        let json = serde_json::to_string(&proposal).expect("serialize proposal");
        let deserialized: GovernanceProposal =
            serde_json::from_str(&json).expect("deserialize proposal");

        assert_eq!(deserialized.proposal_id, proposal.proposal_id);
        assert_eq!(deserialized.context_id, proposal.context_id);
        assert_eq!(deserialized.proposer_did, proposal.proposer_did);
        assert_eq!(deserialized.status, proposal.status);
        assert_eq!(deserialized.created_at, proposal.created_at);
        assert_eq!(deserialized.voting_deadline, proposal.voting_deadline);
        assert_eq!(deserialized.created_at_epoch, proposal.created_at_epoch);
    }

    // -----------------------------------------------------------------------
    // sign_vote / verify_vote
    // -----------------------------------------------------------------------

    #[test]
    fn sign_vote_produces_64_byte_signature() {
        let sk = test_signing_key();
        let sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");

        assert_eq!(sv.signature.len(), 64);
        assert_eq!(sv.voter_did, alice());
        assert_eq!(sv.vote, VoteType::Approve);
        assert_eq!(sv.timestamp, 1_700_000_000);
    }

    #[test]
    fn verify_vote_accepts_valid_signature() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        verify_vote(&[0u8; 32], &sv, &vk).expect("verify_vote should succeed");
    }

    #[test]
    fn verify_vote_rejects_wrong_key() {
        let sk = test_signing_key();
        let wrong_vk = test_signing_key_2().verifying_key();

        let sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        let result = verify_vote(&[0u8; 32], &sv, &wrong_vk);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    #[test]
    fn verify_vote_rejects_tampered_voter_did() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let mut sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        sv.voter_did = bob();

        let result = verify_vote(&[0u8; 32], &sv, &vk);
        assert!(result.is_err());
    }

    #[test]
    fn verify_vote_rejects_tampered_vote_type() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let mut sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        sv.vote = VoteType::Reject;

        let result = verify_vote(&[0u8; 32], &sv, &vk);
        assert!(result.is_err());
    }

    #[test]
    fn verify_vote_rejects_tampered_timestamp() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let mut sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        sv.timestamp = 1_700_000_001;

        let result = verify_vote(&[0u8; 32], &sv, &vk);
        assert!(result.is_err());
    }

    #[test]
    fn verify_vote_rejects_empty_signature() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();

        let mut sv = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        sv.signature = Vec::new();

        let result = verify_vote(&[0u8; 32], &sv, &vk);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    #[test]
    fn sign_vote_is_deterministic() {
        let sk = test_signing_key();
        let sv1 = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        let sv2 = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        assert_eq!(sv1.signature, sv2.signature);
    }

    #[test]
    fn sign_vote_different_inputs_produce_different_signatures() {
        let sk = test_signing_key();
        let sv1 = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        let sv2 = sign_vote(
            &[0u8; 32],
            &VoteType::Reject,
            "did:dht:z6MkAlice",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        let sv3 = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkBob",
            1_700_000_000,
            &sk,
        )
        .expect("sign_vote");
        let sv4 = sign_vote(
            &[0u8; 32],
            &VoteType::Approve,
            "did:dht:z6MkAlice",
            1_700_000_001,
            &sk,
        )
        .expect("sign_vote");

        assert_ne!(sv1.signature, sv2.signature);
        assert_ne!(sv1.signature, sv3.signature);
        assert_ne!(sv1.signature, sv4.signature);
    }

    #[test]
    fn propose_produces_verifiable_vote() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .expect("propose");

        // The admin's implicit approval should have a verifiable signature.
        assert_eq!(proposal.approvals.len(), 1);
        let vote = &proposal.approvals[0];
        assert_eq!(vote.signature.len(), 64);
        verify_vote(&proposal.proposal_id, vote, &vk)
            .expect("vote produced by propose should be verifiable");
    }

    // -----------------------------------------------------------------------
    // verify_proposal_votes
    // -----------------------------------------------------------------------

    #[test]
    fn verify_proposal_votes_accepts_valid_proposal() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .expect("propose");

        // All votes should verify successfully.
        verify_proposal_votes(
            &proposal,
            "ctx",
            &crate::context::tree_key::LeafMaps::default(),
            &[],
            |did| if *did == admin { Some(vk) } else { None },
        )
        .expect("valid proposal should pass vote verification");
    }

    #[test]
    fn verify_proposal_votes_rejects_tampered_signature() {
        let sk = test_signing_key();
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (mut proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .expect("propose");

        // Tamper with the vote signature.
        proposal.approvals[0].signature[0] ^= 0xff;

        let vk = sk.verifying_key();
        let result = verify_proposal_votes(
            &proposal,
            "ctx",
            &crate::context::tree_key::LeafMaps::default(),
            &[],
            |did| if *did == admin { Some(vk) } else { None },
        );

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    #[test]
    fn verify_proposal_votes_rejects_unknown_voter_key() {
        let sk = test_signing_key();
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .expect("propose");

        // Key resolver returns None for all DIDs -- simulates unresolvable key.
        let result = verify_proposal_votes(
            &proposal,
            "ctx",
            &crate::context::tree_key::LeafMaps::default(),
            &[],
            |_did| None,
        );

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    #[test]
    fn verify_proposal_votes_rejects_wrong_key() {
        let sk = test_signing_key();
        let wrong_vk = test_signing_key_2().verifying_key();
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .expect("propose");

        // Resolve all voters to the wrong key.
        let result = verify_proposal_votes(
            &proposal,
            "ctx",
            &crate::context::tree_key::LeafMaps::default(),
            &[],
            |_did| Some(wrong_vk),
        );

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    #[test]
    fn verify_proposal_votes_rejects_tampered_vote_type_in_deserialized_proposal() {
        let sk = test_signing_key();
        let vk = sk.verifying_key();
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);

        let action = GovernanceAction::CloseContext { reason: None };
        let (proposal, _) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .expect("propose");

        // Serialize and deserialize the proposal (simulates persistence/sync).
        let json = serde_json::to_string(&proposal).expect("serialize");
        let mut deserialized: GovernanceProposal =
            serde_json::from_str(&json).expect("deserialize");

        // Tamper with the vote type after deserialization.
        deserialized.approvals[0].vote = VoteType::Reject;

        let result = verify_proposal_votes(
            &deserialized,
            "ctx",
            &crate::context::tree_key::LeafMaps::default(),
            &[],
            |did| {
                if *did == admin { Some(vk) } else { None }
            },
        );

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Economic governance action tests — SingleAdmin (§19.3, ADR-033, #334)
    // -----------------------------------------------------------------------

    fn test_economic_policy() -> EconomicPolicy {
        EconomicPolicy {
            locked: false,
            cost_schedule: crate::economy::types::CostSchedule {
                currency: crate::economy::types::CurrencyCode::from_code("USD").unwrap(),
                per_message: Some(Amount::new(10)),
                per_outlet_call: Some(Amount::new(50)),
                per_join: None,
                per_period: None,
                per_byte_stored: None,
            },
            payment_adapters: vec!["x402".to_owned()],
            pricing_formula: None,
            payee: DID::from("did:dht:z6MkPayee"),
        }
    }

    #[test]
    fn single_admin_set_economic_policy() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        let sk = test_signing_key();

        let action = GovernanceAction::SetEconomicPolicy {
            policy: test_economic_policy(),
        };

        let (proposal, events) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Approved);
        assert_eq!(events.len(), 3); // Created, VoteCast, Resolved
    }

    #[test]
    fn single_admin_approve_spend() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        let sk = test_signing_key();

        let action = GovernanceAction::ApproveSpend {
            spender: bob(),
            amount: Amount::new(5000),
            purpose: "outlet invocation budget".to_owned(),
        };

        let (proposal, events) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Approved);
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn single_admin_lock_economic_policy() {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        let sk = test_signing_key();

        let action = GovernanceAction::LockEconomicPolicy;

        let (proposal, events) = engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &sk,
            )
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Approved);
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn single_admin_checkpoint_cosignature_requirements() {
        let engine = SingleAdminEngine::new(mock_resolver());

        let (required_signers, minimum_count) =
            engine.checkpoint_cosignature_requirements(&GovernanceRoster::default());
        assert_eq!(required_signers.len(), 0);
        assert_eq!(minimum_count, 0);
    }

    #[test]
    fn single_admin_checkpoint_empty_cosignatures() {
        let engine = SingleAdminEngine::new(mock_resolver());

        let checkpoint_hash = [0u8; 32];
        let cosignatures = vec![];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::default(),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::FullyAttested);
    }

    #[test]
    fn single_admin_checkpoint_rejects_cosignatures() {
        let engine = SingleAdminEngine::new(mock_resolver());

        let checkpoint_hash = [0u8; 32];
        let cosignatures = vec![CosignedCheckpoint {
            signer_did: bob(),
            signature: vec![0u8; 64],
        }];

        let result = engine.validate_checkpoint_cosignatures(
            &GovernanceRoster::default(),
            &cosignatures,
            &checkpoint_hash,
        );
        assert!(result.is_err());
        match result.unwrap_err() {
            GovernanceError::NotEligible(msg) => {
                assert!(msg.contains("SingleAdmin checkpoints must have empty cosignatures"));
            }
            _ => panic!("Expected InvalidSigner error"),
        }
    }

    #[test]
    fn threshold_checkpoint_cosignature_requirements() {
        let signers = vec![alice(), bob(), charlie()];
        let threshold = 2;
        let engine = ThresholdEngine::new(86_400, mock_resolver()).unwrap();

        let (required_signers, minimum_count) = engine.checkpoint_cosignature_requirements(
            &GovernanceRoster::all_members(&signers, threshold),
        );
        assert_eq!(required_signers, signers);
        assert_eq!(minimum_count, 2);
    }

    #[test]
    fn threshold_checkpoint_fully_attested() {
        let signers = vec![alice(), bob(), charlie()];
        let threshold = 2;
        let engine = ThresholdEngine::new(86_400, mock_resolver()).unwrap();

        let checkpoint_hash = [1u8; 32];
        let cosignatures = vec![
            CosignedCheckpoint {
                signer_did: alice(),
                signature: sign_with(1, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: bob(),
                signature: sign_with(2, &checkpoint_hash),
            },
        ];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::all_members(&signers, threshold),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::FullyAttested);
    }

    #[test]
    fn threshold_checkpoint_partially_attested() {
        let signers = vec![alice(), bob(), charlie()];
        let threshold = 2;
        let engine = ThresholdEngine::new(86_400, mock_resolver()).unwrap();

        let checkpoint_hash = [1u8; 32];
        let cosignatures = vec![CosignedCheckpoint {
            signer_did: alice(),
            signature: sign_with(1, &checkpoint_hash),
        }];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::all_members(&signers, threshold),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::PartiallyAttested);
    }

    #[test]
    fn majority_checkpoint_cosignature_requirements() {
        let voters = vec![alice(), bob(), charlie(), david(), eve()]; // 5 voters
        let engine = MajorityVoteEngine::new(86_400, 5000, mock_resolver()).unwrap();

        let (required_signers, minimum_count) =
            engine.checkpoint_cosignature_requirements(&GovernanceRoster::vote_holders(&voters));
        assert_eq!(required_signers, voters);
        assert_eq!(minimum_count, 3); // (5 / 2) + 1 = 3
    }

    #[test]
    fn majority_checkpoint_fully_attested() {
        let voters = vec![alice(), bob(), charlie(), david(), eve()];
        let engine = MajorityVoteEngine::new(86_400, 5000, mock_resolver()).unwrap();

        let checkpoint_hash = [1u8; 32];
        let cosignatures = vec![
            CosignedCheckpoint {
                signer_did: alice(),
                signature: sign_with(1, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: bob(),
                signature: sign_with(2, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: charlie(),
                signature: sign_with(4, &checkpoint_hash), // charlie = seed 4
            },
        ];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::vote_holders(&voters),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::FullyAttested);
    }

    #[test]
    fn majority_checkpoint_partially_attested() {
        let voters = vec![alice(), bob(), charlie(), david(), eve()];
        let engine = MajorityVoteEngine::new(86_400, 5000, mock_resolver()).unwrap();

        let checkpoint_hash = [1u8; 32];
        let cosignatures = vec![
            CosignedCheckpoint {
                signer_did: alice(),
                signature: sign_with(1, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: bob(),
                signature: sign_with(2, &checkpoint_hash),
            },
        ];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::vote_holders(&voters),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::PartiallyAttested);
    }

    #[test]
    fn unanimity_checkpoint_cosignature_requirements() {
        let voters = vec![alice(), bob(), charlie()];
        let engine = UnanimityEngine::new(172_800, mock_resolver()).unwrap();

        let (required_signers, minimum_count) =
            engine.checkpoint_cosignature_requirements(&GovernanceRoster::vote_holders(&voters));
        assert_eq!(required_signers, voters);
        assert_eq!(minimum_count, 3); // All voters
    }

    #[test]
    fn unanimity_checkpoint_fully_attested() {
        let voters = vec![alice(), bob(), charlie()];
        let engine = UnanimityEngine::new(172_800, mock_resolver()).unwrap();

        let checkpoint_hash = [1u8; 32];
        let cosignatures = vec![
            CosignedCheckpoint {
                signer_did: alice(),
                signature: sign_with(1, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: bob(),
                signature: sign_with(2, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: charlie(),
                signature: sign_with(4, &checkpoint_hash), // charlie = seed 4
            },
        ];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::vote_holders(&voters),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::FullyAttested);
    }

    #[test]
    fn unanimity_checkpoint_partially_attested() {
        let voters = vec![alice(), bob(), charlie()];
        let engine = UnanimityEngine::new(172_800, mock_resolver()).unwrap();

        let checkpoint_hash = [1u8; 32];
        let cosignatures = vec![
            CosignedCheckpoint {
                signer_did: alice(),
                signature: sign_with(1, &checkpoint_hash),
            },
            CosignedCheckpoint {
                signer_did: bob(),
                signature: sign_with(2, &checkpoint_hash),
            },
            // Missing charlie() - not unanimous
        ];

        let status = engine
            .validate_checkpoint_cosignatures(
                &GovernanceRoster::vote_holders(&voters),
                &cosignatures,
                &checkpoint_hash,
            )
            .unwrap();
        assert_eq!(status, CheckpointAttestationStatus::PartiallyAttested);
    }

    fn charlie() -> DID {
        DID::from("did:dht:z6MkCharlie")
    }

    fn david() -> DID {
        DID::from("did:dht:z6MkDavid")
    }

    fn eve() -> DID {
        DID::from("did:dht:z6MkEve")
    }

    /// §25.5 Vector 7: the vote canonical hash, computed by the production
    /// `vote_signing_digest` over the spec inputs. The voter is the §25.1
    /// fixture identifier voter. The integration test
    /// `vector_7_vote_signature` in `scp-runtime/tests/test_vectors.rs`
    /// asserts the P-256 signature over this hash.
    #[test]
    fn spec_25_vector_7_vote_canonical_hash() {
        let proposal_id: ProposalId =
            hex::decode("0102030405060708091011121314151617181920212223242526272829303132")
                .unwrap()
                .try_into()
                .unwrap();
        let hash = vote_signing_digest(
            &proposal_id,
            "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a",
            &VoteType::Approve,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(
            hex::encode(hash),
            "3a0c35742f6ddd8c3a935f924ede5ca85ad905c1312ca99e18eb618223769c67",
            "§25.5 Vector 7 canonical hash drift"
        );
    }

    /// Signature-in engine contract (ADR-049 Decision 7a), across all four
    /// governance engines: the precheck guard order, the checks every `*_signed`
    /// method runs on a caller-signed vote, the proposer-vote presence rule, and
    /// byte identity between the raw-key test path and the signed path.
    mod signature_in {
        use std::sync::Arc;

        use ed25519_dalek::{Signer, SigningKey};

        use crate::context::governance::majority::MajorityVoteEngine;
        use crate::context::governance::multisig::ThresholdEngine;
        use crate::context::governance::unanimity::UnanimityEngine;
        use crate::context::governance::*;

        const NOW: u64 = 1_700_000_000;
        const WINDOW: u64 = 86_400;

        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Model {
            SingleAdmin,
            Threshold,
            Majority,
            Unanimity,
        }

        const ALL: [Model; 4] = [
            Model::SingleAdmin,
            Model::Threshold,
            Model::Majority,
            Model::Unanimity,
        ];
        const VOTING: [Model; 3] = [Model::Threshold, Model::Majority, Model::Unanimity];
        const SIGN_APPROVAL: [Model; 3] = [Model::SingleAdmin, Model::Threshold, Model::Unanimity];

        fn did(n: u8) -> DID {
            DID::from(format!("did:dht:z6MkVoter{n}"))
        }

        fn sk(n: u8) -> SigningKey {
            SigningKey::from_bytes(&[n; 32])
        }

        /// Resolves voters 1 through 4; voter 5 is eligible but has no key.
        fn resolver() -> KeyResolver {
            Arc::new(|d: &DID, _kid: SigningKeyId| {
                (1..=4u8)
                    .find(|n| did(*n) == *d)
                    .map(|n| sk(n).verifying_key())
            })
        }

        fn voters() -> Vec<DID> {
            (1..=5u8).map(did).collect()
        }

        fn ctx(now: u64) -> GovernanceContext {
            // The Threshold signer set is voters 1-5 with threshold 3, and
            // voter 1 is the SingleAdmin admin; the other models read no
            // roster.
            GovernanceContext {
                quorum: GovernanceRoster {
                    admin: Some(did(1)),
                    admin_is_member: true,
                    vote_holders: GovernanceRoster::vote_holders(&voters()).vote_holders,
                    ..GovernanceRoster::all_members(&voters(), 3)
                },
                context_id: "ctx-signature-in".to_owned(),
                members: voters()
                    .into_iter()
                    .map(|d| (d, "member".to_owned()))
                    .collect(),
                current_epoch: Some(1),
                now,
            }
        }

        /// Voter 1 administers `SingleAdmin`; the voting models admit voters 1-5.
        /// Threshold needs 3 approvals and Majority 3 of 5, so one approval leaves a
        /// proposal pending in every voting model.
        fn engine(model: Model) -> Box<dyn GovernanceEngine> {
            match model {
                Model::SingleAdmin => Box::new(SingleAdminEngine::new(resolver())),
                Model::Threshold => Box::new(ThresholdEngine::new(WINDOW, resolver()).unwrap()),
                Model::Majority => {
                    Box::new(MajorityVoteEngine::new(WINDOW, 5000, resolver()).unwrap())
                }
                Model::Unanimity => Box::new(UnanimityEngine::new(WINDOW, resolver()).unwrap()),
            }
        }

        fn action() -> GovernanceAction {
            GovernanceAction::AddMember {
                did: DID::from("did:dht:z6MkNewbie"),
                role: "member".to_owned(),
            }
        }

        fn input() -> ProposalInput {
            action().try_into().unwrap()
        }

        /// An action whose canonical bytes would also stand for another number
        /// is refused before any proposer signs its digest.
        #[test]
        fn an_action_number_beyond_2_53_is_refused_before_signing() {
            let action = GovernanceAction::ExtendTtl {
                additional_secs: (1u64 << 53) + 1,
            };
            for model in ALL {
                let r = engine(model).precheck_propose(&did(1), &action, &ctx(NOW));
                assert!(
                    matches!(&r, Err(GovernanceError::SerializationFailed(m)) if m.contains("2^53")),
                    "{model:?}: {r:?}"
                );
            }
        }

        fn sign(n: u8, digest: &[u8; 32]) -> [u8; 64] {
            sk(n).sign(digest).to_bytes()
        }

        /// Proposes as voter 1 through the signed path; returns the proposal id.
        fn propose(e: &mut dyn GovernanceEngine) -> ProposalId {
            let c = ctx(NOW);
            let vote = match e.precheck_propose(&did(1), &action(), &c).unwrap() {
                ProposeIntent::SignApproval {
                    timestamp, digest, ..
                } => Some(signed_vote(
                    &VoteType::Approve,
                    &did(1),
                    timestamp,
                    sign(1, &digest),
                )),
                ProposeIntent::NoSignature { .. } => None,
            };
            e.propose_signed(&did(1), input(), &c, vote)
                .unwrap()
                .0
                .proposal_id
        }

        /// The vote tallies and status, to show a refused call changed nothing.
        fn snapshot(e: &dyn GovernanceEngine, pid: &ProposalId) -> (usize, usize, ProposalStatus) {
            let p = e.get_proposal(pid).unwrap();
            (p.approvals.len(), p.rejections.len(), p.status.clone())
        }

        fn assert_invalid_signature(
            r: &Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError>,
        ) {
            assert!(
                matches!(r, Err(GovernanceError::InvalidSignature { .. })),
                "expected InvalidSignature, got {r:?}"
            );
        }

        /// Voter 2's correct approval digest on `pid` at `NOW`.
        fn approval_digest(pid: &ProposalId) -> [u8; 32] {
            vote_signing_digest(pid, did(2).as_ref(), &VoteType::Approve, NOW).unwrap()
        }

        #[test]
        fn signed_vote_wrong_voter_rejected() {
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                let before = snapshot(e.as_ref(), &pid);
                // Voter 2 signs an approval naming voter 3 and passes it on its
                // own call. The signature verifies under voter 2's key, so only
                // the voter clause rejects it.
                let d3 =
                    vote_signing_digest(&pid, did(3).as_ref(), &VoteType::Approve, NOW).unwrap();
                let vote = signed_vote(&VoteType::Approve, &did(3), NOW, sign(2, &d3));
                assert_invalid_signature(&e.approve_signed(&pid, &did(2), &ctx(NOW), vote));
                assert_eq!(snapshot(e.as_ref(), &pid), before, "{model:?}");
            }
        }

        #[test]
        fn signed_vote_wrong_vote_type_rejected() {
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                let before = snapshot(e.as_ref(), &pid);
                // A validly signed rejection passed to approve_signed.
                let d = vote_signing_digest(&pid, did(2).as_ref(), &VoteType::Reject, NOW).unwrap();
                let vote = signed_vote(&VoteType::Reject, &did(2), NOW, sign(2, &d));
                assert_invalid_signature(&e.approve_signed(&pid, &did(2), &ctx(NOW), vote));
                // A validly signed approval passed to reject_signed.
                let vote = signed_vote(
                    &VoteType::Approve,
                    &did(2),
                    NOW,
                    sign(2, &approval_digest(&pid)),
                );
                assert_invalid_signature(&e.reject_signed(&pid, &did(2), &ctx(NOW), vote));
                assert_eq!(snapshot(e.as_ref(), &pid), before, "{model:?}");
            }
        }

        #[test]
        fn signed_vote_wrong_timestamp_rejected() {
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                let before = snapshot(e.as_ref(), &pid);
                // Validly signed at NOW - 1; the call's context says NOW.
                let d = vote_signing_digest(&pid, did(2).as_ref(), &VoteType::Approve, NOW - 1)
                    .unwrap();
                let vote = signed_vote(&VoteType::Approve, &did(2), NOW - 1, sign(2, &d));
                assert_invalid_signature(&e.approve_signed(&pid, &did(2), &ctx(NOW), vote));
                assert_eq!(snapshot(e.as_ref(), &pid), before, "{model:?}");
            }
        }

        #[test]
        fn signed_vote_bad_signature_rejected() {
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                let before = snapshot(e.as_ref(), &pid);
                // The right fields, signed by the wrong key.
                let vote = signed_vote(
                    &VoteType::Approve,
                    &did(2),
                    NOW,
                    sign(9, &approval_digest(&pid)),
                );
                assert_invalid_signature(&e.approve_signed(&pid, &did(2), &ctx(NOW), vote));
                assert_eq!(snapshot(e.as_ref(), &pid), before, "{model:?}");
            }
        }

        #[test]
        fn propose_signed_rejects_a_mismatched_or_forged_proposer_vote() {
            let c = ctx(NOW);
            for model in SIGN_APPROVAL {
                let ProposeIntent::SignApproval {
                    proposal_id,
                    digest,
                    ..
                } = engine(model)
                    .precheck_propose(&did(1), &action(), &c)
                    .unwrap()
                else {
                    panic!("{model:?} asks for a signed approval");
                };
                let d_reject =
                    vote_signing_digest(&proposal_id, did(1).as_ref(), &VoteType::Reject, NOW)
                        .unwrap();
                let d_early =
                    vote_signing_digest(&proposal_id, did(1).as_ref(), &VoteType::Approve, NOW - 1)
                        .unwrap();
                let d_other =
                    vote_signing_digest(&proposal_id, did(2).as_ref(), &VoteType::Approve, NOW)
                        .unwrap();
                let bad = [
                    signed_vote(&VoteType::Approve, &did(2), NOW, sign(2, &d_other)),
                    signed_vote(&VoteType::Reject, &did(1), NOW, sign(1, &d_reject)),
                    signed_vote(&VoteType::Approve, &did(1), NOW - 1, sign(1, &d_early)),
                    signed_vote(&VoteType::Approve, &did(1), NOW, sign(9, &digest)),
                ];
                for vote in bad {
                    let mut e = engine(model);
                    let r = e.propose_signed(&did(1), input(), &c, Some(vote));
                    assert!(
                        matches!(r, Err(GovernanceError::InvalidSignature { .. })),
                        "{model:?}: {r:?}"
                    );
                    // Verification runs before the proposal is inserted.
                    assert!(e.get_proposal(&proposal_id).is_none(), "{model:?}");
                }
            }
        }

        #[test]
        fn propose_signed_none_where_signature_required_rejected() {
            for model in SIGN_APPROVAL {
                let mut e = engine(model);
                let r = e.propose_signed(&did(1), input(), &ctx(NOW), None);
                assert!(
                    matches!(
                        r,
                        Err(GovernanceError::ProposerVoteMismatch {
                            expected_signed: true
                        })
                    ),
                    "{model:?}: {r:?}"
                );
                assert!(e.list_proposals().is_empty(), "{model:?}");
            }
        }

        #[test]
        fn propose_signed_some_where_no_signature_rejected() {
            let mut e = engine(Model::Majority);
            let c = ctx(NOW);
            let ProposeIntent::NoSignature { proposal_id } =
                e.precheck_propose(&did(1), &action(), &c).unwrap()
            else {
                panic!("majority asks for no proposer signature");
            };
            let d = vote_signing_digest(&proposal_id, did(1).as_ref(), &VoteType::Approve, NOW)
                .unwrap();
            let vote = signed_vote(&VoteType::Approve, &did(1), NOW, sign(1, &d));
            let r = e.propose_signed(&did(1), input(), &c, Some(vote));
            assert!(
                matches!(
                    r,
                    Err(GovernanceError::ProposerVoteMismatch {
                        expected_signed: false
                    })
                ),
                "{r:?}"
            );
            assert!(e.list_proposals().is_empty());
        }

        /// Casts voter `n`'s approval through the signed path.
        fn approve_as(e: &mut dyn GovernanceEngine, pid: &ProposalId, n: u8, now: u64) {
            let c = ctx(now);
            let VoteIntent::Sign { timestamp, digest } = e
                .precheck_vote(pid, &did(n), &VoteType::Approve, &c)
                .unwrap()
            else {
                panic!("expected a signing intent");
            };
            let vote = signed_vote(&VoteType::Approve, &did(n), timestamp, sign(n, &digest));
            e.approve_signed(pid, &did(n), &c, vote).unwrap();
        }

        fn kind(r: &Result<VoteIntent, GovernanceError>) -> &'static str {
            match r {
                Ok(VoteIntent::Sign { .. }) => "Sign",
                Ok(VoteIntent::Resolved(..)) => "Resolved",
                Ok(VoteIntent::NoOp(_)) => "NoOp",
                Err(GovernanceError::NotEligible(_)) => "NotEligible",
                Err(GovernanceError::ProposalNotFound { .. }) => "ProposalNotFound",
                Err(GovernanceError::ProposalNotPending { .. }) => "ProposalNotPending",
                Err(GovernanceError::VotingWindowExpired { .. }) => "VotingWindowExpired",
                Err(GovernanceError::AlreadyVoted) => "AlreadyVoted",
                Err(GovernanceError::UnknownVoter { .. }) => "UnknownVoter",
                Err(_) => "other",
            }
        }

        /// Each case breaks two guards at once where it can, so the case pins which
        /// one wins; the expected outcomes are the engines' order before the split.
        #[test]
        fn precheck_vote_guard_order_matches_today() {
            let outsider = DID::from("did:dht:z6MkOutsider");
            let missing: ProposalId = [0xEE; 32];
            let late = NOW + WINDOW;
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                // Voter 3 has voted (voter 1 has too in the signing models).
                approve_as(e.as_mut(), &pid, 3, NOW);
                let approve = VoteType::Approve;
                let mut run = |p: &ProposalId, d: &DID, now: u64| {
                    kind(&e.precheck_vote(p, d, &approve, &ctx(now)))
                };
                // NotEligible outranks ProposalNotFound.
                assert_eq!(run(&missing, &outsider, NOW), "NotEligible", "{model:?}");
                // ProposalNotFound outranks UnknownVoter.
                assert_eq!(run(&missing, &did(5), NOW), "ProposalNotFound", "{model:?}");
                // AlreadyVoted outranks UnknownVoter's position at the end.
                assert_eq!(run(&pid, &did(3), NOW), "AlreadyVoted", "{model:?}");
                // The key resolves last.
                assert_eq!(run(&pid, &did(5), NOW), "UnknownVoter", "{model:?}");
                assert_eq!(run(&pid, &did(2), NOW), "Sign", "{model:?}");
                // Past the deadline, for a voter who already voted.
                let expected = if model == Model::Majority {
                    "Resolved"
                } else {
                    "VotingWindowExpired"
                };
                assert_eq!(run(&pid, &did(3), late), expected, "{model:?}");
                // The proposal is now terminal (resolved or expired).
                if model != Model::Majority {
                    e.resolve(&pid, &ctx(late)).unwrap();
                }
                assert_eq!(
                    kind(&e.precheck_vote(&pid, &did(2), &approve, &ctx(late))),
                    "ProposalNotPending",
                    "{model:?}"
                );
            }

            // SingleAdmin: ProposalNotFound outranks NotEligible; the admin's vote is
            // a no-op that signs nothing.
            let mut e = engine(Model::SingleAdmin);
            let pid = propose(e.as_mut());
            let approve = VoteType::Approve;
            let mut run =
                |p: &ProposalId, d: &DID| kind(&e.precheck_vote(p, d, &approve, &ctx(NOW)));
            assert_eq!(run(&missing, &did(2)), "ProposalNotFound");
            assert_eq!(run(&pid, &did(2)), "NotEligible");
            assert_eq!(run(&pid, &did(1)), "NoOp");
        }

        #[test]
        fn precheck_vote_rejects_before_digest() {
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                approve_as(e.as_mut(), &pid, 3, NOW);
                let before = snapshot(e.as_ref(), &pid);
                for voter in [DID::from("did:dht:z6MkOutsider"), did(3), did(5)] {
                    let r = e.precheck_vote(&pid, &voter, &VoteType::Approve, &ctx(NOW));
                    assert!(r.is_err(), "{model:?} {voter}: {}", kind(&r));
                }
                assert_eq!(snapshot(e.as_ref(), &pid), before, "{model:?}");
            }
        }

        #[test]
        fn precheck_unknown_voter_before_digest() {
            // Voter 5 is eligible everywhere it can be, but its key does not resolve.
            for model in [Model::Threshold, Model::Unanimity] {
                let r = engine(model).precheck_propose(&did(5), &action(), &ctx(NOW));
                assert!(
                    matches!(r, Err(GovernanceError::UnknownVoter { .. })),
                    "{model:?}: {r:?}"
                );
            }
            // Majority asks the proposer for no signature, so its key is not needed.
            assert!(matches!(
                engine(Model::Majority).precheck_propose(&did(5), &action(), &ctx(NOW)),
                Ok(ProposeIntent::NoSignature { .. })
            ));
            for model in VOTING {
                let mut e = engine(model);
                let pid = propose(e.as_mut());
                let r = e.precheck_vote(&pid, &did(5), &VoteType::Approve, &ctx(NOW));
                assert!(
                    matches!(r, Err(GovernanceError::UnknownVoter { .. })),
                    "{model:?}: {}",
                    kind(&r)
                );
            }
        }

        #[test]
        fn majority_past_deadline_precheck_resolves_without_signature() {
            let mut e = engine(Model::Majority);
            let pid = propose(e.as_mut());
            approve_as(e.as_mut(), &pid, 2, NOW);
            // One approval of five: 2000 bps participation, under the 5000 quorum.
            let r = e
                .precheck_vote(&pid, &did(3), &VoteType::Approve, &ctx(NOW + WINDOW))
                .unwrap();
            let VoteIntent::Resolved(status, events) = r else {
                panic!("expected a resolution, got {r:?}");
            };
            assert_eq!(
                status,
                ProposalStatus::Rejected {
                    reason: RejectionReason::InsufficientParticipation
                }
            );
            assert!(matches!(
                events.as_slice(),
                [GovernanceEvent::ProposalResolved { .. }]
            ));
            let p = e.get_proposal(&pid).unwrap();
            assert_eq!((p.approvals.len(), p.rejections.len()), (1, 0));
            assert_eq!(p.status, status);
        }

        #[test]
        fn raw_key_ext_is_byte_identical_to_signed_path() {
            for model in ALL {
                let mut raw = engine(model);
                let mut signed = engine(model);
                let c = ctx(NOW);
                let (raw_p, raw_ev) = raw
                    .propose(
                        &did(1),
                        action().try_into().expect("a plain action"),
                        &c,
                        &sk(1),
                    )
                    .unwrap();
                let pid = propose(signed.as_mut());
                assert_eq!(raw_p.proposal_id, pid, "{model:?}");
                if model != Model::SingleAdmin {
                    raw.approve(&pid, &did(2), &c, &sk(2)).unwrap();
                    approve_as(signed.as_mut(), &pid, 2, NOW);
                    raw.reject(&pid, &did(4), &c, &sk(4)).unwrap();
                    let VoteIntent::Sign { timestamp, digest } = signed
                        .precheck_vote(&pid, &did(4), &VoteType::Reject, &c)
                        .unwrap()
                    else {
                        panic!("expected a signing intent");
                    };
                    let vote = signed_vote(&VoteType::Reject, &did(4), timestamp, sign(4, &digest));
                    signed.reject_signed(&pid, &did(4), &c, vote).unwrap();
                }
                let a = serde_json::to_vec(raw.get_proposal(&pid).unwrap()).unwrap();
                let b = serde_json::to_vec(signed.get_proposal(&pid).unwrap()).unwrap();
                assert_eq!(a, b, "{model:?}");
                assert!(!raw_ev.is_empty(), "{model:?}");
            }
        }

        #[test]
        fn single_admin_signed_vote_is_refused_after_the_guards() {
            let mut e = engine(Model::SingleAdmin);
            let pid = propose(e.as_mut());
            let vote = signed_vote(
                &VoteType::Approve,
                &did(1),
                NOW,
                sign(
                    1,
                    &vote_signing_digest(&pid, did(1).as_ref(), &VoteType::Approve, NOW).unwrap(),
                ),
            );
            let r = e.approve_signed(&pid, &did(1), &ctx(NOW), vote.clone());
            assert!(
                matches!(r, Err(GovernanceError::OperationNotSupported(_))),
                "{r:?}"
            );
            let r = e.reject_signed(&pid, &did(2), &ctx(NOW), vote);
            assert!(matches!(r, Err(GovernanceError::NotEligible(_))), "{r:?}");
            assert_eq!(e.get_proposal(&pid).unwrap().approvals.len(), 1);
        }
    }

    // -----------------------------------------------------------------------
    // GovernanceProposal::action_bytes / executed_payload (spec 07 §7.3.1.1)
    // -----------------------------------------------------------------------

    fn proposed(action: GovernanceAction) -> GovernanceProposal {
        let admin = alice();
        let mut engine = SingleAdminEngine::new(mock_resolver());
        let ctx = test_context(&admin);
        engine
            .propose(
                &admin,
                action.try_into().expect("a plain action"),
                &ctx,
                &test_signing_key(),
            )
            .expect("propose")
            .0
    }

    /// `RevokeAccess` declares `did` before `access`, so serde's field order
    /// differs from RFC 8785's sorted key order, and only an RFC 8785 encoder
    /// produces the literal below.
    #[test]
    fn executed_payload_carries_the_proposal_id_preimage_action_bytes() {
        let action = GovernanceAction::RevokeAccess {
            did: bob(),
            access: AccessScope::Read,
        };
        let proposal = proposed(action.clone());
        let payload = proposal.executed_payload().expect("payload");

        assert_eq!(
            payload.action_bytes,
            br#"{"RevokeAccess":{"access":"Read","did":"did:dht:z6MkBob"}}"#.to_vec(),
            "the RFC 8785 bytes of the action, keys sorted"
        );
        assert_ne!(
            serde_json::to_vec(&action).expect("json"),
            payload.action_bytes,
            "control: serde's declaration-order JSON differs from RFC 8785"
        );
        let jcs = crate::jcs::to_vec(&action, crate::jcs::IntegerBound::Exact).expect("jcs");
        assert_eq!(payload.proposal_id, proposal.proposal_id);
        // The bytes are the ones the proposal id commits to.
        assert_eq!(
            compute_proposal_id(
                &proposal.context_id,
                &proposal.proposer_did,
                &payload.action_bytes,
                proposal.created_at,
            ),
            payload.proposal_id
        );
        assert_eq!(payload.target_did, bob().as_ref());
        assert_eq!(payload.action_type, "RevokeAccess");
        // The full action decodes back from the leaf.
        let decoded: GovernanceAction =
            serde_json::from_slice(&payload.action_bytes).expect("action decodes");
        assert_eq!(
            crate::jcs::to_vec(&decoded, crate::jcs::IntegerBound::Exact).expect("jcs"),
            jcs,
            "the decoded action is the proposed one"
        );
    }

    /// `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6:
    /// `target_did` is the `did` field, or `new_admin` for `TransferAdmin`,
    /// and the empty string otherwise. `ApproveSpend` names a `spender`, so
    /// its target is empty; `TransferAdmin` is the control that a non-`did`
    /// field still fills the target when the spec names it.
    #[test]
    fn executed_payload_of_approve_spend_has_empty_target() {
        let payload = proposed(GovernanceAction::ApproveSpend {
            spender: carol(),
            amount: Amount::new(1000),
            purpose: "supplies".to_owned(),
        })
        .executed_payload()
        .expect("payload");
        assert_eq!(payload.target_did, "");
        assert_eq!(payload.action_type, "ApproveSpend");
        assert_eq!(
            GovernanceAction::ApproveSpend {
                spender: carol(),
                amount: Amount::new(1),
                purpose: String::new(),
            }
            .target_did(),
            None
        );

        let control = proposed(GovernanceAction::TransferAdmin { new_admin: carol() })
            .executed_payload()
            .expect("payload");
        assert_eq!(control.target_did, carol().as_ref());
    }

    /// The shared fixture builds a payload whose fields agree: the bytes are
    /// the action's RFC 8785 serialization and hash to the identifier.
    #[test]
    fn executed_payload_fixture_is_a_real_proposal_payload() {
        let action = GovernanceAction::RevokeAccess {
            did: bob(),
            access: AccessScope::Write,
        };
        let payload = executed_payload_fixture(action.clone().try_into().expect("a plain action"))
            .expect("fixture");
        assert_eq!(
            payload.action_bytes,
            crate::jcs::to_vec(&action, crate::jcs::IntegerBound::Exact).expect("jcs")
        );
        assert_eq!(payload.action_type, "RevokeAccess");
        assert_eq!(payload.target_did, bob().as_ref());
        assert_eq!(
            compute_proposal_id(
                "ctx-executed-payload-fixture",
                &DID::from(EXECUTED_PAYLOAD_FIXTURE_ADMIN),
                &payload.action_bytes,
                1_700_000_000,
            ),
            payload.proposal_id
        );
    }

    #[test]
    fn executed_payload_of_untargeted_action_has_empty_target() {
        let proposal = proposed(GovernanceAction::CloseContext {
            reason: Some("done".to_owned()),
        });
        let payload = proposal.executed_payload().expect("payload");
        assert_eq!(payload.target_did, "");
        assert_eq!(payload.action_type, "CloseContext");
        assert_eq!(
            payload.action_bytes,
            br#"{"CloseContext":{"reason":"done"}}"#.to_vec()
        );
    }

    #[test]
    fn executed_payload_refuses_an_action_that_does_not_hash_to_the_proposal_id() {
        let mut proposal = proposed(GovernanceAction::RemoveMember {
            did: bob(),
            reason: None,
        });
        // The stored action no longer matches the one the id committed to.
        proposal.input = GovernanceAction::RemoveMember {
            did: carol(),
            reason: None,
        }
        .try_into()
        .expect("a plain action");
        let stored = hex::encode(proposal.proposal_id);
        match proposal.executed_payload() {
            Err(GovernanceError::ProposalIdMismatch { id, recomputed }) => {
                assert_eq!(id, stored);
                assert_ne!(recomputed, stored);
            }
            other => panic!("expected ProposalIdMismatch, got {other:?}"),
        }
        assert!(matches!(
            proposal.action_bytes(),
            Err(GovernanceError::ProposalIdMismatch { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // GovernanceModelConfig signer rule (spec 05 §5.13.3)
    // -----------------------------------------------------------------------

    /// Every decode of a `Threshold` policy refuses repeated or out-of-order
    /// signers, so a bundle's `c` and a restored snapshot meet one rule; a
    /// policy in order decodes and re-encodes to the same JSON.
    #[test]
    fn governance_config_decode_refuses_repeated_and_unsorted_signers() {
        let policy = |signers: &str| {
            format!(
                r#"{{"Threshold":{{"signers":{signers},"threshold":1,"voting_window_secs":86400}}}}"#
            )
        };
        let sorted = policy(r#"["did:dht:a","did:dht:b"]"#);
        let decoded: GovernanceModelConfig = serde_json::from_str(&sorted).unwrap();
        assert_eq!(serde_json::to_string(&decoded).unwrap(), sorted);
        for (signers, says) in [
            (r#"["did:dht:a","did:dht:a"]"#, "more than once"),
            (r#"["did:dht:b","did:dht:a"]"#, "ascending"),
        ] {
            let err = serde_json::from_str::<GovernanceModelConfig>(&policy(signers)).unwrap_err();
            assert!(err.to_string().contains(says), "{signers}: {err}");
        }
    }

    /// Creation's sort puts any caller order into the decoder's order, and a
    /// repeat survives the sort for `check_signer_order` to refuse.
    #[test]
    fn sort_signers_orders_and_keeps_repeats() {
        let mut gov = GovernanceModelConfig::Threshold {
            signers: vec![DID::from("did:dht:b"), DID::from("did:dht:a")],
            threshold: 1,
            voting_window_secs: 86_400,
        };
        assert!(matches!(
            gov.check_signer_order(),
            Err(GovernancePolicyError::UnsortedSigners { .. })
        ));
        gov.sort_signers();
        assert_eq!(gov.check_signer_order(), Ok(()));
        let mut repeated = GovernanceModelConfig::Threshold {
            signers: vec![
                DID::from("did:dht:b"),
                DID::from("did:dht:a"),
                DID::from("did:dht:b"),
            ],
            threshold: 1,
            voting_window_secs: 86_400,
        };
        repeated.sort_signers();
        assert_eq!(
            repeated.check_signer_order(),
            Err(GovernancePolicyError::RepeatedSigner {
                did: "did:dht:b".to_owned()
            })
        );
    }
}
