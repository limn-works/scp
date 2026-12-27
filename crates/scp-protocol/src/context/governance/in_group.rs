//! Governance proposals and votes under the sender's MLS leaf key
//! (`05-contexts.md` §5.9.1 checks 1 and 2; `09-security-model.md` §9.5.2;
//! SCP-407 criterion 5).
//!
//! A proposal or vote is signed by the sender leaf's `signature_key`, which
//! the record names by `leaf_key_hash`. The verifier runs the tree-key
//! arm's standing checks on the sender leaf
//! ([`current_leaf_in_group`]), checks that `leaf_key_hash` names the
//! sender leaf's `signature_key`, and verifies the P-256 signature over the
//! record's preimage under that key. It reads no key-event log and takes no
//! resolver.

use scp_crypto::p256::{P256PublicKey, verify_prehash_strict};
use scp_did::DID;

use crate::context::governance::wire::{ProposalRecord, VoteChoice, VoteRecord, leaf_key_hash};
use crate::context::governance::{
    GovernanceContext, GovernanceError, ProposalId, SignedVote, VoteType,
};
use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, current_leaf_in_group};

/// A vote whose signature verified under its sender leaf's key on a
/// `Current`, open leaf the voter's attestation binds.
///
/// Only [`verify_vote_in_group`] builds one, so a tally rule that takes a
/// `VerifiedVote` counts a vote only on that verdict of valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVote {
    proposal_id: ProposalId,
    voter: DID,
    vote: VoteChoice,
    signature: [u8; 64],
}

impl VerifiedVote {
    /// The voter.
    #[must_use]
    pub const fn voter(&self) -> &DID {
        &self.voter
    }

    /// The signed vote a tally records, when this is an `expected` vote on
    /// `proposal_id`, cast at `context.now`.
    ///
    /// # Errors
    ///
    /// [`GovernanceError::InvalidSignature`] when the vote was verified for
    /// another proposal or carries another choice.
    pub(super) fn into_signed(
        self,
        proposal_id: &ProposalId,
        expected: &VoteType,
        context: &GovernanceContext,
    ) -> Result<SignedVote, GovernanceError> {
        let choice = match expected {
            VoteType::Approve => VoteChoice::Approve,
            VoteType::Reject => VoteChoice::Reject,
        };
        if self.proposal_id != *proposal_id || self.vote != choice {
            return Err(GovernanceError::InvalidSignature {
                voter_did: self.voter.to_string(),
                proposal_id: hex::encode(proposal_id),
            });
        }
        Ok(SignedVote {
            voter_did: self.voter,
            vote: expected.clone(),
            timestamp: context.now,
            signature: self.signature.to_vec(),
        })
    }
}

/// Checks the sender leaf and `leaf_key_hash`, and verifies `signature`
/// over `digest` under `sender_signature_key`.
fn verify_under_leaf(
    maps: &LeafMaps,
    at: HeldRef,
    signer: &str,
    record_leaf_key_hash: &[u8; 32],
    sender_signature_key: &[u8; 65],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), TreeKeyError> {
    current_leaf_in_group(maps, at, signer)?;
    if leaf_key_hash(sender_signature_key) != *record_leaf_key_hash {
        return Err(TreeKeyError::LeafKeyHashMismatch);
    }
    let key = P256PublicKey::from_uncompressed(sender_signature_key)
        .map_err(|_| TreeKeyError::ActiveKeyInvalid)?;
    verify_prehash_strict(&key, digest, signature).map_err(|_| TreeKeyError::SignatureInvalid)
}

/// Verifies `record`, a vote on `proposal_id` in `context_id`, from the MLS
/// sender at `at`, whose leaf carries `sender_signature_key` (the 65-byte
/// uncompressed SEC1 `signature_key`).
///
/// `proposal_id` is the ID of the proposal the receiver holds, never one
/// the vote carries (§9.5.2 `SignedVote` note).
///
/// # Errors
///
/// The [`current_leaf_in_group`] errors; then
/// [`TreeKeyError::LeafKeyHashMismatch`],
/// [`TreeKeyError::ActiveKeyInvalid`] when the leaf key is not a P-256
/// point, [`TreeKeyError::PreimageUnencodable`] when `context_id` exceeds
/// the length prefix, and [`TreeKeyError::SignatureInvalid`].
pub fn verify_vote_in_group(
    record: &VoteRecord,
    proposal_id: &ProposalId,
    context_id: &str,
    maps: &LeafMaps,
    at: HeldRef,
    sender_signature_key: &[u8; 65],
) -> Result<VerifiedVote, TreeKeyError> {
    let digest = record
        .preimage(context_id, proposal_id)
        .digest()
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_under_leaf(
        maps,
        at,
        &record.voter_did.to_string(),
        &record.leaf_key_hash,
        sender_signature_key,
        &digest,
        &record.signature,
    )?;
    Ok(VerifiedVote {
        proposal_id: *proposal_id,
        voter: DID::from(record.voter_did.to_string()),
        vote: record.vote,
        signature: record.signature,
    })
}

/// Verifies `record`, a proposal in `context_id`, from the MLS sender at
/// `at`, whose leaf carries `sender_signature_key`, and returns the
/// proposal ID it recomputes from the record.
///
/// # Errors
///
/// As [`verify_vote_in_group`].
pub fn verify_proposal_in_group(
    record: &ProposalRecord,
    context_id: &str,
    maps: &LeafMaps,
    at: HeldRef,
    sender_signature_key: &[u8; 65],
) -> Result<ProposalId, TreeKeyError> {
    let preimage = record.preimage(context_id);
    let proposal_id = preimage
        .proposal_id()
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    let digest = preimage
        .digest()
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_under_leaf(
        maps,
        at,
        &record.proposer_did.to_string(),
        &record.leaf_key_hash,
        sender_signature_key,
        &digest,
        &record.signature,
    )?;
    Ok(proposal_id)
}

#[cfg(test)]
mod tests;
