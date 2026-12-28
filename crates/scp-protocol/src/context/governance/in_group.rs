//! Governance proposals and votes under the sender's MLS leaf key
//! (`05-contexts.md` §5.9.1 checks 1 and 2; `09-security-model.md` §9.5.2;
//! SCP-407 criterion 5).
//!
//! A proposal or vote is signed by the sender leaf's `signature_key`, which
//! the record names by `leaf_key_hash`. The verifier runs the tree-key
//! arm's standing checks on the sender leaf
//! ([`current_leaf_in_group`]), checks that `leaf_key_hash` names the
//! sender leaf's `signature_key`, and verifies the composite signature over
//! the record's whole §9.5.1 preimage under that key and the context string
//! `SCP-LEAF-SIGNATURE-V1` (§9.5). It reads no key-event log and takes no
//! resolver.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositePublicKey, verify};
use scp_did::{DID, Identifier};

use crate::context::governance::ProposalId;
use crate::context::governance::wire::{
    ApprovalRecord, LeafPreimage, LeafSignature, ProposalRecord, VoteChoice, VoteRecord,
    leaf_key_hash,
};
use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, current_leaf_in_group};

/// A vote whose signature verified under its sender leaf's key on a
/// `Current`, open leaf the voter's attestation binds.
///
/// Only [`verify_vote_in_group`] builds one, so a tally rule that takes a
/// `VerifiedVote` counts a vote only on that verdict of valid. It keeps the
/// context, the expiry and the governance epoch it was verified for, so the
/// step that records it (`VerifiedVote::into_signed`, in the parent module)
/// refuses another context's vote and an expired one (`05-contexts.md`
/// §5.9.1 check 4).
///
/// It is also the vote's acceptance record. A stored tree-key vote holds
/// only the fields its signature covers, so the caller that accepted the
/// vote keeps this verdict and passes it to `verify_proposal_votes`, which
/// re-verifies the stored vote at the MLS epoch, sender leaf and
/// governance epoch held here and refuses a stored vote no verdict names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVote {
    proposal_id: ProposalId,
    voter_identifier: Identifier,
    voter: DID,
    vote: VoteChoice,
    signature: LeafSignature,
    context_id: String,
    leaf_key_hash: [u8; 32],
    expires_epoch: u64,
    governance_epoch: u64,
    at: HeldRef,
}

impl VerifiedVote {
    /// The voter.
    #[must_use]
    pub const fn voter(&self) -> &DID {
        &self.voter
    }

    /// The voter's identifier, as the vote record names it.
    #[must_use]
    pub const fn voter_identifier(&self) -> &Identifier {
        &self.voter_identifier
    }

    /// The approval record a Commit carries for this vote, built from the
    /// fields this verdict holds and never from a decoded copy
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Votes beside
    /// the block"); `None` for a `Reject` or `Withdraw`.
    #[must_use]
    pub fn approval(&self) -> Option<ApprovalRecord> {
        (self.vote == VoteChoice::Approve).then(|| ApprovalRecord {
            voter_did: self.voter_identifier,
            leaf_key_hash: self.leaf_key_hash,
            expires_epoch: self.expires_epoch,
            signature: self.signature.clone(),
        })
    }

    /// The proposal the vote was verified for.
    #[must_use]
    pub const fn proposal_id(&self) -> &ProposalId {
        &self.proposal_id
    }

    /// The choice the signature covers.
    #[must_use]
    pub const fn choice(&self) -> VoteChoice {
        self.vote
    }

    /// The composite signature under the voter's leaf key.
    #[must_use]
    pub const fn signature(&self) -> &LeafSignature {
        &self.signature
    }

    /// The context the vote was verified for.
    #[must_use]
    pub fn context_id(&self) -> &str {
        &self.context_id
    }

    /// The record's `leaf_key_hash`.
    #[must_use]
    pub const fn leaf_key_hash(&self) -> &[u8; 32] {
        &self.leaf_key_hash
    }

    /// The last `governance_epoch` whose Commit may carry the vote.
    #[must_use]
    pub const fn expires_epoch(&self) -> u64 {
        self.expires_epoch
    }

    /// The `governance_epoch` of the message that carried the vote.
    #[must_use]
    pub const fn governance_epoch(&self) -> u64 {
        self.governance_epoch
    }

    /// The epoch and sender leaf the vote was verified at.
    #[must_use]
    pub const fn at(&self) -> HeldRef {
        self.at
    }
}

/// Checks the sender leaf and `leaf_key_hash`, and verifies `signature`
/// over the whole `preimage` under `SCP-LEAF-SIGNATURE-V1` and the
/// `signature_key` the sender leaf's entry records from the verifier's own
/// ratchet tree (`09-security-model.md` §9.5).
fn verify_under_leaf(
    maps: &LeafMaps,
    at: HeldRef,
    signer: &str,
    record_leaf_key_hash: &[u8; 32],
    preimage: &LeafPreimage,
    signature: &LeafSignature,
) -> Result<(), TreeKeyError> {
    let entry = current_leaf_in_group(maps, at, signer)?;
    if leaf_key_hash(&entry.signature_key) != *record_leaf_key_hash {
        return Err(TreeKeyError::LeafKeyHashMismatch);
    }
    let key = CompositePublicKey::from_bytes(entry.signature_key.as_slice())
        .map_err(|_| TreeKeyError::LeafKeyInvalid)?;
    verify(
        &key,
        preimage.as_bytes(),
        SignatureContext::Leaf,
        signature.as_bytes(),
    )
    .map_err(|_| TreeKeyError::LeafSignatureInvalid)
}

/// Verifies `record`, a vote on `proposal_id` in `context_id`, from the MLS
/// sender at `at`.
///
/// The vote's message carries governance epoch `governance_epoch`. The key
/// is the sender leaf's `signature_key` in the verifier's own ratchet tree,
/// which the leaf map records.
///
/// `proposal_id` is the ID of the proposal the receiver holds, never one
/// the vote carries (§9.5.2 `SignedVote` note).
///
/// # Errors
///
/// The [`current_leaf_in_group`] errors; then
/// [`TreeKeyError::LeafKeyHashMismatch`],
/// [`TreeKeyError::PreimageUnencodable`] when `context_id` exceeds the
/// length prefix, [`TreeKeyError::LeafKeyInvalid`] when the leaf's
/// `signature_key` is not a composite public key, and
/// [`TreeKeyError::LeafSignatureInvalid`] when the signature does not verify
/// over the whole preimage under `SCP-LEAF-SIGNATURE-V1`.
pub fn verify_vote_in_group(
    record: &VoteRecord,
    proposal_id: &ProposalId,
    context_id: &str,
    maps: &LeafMaps,
    at: HeldRef,
    governance_epoch: u64,
) -> Result<VerifiedVote, TreeKeyError> {
    let preimage = record
        .preimage(context_id, proposal_id)
        .signed_preimage()
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_under_leaf(
        maps,
        at,
        &record.voter_did.to_string(),
        &record.leaf_key_hash,
        &preimage,
        &record.signature,
    )?;
    Ok(VerifiedVote {
        proposal_id: *proposal_id,
        voter_identifier: record.voter_did,
        voter: DID::from(record.voter_did.to_string()),
        vote: record.vote,
        signature: record.signature.clone(),
        context_id: context_id.to_owned(),
        leaf_key_hash: record.leaf_key_hash,
        expires_epoch: record.expires_epoch,
        governance_epoch,
        at,
    })
}

/// Verifies `record`, a proposal in `context_id`, from the MLS sender at
/// `at`, under the sender leaf's `signature_key` the leaf map records, and
/// returns the proposal ID it recomputes from the record.
///
/// # Errors
///
/// As [`verify_vote_in_group`].
pub fn verify_proposal_in_group(
    record: &ProposalRecord,
    context_id: &str,
    maps: &LeafMaps,
    at: HeldRef,
) -> Result<ProposalId, TreeKeyError> {
    let preimage = record.preimage(context_id);
    let proposal_id = preimage
        .proposal_id()
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    let signed = preimage
        .signed_preimage()
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_under_leaf(
        maps,
        at,
        &record.proposer_did.to_string(),
        &record.leaf_key_hash,
        &signed,
        &record.signature,
    )?;
    Ok(proposal_id)
}

#[cfg(test)]
mod tests;
