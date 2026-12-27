//! Unanimity governance engine (ADR-031 section 4d).
//!
//! Every eligible voter must approve for a proposal to pass. A single
//! rejection vetoes the proposal immediately, setting its status to
//! [`Rejected { UnanimityBroken }`](super::RejectionReason::UnanimityBroken).
//!
//! # Resolution rules
//!
//! After each vote, `resolve()` checks:
//!
//! 1. All required voters have approved -> [`Approved`](super::ProposalStatus::Approved).
//! 2. Any required voter has rejected -> [`Rejected { UnanimityBroken }`](super::RejectionReason::UnanimityBroken).
//! 3. `now >= voting_deadline` and not all have voted -> [`Expired`](super::ProposalStatus::Expired).
//!
//! # Deadline enforcement
//!
//! `approve()`, `reject()`, and `withdraw_vote()` all reject calls after the
//! voting deadline. This prevents late votes from racing against expiry.
//!
//! # Deadlock detection and recovery
//!
//! Unanimity is inherently susceptible to deadlock: if any required voter is
//! unavailable, the proposal can never reach approval. The voting deadline
//! serves as the deadlock recovery mechanism -- when the deadline passes
//! without all votes collected, `resolve()` transitions the proposal to
//! `Expired`, unblocking the context for new proposals.

use std::collections::{HashMap, HashSet};

use super::ProposalInput;
use super::{
    CheckpointAttestationStatus, CosignedCheckpoint, GovernanceAction, GovernanceContext,
    GovernanceEngine, GovernanceError, GovernanceEvent, GovernanceModelConfig, GovernanceProposal,
    GovernanceRoster, KeyResolver, ProposalId, ProposalStatus, ProposeIntent, RejectionReason,
    SignedVote, VoteIntent, VoteType,
};
use scp_did::{DID, SigningKeyId};

// ---------------------------------------------------------------------------
// UnanimityEngine
// ---------------------------------------------------------------------------

/// Unanimity governance engine.
///
/// A proposal passes only when **every** required voter approves; a single
/// rejection vetoes it immediately. The required voters are the members that
/// hold `GovernanceVote` at the moment of the call,
/// [`GovernanceRoster::vote_holders`] of the context the call passes (spec 05
/// §5.13.3, "Governance policy"), so the engine stores no voter list: a
/// member granted `GovernanceVote` is required from then on, and a member
/// that departs or loses it is no longer required and its vote no longer
/// counts. An epoch reset changes neither (spec 07 §7.3.1.1).
/// Implements [`GovernanceEngine`] for use via `Box<dyn GovernanceEngine>`.
#[derive(Clone)]
pub struct UnanimityEngine {
    /// Voting window in seconds applied to new proposals.
    voting_window_secs: u64,
    /// Active and resolved proposals, keyed by proposal ID.
    proposals: HashMap<ProposalId, GovernanceProposal>,
    /// Resolves voter DIDs to their Ed25519 verifying keys for signature
    /// verification.
    key_resolver: KeyResolver,
}

impl std::fmt::Debug for UnanimityEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnanimityEngine")
            .field("voting_window_secs", &self.voting_window_secs)
            .field("proposals", &self.proposals)
            .field("key_resolver", &"<fn>")
            .finish()
    }
}

impl UnanimityEngine {
    /// Creates a new unanimity governance engine.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError::InvalidConfig`] if:
    /// - `voting_window_secs` is outside `[300, 604_800]` (5 min to 7 days).
    pub fn new(
        voting_window_secs: u64,
        key_resolver: KeyResolver,
    ) -> Result<Self, GovernanceError> {
        if !(300..=604_800).contains(&voting_window_secs) {
            return Err(GovernanceError::InvalidConfig(format!(
                "voting_window_secs must be in [300, 604800], got {voting_window_secs}"
            )));
        }

        Ok(Self {
            voting_window_secs,
            proposals: HashMap::new(),
            key_resolver,
        })
    }

    /// Returns the voting window in seconds.
    #[must_use]
    pub const fn voting_window_secs(&self) -> u64 {
        self.voting_window_secs
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// Check whether `did` is a required voter of `context`.
    fn is_voter(context: &GovernanceContext, did: &DID) -> bool {
        context.quorum.vote_holders.contains(did)
    }

    /// Check whether the voter has already voted (approve or reject) on the proposal.
    fn has_voted(proposal: &GovernanceProposal, voter: &DID) -> bool {
        proposal.approvals.iter().any(|v| v.voter_did == *voter)
            || proposal.rejections.iter().any(|v| v.voter_did == *voter)
    }

    /// Evaluate the current vote tallies against the unanimity resolution rules.
    ///
    /// Returns `Some(status)` if the proposal should transition, or `None`
    /// if it remains `Pending`.
    fn evaluate_resolution(
        proposal: &GovernanceProposal,
        context: &GovernanceContext,
    ) -> Option<ProposalStatus> {
        let holders = &context.quorum.vote_holders;

        // Rule 1: every required voter has approved. A context with no
        // required voter approves nothing.
        if !holders.is_empty()
            && holders
                .iter()
                .all(|did| proposal.approvals.iter().any(|v| v.voter_did == *did))
        {
            return Some(ProposalStatus::Approved);
        }

        // Rule 2: a required voter has rejected -> unanimity broken.
        if let Some(rejection) = proposal
            .rejections
            .iter()
            .find(|v| holders.contains(&v.voter_did))
        {
            return Some(ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken {
                    rejector: rejection.voter_did.clone(),
                },
            });
        }

        // Rule 3: voting window expired without all votes.
        if context.now >= proposal.voting_deadline {
            return Some(ProposalStatus::Expired);
        }

        None
    }

    /// Internal resolve implementation: evaluates and transitions the proposal.
    ///
    /// Returns the resulting status and any events that should be recorded
    /// in the Merkle log.
    fn resolve_proposal(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let proposal =
            self.proposals
                .get(proposal_id)
                .ok_or_else(|| GovernanceError::ProposalNotFound {
                    id: hex::encode(proposal_id),
                })?;

        // Already terminal -- nothing to do.
        if proposal.status.is_terminal() {
            return Ok((proposal.status.clone(), Vec::new()));
        }

        let Some(new_status) = Self::evaluate_resolution(proposal, context) else {
            // Still pending, no events.
            return Ok((ProposalStatus::Pending, Vec::new()));
        };

        // Transition the proposal. Key is guaranteed present because we
        // just looked it up via `get()` above and hold `&mut self`.
        if let Some(proposal_mut) = self.proposals.get_mut(proposal_id) {
            proposal_mut.status = new_status.clone();
        }

        let events = vec![GovernanceEvent::ProposalResolved {
            proposal_id: *proposal_id,
            status: new_status.clone(),
        }];

        Ok((new_status, events))
    }

    /// Run the pre-vote guard checks, in this order: eligibility
    /// (`NotEligible`), proposal existence (`ProposalNotFound`), pending state
    /// (`ProposalNotPending`), deadline (`VotingWindowExpired`), single-vote
    /// dedup (`AlreadyVoted`).
    ///
    /// [`GovernanceEngine::precheck_vote`] runs them before the voter's key
    /// resolves and before anyone signs, so a double vote is `AlreadyVoted`
    /// whichever key signed it and an ineligible voter is `NotEligible`, never
    /// `InvalidSignature`. The `*_signed` methods run them again before the
    /// vote counts. A past-deadline vote is `VotingWindowExpired`; this engine
    /// never auto-resolves here.
    fn guard_vote(
        &self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(), GovernanceError> {
        // Voter must be in the voter set.
        if !Self::is_voter(context, voter) {
            return Err(GovernanceError::NotEligible(
                "voter is not in the voter set".to_owned(),
            ));
        }

        let proposal =
            self.proposals
                .get(proposal_id)
                .ok_or_else(|| GovernanceError::ProposalNotFound {
                    id: hex::encode(proposal_id),
                })?;

        // Must be pending.
        if !proposal.status.is_pending() {
            return Err(GovernanceError::ProposalNotPending {
                status: format!("{:?}", proposal.status),
            });
        }

        // Deadline guard -- reject votes after the voting window.
        if context.now >= proposal.voting_deadline {
            return Err(GovernanceError::VotingWindowExpired {
                id: hex::encode(proposal_id),
            });
        }

        // Must not have already voted.
        if Self::has_voted(proposal, voter) {
            return Err(GovernanceError::AlreadyVoted);
        }

        Ok(())
    }

    /// Record an already-checked, already-verified vote and run the tally.
    ///
    /// Runs **after** `guard_vote` and signature verification:
    /// pushes the vote into `approvals`/`rejections`, emits the
    /// `VoteCast` event, and resolves (a single rejection vetoes immediately).
    /// No unverified vote ever reaches this point.
    fn push_and_resolve(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        signed_vote: super::SignedVote,
        vote: VoteType,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        // `guard_vote` already validated the proposal exists, is pending, and
        // within the deadline. We re-acquire it via `get_mut` here; in the
        // single-threaded `&mut self` flow it cannot have been removed in
        // between, so the absence is impossible. We nonetheless fail loud with
        // `ProposalNotFound` (mirroring `MajorityVoteEngine::push_and_resolve`)
        // rather than silently mis-tallying on the impossible `None`.
        let proposal_mut = self.proposals.get_mut(proposal_id).ok_or_else(|| {
            GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            }
        })?;
        match vote {
            VoteType::Approve => proposal_mut.approvals.push(signed_vote),
            VoteType::Reject => proposal_mut.rejections.push(signed_vote),
        }

        let mut events = vec![GovernanceEvent::VoteCast {
            proposal_id: *proposal_id,
            voter_did: voter.clone(),
            vote,
        }];

        // Resolve after vote -- a single rejection triggers immediate veto.
        let (status, resolve_events) = self.resolve_proposal(proposal_id, context)?;
        events.extend(resolve_events);

        Ok((status, events))
    }

    /// Re-run the guards, check `vote` is `voter`'s `expected` vote at
    /// `context.now` with a verifying signature, then record it.
    fn cast_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
        expected: VoteType,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.guard_vote(proposal_id, voter, context)?;
        // Verify strictly before push_and_resolve: a vote counts only after
        // its signature verifies.
        super::check_signed_vote(
            &self.key_resolver,
            proposal_id,
            voter,
            &expected,
            context,
            &vote,
        )?;
        self.push_and_resolve(proposal_id, voter, vote, expected, context)
    }

    /// Re-run the guards for `vote`'s voter, then record `vote`, which the
    /// tree-key arm verified, as `voter`'s `expected` vote at `context.now`.
    fn cast_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: super::in_group::VerifiedVote,
        expected: VoteType,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let voter = vote.voter().clone();
        self.guard_vote(proposal_id, &voter, context)?;
        let signed = vote.into_signed(proposal_id, &expected, context)?;
        self.push_and_resolve(proposal_id, &voter, signed, expected, context)
    }
}

// ---------------------------------------------------------------------------
// GovernanceEngine implementation
// ---------------------------------------------------------------------------

impl GovernanceEngine for UnanimityEngine {
    fn precheck_propose(
        &self,
        proposer: &DID,
        action: &GovernanceAction,
        context: &GovernanceContext,
    ) -> Result<ProposeIntent, GovernanceError> {
        self.check_proposer(proposer, context)?;
        let proposal_id = super::proposal_id_for(proposer, action, context)?;
        if self.proposals.contains_key(&proposal_id) {
            return Err(GovernanceError::DuplicateProposal(hex::encode(proposal_id)));
        }
        // The proposer's vote counts as the first approval.
        let digest = super::vote_sign_digest(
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
        let proposer_vote = super::proposer_vote_for(&intent, proposer_vote)?.ok_or(
            GovernanceError::ProposerVoteMismatch {
                expected_signed: true,
            },
        )?;
        // Verify before inserting, so a bad signature leaves no proposal.
        super::check_signed_vote(
            &self.key_resolver,
            &proposal_id,
            proposer,
            &VoteType::Approve,
            context,
            &proposer_vote,
        )?;

        let voting_deadline = context.now + self.voting_window_secs;
        let proposal = GovernanceProposal {
            proposal_id,
            context_id: context.context_id.clone(),
            proposer_did: proposer.clone(),
            input,
            status: ProposalStatus::Pending,
            created_at: context.now,
            voting_deadline,
            approvals: vec![proposer_vote],
            rejections: Vec::new(),
            created_at_epoch: context.current_epoch,
        };

        let mut events = vec![
            GovernanceEvent::ProposalCreated {
                proposal_id,
                proposer_did: proposer.clone(),
                action: Box::new(action),
                voting_deadline,
            },
            GovernanceEvent::VoteCast {
                proposal_id,
                voter_did: proposer.clone(),
                vote: VoteType::Approve,
            },
        ];

        self.proposals.insert(proposal_id, proposal);

        // Check if the proposer's vote alone meets unanimity (single-voter case).
        let (status, resolve_events) = self.resolve_proposal(&proposal_id, context)?;
        events.extend(resolve_events);

        // Re-fetch proposal after possible status change. Key is guaranteed
        // present because we inserted it above and hold `&mut self`.
        let Some(proposal) = self.proposals.get(&proposal_id).cloned() else {
            return Err(GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            });
        };

        debug_assert!(
            proposal.status == status,
            "proposal status mismatch after resolve"
        );

        Ok((proposal, events))
    }

    fn check_proposer(
        &self,
        proposer: &DID,
        context: &GovernanceContext,
    ) -> Result<(), GovernanceError> {
        // Only voters can propose.
        if Self::is_voter(context, proposer) {
            Ok(())
        } else {
            Err(GovernanceError::NotEligible(
                "proposer is not in the voter set".to_owned(),
            ))
        }
    }

    fn precheck_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        vote: &VoteType,
        context: &GovernanceContext,
    ) -> Result<VoteIntent, GovernanceError> {
        self.guard_vote(proposal_id, voter, context)?;
        let digest =
            super::vote_sign_digest(&self.key_resolver, proposal_id, voter, vote, context)?;
        Ok(VoteIntent::Sign {
            timestamp: context.now,
            digest,
        })
    }

    fn approve_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.cast_signed(proposal_id, voter, context, vote, VoteType::Approve)
    }

    fn reject_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.cast_signed(proposal_id, voter, context, vote, VoteType::Reject)
    }

    fn approve_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: super::in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.cast_verified(proposal_id, context, vote, VoteType::Approve)
    }

    fn reject_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: super::in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.cast_verified(proposal_id, context, vote, VoteType::Reject)
    }

    fn withdraw_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        // Voter must be in the voter set.
        if !Self::is_voter(context, voter) {
            return Err(GovernanceError::NotEligible(
                "voter is not in the voter set".to_owned(),
            ));
        }

        let proposal =
            self.proposals
                .get(proposal_id)
                .ok_or_else(|| GovernanceError::ProposalNotFound {
                    id: hex::encode(proposal_id),
                })?;

        // Must be pending.
        if !proposal.status.is_pending() {
            return Err(GovernanceError::ProposalNotPending {
                status: format!("{:?}", proposal.status),
            });
        }

        // Deadline guard: cannot withdraw after voting window.
        if context.now >= proposal.voting_deadline {
            return Err(GovernanceError::VotingWindowExpired {
                id: hex::encode(proposal_id),
            });
        }

        // Must have voted to withdraw.
        if !Self::has_voted(proposal, voter) {
            return Err(GovernanceError::NotEligible(
                "voter has not voted on this proposal".to_owned(),
            ));
        }

        // Remove the vote from whichever list it's in. Key is guaranteed
        // present because we just looked it up via `get()` above.
        if let Some(proposal_mut) = self.proposals.get_mut(proposal_id) {
            proposal_mut.approvals.retain(|v| v.voter_did != *voter);
            proposal_mut.rejections.retain(|v| v.voter_did != *voter);
        }

        // Withdrawal does not trigger resolution -- voter may re-vote.
        Ok((ProposalStatus::Pending, Vec::new()))
    }

    fn resolve(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.resolve_proposal(proposal_id, context)
    }

    fn boxed_clone(&self) -> Box<dyn GovernanceEngine> {
        Box::new(self.clone())
    }

    fn model_config(&self, _quorum: &GovernanceRoster) -> Option<GovernanceModelConfig> {
        Some(GovernanceModelConfig::Unanimity {
            voting_window_secs: self.voting_window_secs,
        })
    }

    fn eligible_voters(&self, context: &GovernanceContext) -> Vec<DID> {
        context.quorum.vote_holders.clone()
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

    fn remove_departed_voter(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(Option<ProposalStatus>, Vec<GovernanceEvent>), GovernanceError> {
        let proposal = self.proposals.get_mut(proposal_id).ok_or_else(|| {
            GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            }
        })?;
        if !proposal.status.is_pending() {
            return Ok((None, Vec::new()));
        }
        let had_vote = proposal.approvals.iter().any(|v| v.voter_did == *voter)
            || proposal.rejections.iter().any(|v| v.voter_did == *voter);
        if had_vote {
            proposal.approvals.retain(|v| v.voter_did != *voter);
            proposal.rejections.retain(|v| v.voter_did != *voter);
        }
        // The required voters are the context's vote holders, which this
        // call does not change: a departed member already holds no
        // `GovernanceVote`, and an epoch-reset member still does (spec 07
        // §7.3.1.1). Re-resolve: without a departed voter, unanimity may now
        // be met.
        let (status, events) = self.resolve_proposal(proposal_id, context)?;
        if status.is_terminal() {
            Ok((Some(status), events))
        } else {
            Ok((None, events))
        }
    }

    fn invalidate_proposal(
        &mut self,
        proposal_id: &ProposalId,
        reason: String,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError> {
        super::invalidate_in(&mut self.proposals, proposal_id, reason)
    }

    fn expire_proposal(
        &mut self,
        proposal_id: &ProposalId,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError> {
        super::expire_in(&mut self.proposals, proposal_id)
    }

    fn discard_votes_of_departed_member(&mut self, voter: &DID) {
        super::discard_member_votes_in(&mut self.proposals, voter);
    }

    fn checkpoint_cosignature_requirements(&self, quorum: &GovernanceRoster) -> (Vec<DID>, usize) {
        // Unanimity: all voters must cosign for full attestation (ADR-031 §9)
        (quorum.vote_holders.clone(), quorum.vote_holders.len())
    }

    fn validate_checkpoint_cosignatures(
        &self,
        quorum: &GovernanceRoster,
        cosignatures: &[CosignedCheckpoint],
        checkpoint_hash: &[u8; 32],
    ) -> Result<CheckpointAttestationStatus, GovernanceError> {
        // Verify all cosignatures are from required voters and valid
        let mut valid_cosignatures = 0;
        let mut seen_signers = HashSet::new();
        for cosig in cosignatures {
            if !quorum.vote_holders.contains(&cosig.signer_did) {
                return Err(GovernanceError::NotEligible(format!(
                    "Cosigner {} not in voter set",
                    cosig.signer_did
                )));
            }

            if !seen_signers.insert(&cosig.signer_did) {
                return Err(GovernanceError::NotEligible(format!(
                    "duplicate cosignature from {}",
                    cosig.signer_did
                )));
            }

            // Get public key for this voter
            let Some(verifying_key) = (self.key_resolver)(&cosig.signer_did, SigningKeyId::Active)
            else {
                return Err(GovernanceError::NotEligible(format!(
                    "Cannot resolve public key for cosigner {}",
                    cosig.signer_did
                )));
            };

            // Verify signature
            let sig_bytes: [u8; 64] = cosig.signature.as_slice().try_into().map_err(|_| {
                GovernanceError::VerificationFailed("invalid signature length".to_string())
            })?;
            let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
            verifying_key
                .verify_strict(checkpoint_hash, &signature)
                .map_err(|e| GovernanceError::VerificationFailed(e.to_string()))?;

            valid_cosignatures += 1;
        }

        // Unanimity: all voters must cosign for full attestation
        if !quorum.vote_holders.is_empty() && valid_cosignatures >= quorum.vote_holders.len() {
            Ok(CheckpointAttestationStatus::FullyAttested)
        } else {
            Ok(CheckpointAttestationStatus::PartiallyAttested)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::context::governance::GovernanceEngineRawKey as _;

    fn alice() -> DID {
        DID::from("did:dht:z6MkAlice")
    }

    fn bob() -> DID {
        DID::from("did:dht:z6MkBob")
    }

    fn carol() -> DID {
        DID::from("did:dht:z6MkCarol")
    }

    fn dave() -> DID {
        DID::from("did:dht:z6MkDave")
    }

    fn eve() -> DID {
        DID::from("did:dht:z6MkEve")
    }

    fn sk_alice() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[1u8; 32])
    }

    fn sk_bob() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[2u8; 32])
    }

    fn sk_carol() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[3u8; 32])
    }

    fn sk_dave() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[4u8; 32])
    }

    fn sk_eve() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[5u8; 32])
    }

    /// Mock key resolver that maps test DIDs to their corresponding signing
    /// key's verifying key.
    fn mock_resolver() -> KeyResolver {
        use std::sync::Arc;
        Arc::new(|did: &DID, _kid: SigningKeyId| {
            let did_str: &str = did.as_ref();
            match did_str {
                "did:dht:z6MkAlice" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[1u8; 32]).verifying_key())
                }
                "did:dht:z6MkBob" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[2u8; 32]).verifying_key())
                }
                "did:dht:z6MkCarol" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key())
                }
                "did:dht:z6MkDave" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[4u8; 32]).verifying_key())
                }
                "did:dht:z6MkEve" => {
                    Some(ed25519_dalek::SigningKey::from_bytes(&[5u8; 32]).verifying_key())
                }
                _ => None,
            }
        })
    }

    /// A test context at `now` whose members holding `GovernanceVote` are
    /// `voters`, the engine's required voters (spec 05 §5.13.3).
    fn voters_context(voters: &[DID], now: u64) -> GovernanceContext {
        GovernanceContext {
            quorum: crate::context::governance::GovernanceRoster::vote_holders(voters),
            context_id: "ctx-unanimity-001".to_owned(),
            members: voters
                .iter()
                .map(|did| (did.clone(), "member".to_owned()))
                .collect(),
            current_epoch: Some(1),
            now,
        }
    }

    fn default_action() -> GovernanceAction {
        GovernanceAction::AddMember {
            did: dave(),
            role: "member".to_owned(),
        }
    }

    // -----------------------------------------------------------------------
    // Construction validation
    // -----------------------------------------------------------------------

    #[test]
    fn new_rejects_window_too_short() {
        let result = UnanimityEngine::new(299, mock_resolver());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::InvalidConfig(_)
        ));
    }

    #[test]
    fn new_rejects_window_too_long() {
        let result = UnanimityEngine::new(604_801, mock_resolver());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::InvalidConfig(_)
        ));
    }

    #[test]
    fn new_accepts_valid_config() {
        let engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid config");
        assert_eq!(engine.voting_window_secs(), 86_400);
    }

    #[test]
    fn new_accepts_minimum_window() {
        let engine = UnanimityEngine::new(300, mock_resolver()).expect("valid config");
        assert_eq!(engine.voting_window_secs(), 300);
    }

    #[test]
    fn new_accepts_maximum_window() {
        let engine = UnanimityEngine::new(604_800, mock_resolver()).expect("valid config");
        assert_eq!(engine.voting_window_secs(), 604_800);
    }

    // -----------------------------------------------------------------------
    // Propose: creates pending proposal with proposer's approval
    // -----------------------------------------------------------------------

    #[test]
    fn propose_creates_pending_with_first_approval() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, events) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");

        // Proposal should be pending (3 voters, only 1 approval so far).
        assert_eq!(proposal.status, ProposalStatus::Pending);
        assert_eq!(proposal.approvals.len(), 1);
        assert_eq!(proposal.approvals[0].voter_did, alice());
        assert!(proposal.rejections.is_empty());
        assert_eq!(proposal.voting_deadline, ctx.now + 86_400);

        // Events: ProposalCreated + VoteCast (no resolve yet).
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], GovernanceEvent::ProposalCreated { .. }));
        assert!(matches!(events[1], GovernanceEvent::VoteCast { .. }));
    }

    #[test]
    fn propose_single_voter_auto_resolves() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice()], 1_700_000_000);

        let (proposal, events) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");

        // 1-of-1: proposer's approval meets unanimity immediately.
        assert_eq!(proposal.status, ProposalStatus::Approved);
        assert_eq!(events.len(), 3); // Created + VoteCast + Resolved
        assert!(matches!(
            events[2],
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Approved,
                ..
            }
        ));
    }

    #[test]
    fn propose_rejects_non_voter() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let result = engine.propose(
            &dave(),
            default_action().try_into().expect("a plain action"),
            &ctx,
            &sk_dave(),
        );
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    #[test]
    fn propose_rejects_duplicate() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let _ = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let result = engine.propose(
            &alice(),
            default_action().try_into().expect("a plain action"),
            &ctx,
            &sk_alice(),
        );
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::DuplicateProposal(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Approve: all voters approve -> Approved (unanimity)
    // -----------------------------------------------------------------------

    #[test]
    fn approve_all_voters_reaches_unanimity() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob approves -> 2 of 3 -> still pending.
        let (status, events) = engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        assert_eq!(status, ProposalStatus::Pending);
        assert_eq!(events.len(), 1); // VoteCast only, no resolve

        // Carol approves -> 3 of 3 -> Approved.
        let (status, events) = engine
            .approve(&pid, &carol(), &ctx, &sk_carol())
            .expect("ok");
        assert_eq!(status, ProposalStatus::Approved);
        assert_eq!(events.len(), 2); // VoteCast + Resolved
        assert!(matches!(
            events[1],
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Approved,
                ..
            }
        ));
    }

    #[test]
    fn approve_rejects_non_voter() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let result = engine.approve(&proposal.proposal_id, &dave(), &ctx, &sk_dave());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    #[test]
    fn approve_rejects_duplicate_vote() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        // Alice already voted (as proposer).
        let result = engine.approve(&proposal.proposal_id, &alice(), &ctx, &sk_alice());
        assert!(matches!(result.unwrap_err(), GovernanceError::AlreadyVoted));
    }

    #[test]
    fn approve_rejects_on_resolved_proposal() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice()], 1_700_000_000);

        // Single voter -> auto-approved.
        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let result = engine.approve(&proposal.proposal_id, &alice(), &ctx, &sk_alice());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotPending { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Reject: single rejection vetoes immediately (unanimity broken)
    // -----------------------------------------------------------------------

    #[test]
    fn reject_single_vote_vetoes_proposal() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob rejects -> unanimity broken immediately.
        let (status, events) = engine.reject(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: bob() }
            }
        );
        // Events: VoteCast + Resolved.
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0], GovernanceEvent::VoteCast { .. }));
        assert!(matches!(
            &events[1],
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Rejected { reason: RejectionReason::UnanimityBroken { rejector } },
                ..
            } if *rejector == bob()
        ));
    }

    #[test]
    fn reject_after_some_approvals_still_vetoes() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob approves -> 2 of 3.
        let (status, _) = engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        assert_eq!(status, ProposalStatus::Pending);

        // Carol rejects -> unanimity broken despite 2 approvals.
        let (status, _) = engine
            .reject(&pid, &carol(), &ctx, &sk_carol())
            .expect("ok");
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: carol() }
            }
        );
    }

    #[test]
    fn reject_rejects_non_voter() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let result = engine.reject(&proposal.proposal_id, &dave(), &ctx, &sk_dave());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    #[test]
    fn reject_rejects_duplicate_vote() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        // Alice already voted (as proposer); trying to reject should fail.
        let result = engine.reject(&proposal.proposal_id, &alice(), &ctx, &sk_alice());
        assert!(matches!(result.unwrap_err(), GovernanceError::AlreadyVoted));
    }

    #[test]
    fn reject_on_resolved_proposal_fails() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob rejects -> vetoed.
        engine.reject(&pid, &bob(), &ctx, &sk_bob()).expect("ok");

        // Carol tries to reject on already-resolved proposal.
        let result = engine.reject(&pid, &carol(), &ctx, &sk_carol());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotPending { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Deadline enforcement: votes rejected after voting deadline
    // -----------------------------------------------------------------------

    #[test]
    fn approve_rejected_after_deadline() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        let expired_ctx = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400);

        let result = engine.approve(&pid, &bob(), &expired_ctx, &sk_bob());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VotingWindowExpired { .. }
        ));
    }

    #[test]
    fn reject_rejected_after_deadline() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        let expired_ctx = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400);

        let result = engine.reject(&pid, &bob(), &expired_ctx, &sk_bob());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VotingWindowExpired { .. }
        ));
    }

    #[test]
    fn approve_accepted_just_before_deadline() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // One second before deadline should still work.
        let just_before = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400 - 1);

        let result = engine.approve(&pid, &bob(), &just_before, &sk_bob());
        assert!(result.is_ok());
    }

    // -----------------------------------------------------------------------
    // Deadlock detection: resolve() after deadline expires proposal
    // -----------------------------------------------------------------------

    #[test]
    fn resolve_expires_proposal_after_deadline() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Advance time past the deadline.
        let expired_ctx = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400);

        let (status, events) = engine.resolve(&pid, &expired_ctx).expect("ok");
        assert_eq!(status, ProposalStatus::Expired);

        // Must produce a ProposalResolved event for Merkle log recording.
        assert_eq!(events.len(), 1);
        assert!(matches!(
            &events[0],
            GovernanceEvent::ProposalResolved {
                status: ProposalStatus::Expired,
                ..
            }
        ));
    }

    #[test]
    fn resolve_no_events_when_still_pending() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Same time -- not expired, not enough votes.
        let (status, events) = engine.resolve(&pid, &ctx).expect("ok");
        assert_eq!(status, ProposalStatus::Pending);
        assert!(events.is_empty());
    }

    #[test]
    fn resolve_returns_terminal_status_with_no_events_for_already_resolved() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob rejects -> vetoed.
        engine.reject(&pid, &bob(), &ctx, &sk_bob()).expect("ok");

        // Resolve again on already-resolved proposal.
        let (status, events) = engine.resolve(&pid, &ctx).expect("ok");
        assert!(matches!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { .. }
            }
        ));
        assert!(events.is_empty(), "no events for already-terminal proposal");
    }

    #[test]
    fn resolve_partial_votes_at_deadline_expires() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob approves -> 2 of 3.
        engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");

        // Carol never votes. Deadline passes.
        let expired_ctx = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400);
        let (status, events) = engine.resolve(&pid, &expired_ctx).expect("ok");
        assert_eq!(status, ProposalStatus::Expired);
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn resolve_unknown_proposal_returns_error() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);
        let fake_id = [0u8; 32];

        let result = engine.resolve(&fake_id, &ctx);
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotFound { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Vote withdrawal
    // -----------------------------------------------------------------------

    #[test]
    fn withdraw_vote_allows_revote() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Alice withdraws her approval.
        let (status, _) = engine.withdraw_vote(&pid, &alice(), &ctx).expect("ok");
        assert_eq!(status, ProposalStatus::Pending);

        // Verify the vote is gone.
        let p = engine.get_proposal(&pid).expect("found");
        assert!(p.approvals.is_empty());

        // Alice can now re-vote (as a rejection this time).
        let (status, _) = engine
            .reject(&pid, &alice(), &ctx, &sk_alice())
            .expect("ok");
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: alice() }
            }
        );
    }

    #[test]
    fn withdraw_rejection_allows_revote_as_approval() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Note: rejection normally vetoes immediately, but we test withdrawal
        // on approval then re-approve to exercise the path. Let's withdraw
        // Alice's approval, reject, then withdraw the rejection, then approve.
        engine.withdraw_vote(&pid, &alice(), &ctx).expect("ok");

        // The proposal is still pending (no votes).
        let p = engine.get_proposal(&pid).expect("found");
        assert!(p.approvals.is_empty());
        assert!(p.rejections.is_empty());

        // Alice re-approves.
        let (status, _) = engine
            .approve(&pid, &alice(), &ctx, &sk_alice())
            .expect("ok");
        assert_eq!(status, ProposalStatus::Pending);
    }

    #[test]
    fn withdraw_vote_rejects_non_voter() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob hasn't voted yet.
        let result = engine.withdraw_vote(&pid, &bob(), &ctx);
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    #[test]
    fn withdraw_vote_rejects_non_member() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let result = engine.withdraw_vote(&proposal.proposal_id, &dave(), &ctx);
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::NotEligible(_)
        ));
    }

    #[test]
    fn withdraw_vote_rejects_after_deadline() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        let expired_ctx = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400);
        let result = engine.withdraw_vote(&pid, &alice(), &expired_ctx);
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VotingWindowExpired { .. }
        ));
    }

    #[test]
    fn withdraw_vote_rejects_on_resolved_proposal() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob rejects -> vetoed.
        engine.reject(&pid, &bob(), &ctx, &sk_bob()).expect("ok");

        // Cannot withdraw on resolved proposal.
        let result = engine.withdraw_vote(&pid, &alice(), &ctx);
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotPending { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Trait object compatibility (Send + Sync, Box<dyn GovernanceEngine>)
    // -----------------------------------------------------------------------

    #[test]
    fn unanimity_engine_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<UnanimityEngine>();
    }

    #[test]
    fn withdraw_vote_accessible_via_trait() {
        let engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let mut boxed: Box<dyn GovernanceEngine> = Box::new(engine);
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = boxed
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // withdraw_vote is callable through the trait object.
        let result = boxed.withdraw_vote(&pid, &alice(), &ctx);
        assert!(result.is_ok());

        let (status, _) = result.unwrap();
        assert_eq!(status, ProposalStatus::Pending);
    }

    #[test]
    fn resolve_accessible_via_trait() {
        let engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let mut boxed: Box<dyn GovernanceEngine> = Box::new(engine);
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = boxed
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // resolve is callable through the trait object.
        let result = boxed.resolve(&pid, &ctx);
        assert!(result.is_ok());
    }

    // -----------------------------------------------------------------------
    // model_config and eligible_voters
    // -----------------------------------------------------------------------

    #[test]
    fn model_config_returns_unanimity_variant() {
        let engine = UnanimityEngine::new(172_800, mock_resolver()).expect("valid");
        let config = engine.model_config(&GovernanceRoster::default());
        assert_eq!(
            config,
            Some(GovernanceModelConfig::Unanimity {
                voting_window_secs: 172_800,
            })
        );
    }

    #[test]
    fn eligible_voters_returns_voter_set() {
        let engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);
        let voters = engine.eligible_voters(&ctx);
        assert_eq!(voters, vec![alice(), bob(), carol()]);
    }

    // -----------------------------------------------------------------------
    // Unknown proposal ID
    // -----------------------------------------------------------------------

    #[test]
    fn approve_unknown_proposal() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);
        let fake_id = [0u8; 32];

        let result = engine.approve(&fake_id, &alice(), &ctx, &sk_alice());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotFound { .. }
        ));
    }

    #[test]
    fn reject_unknown_proposal() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);
        let fake_id = [0u8; 32];

        let result = engine.reject(&fake_id, &alice(), &ctx, &sk_alice());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotFound { .. }
        ));
    }

    #[test]
    fn withdraw_vote_unknown_proposal() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);
        let fake_id = [0u8; 32];

        let result = engine.withdraw_vote(&fake_id, &alice(), &ctx);
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotFound { .. }
        ));
    }

    // -----------------------------------------------------------------------
    // Full lifecycle tests
    // -----------------------------------------------------------------------

    #[test]
    fn full_lifecycle_3_of_3_unanimous_approval() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        // 1. Alice proposes (counts as first approval).
        let (proposal, create_events) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        assert_eq!(proposal.status, ProposalStatus::Pending);
        assert_eq!(create_events.len(), 2); // Created + VoteCast

        // 2. Bob approves.
        let (status, approve_events) = engine
            .approve(&proposal.proposal_id, &bob(), &ctx, &sk_bob())
            .expect("ok");
        assert_eq!(status, ProposalStatus::Pending);
        assert_eq!(approve_events.len(), 1); // VoteCast only

        // 3. Carol approves -> unanimity.
        let (status, final_events) = engine
            .approve(&proposal.proposal_id, &carol(), &ctx, &sk_carol())
            .expect("ok");
        assert_eq!(status, ProposalStatus::Approved);
        assert_eq!(final_events.len(), 2); // VoteCast + Resolved

        // 4. Verify stored proposal.
        let stored = engine.get_proposal(&proposal.proposal_id).expect("found");
        assert_eq!(stored.status, ProposalStatus::Approved);
        assert_eq!(stored.approvals.len(), 3);
        assert!(stored.rejections.is_empty());
    }

    #[test]
    fn full_lifecycle_veto_by_single_rejection() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob rejects -> immediate veto.
        let (status, _) = engine.reject(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: bob() }
            }
        );

        // Carol cannot vote on resolved proposal.
        let result = engine.approve(&pid, &carol(), &ctx, &sk_carol());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::ProposalNotPending { .. }
        ));

        // Verify stored proposal.
        let stored = engine.get_proposal(&pid).expect("found");
        assert!(stored.status.is_terminal());
        assert_eq!(stored.rejections.len(), 1);
        assert_eq!(stored.rejections[0].voter_did, bob());
    }

    #[test]
    fn full_lifecycle_expiry() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Advance time past deadline.
        let expired_ctx = voters_context(&[alice(), bob(), carol()], ctx.now + 86_400);

        // resolve() triggers expiry (deadlock recovery).
        let (status, events) = engine.resolve(&pid, &expired_ctx).expect("ok");
        assert_eq!(status, ProposalStatus::Expired);
        assert_eq!(events.len(), 1);
    }

    #[test]
    fn full_lifecycle_withdraw_and_revote() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob(), carol()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Bob approves.
        engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");

        // Bob changes mind: withdraw, then reject.
        engine.withdraw_vote(&pid, &bob(), &ctx).expect("ok");
        let p = engine.get_proposal(&pid).expect("found");
        assert_eq!(p.approvals.len(), 1); // Only Alice's approval remains.

        let (status, _) = engine.reject(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: bob() }
            }
        );
    }

    // -----------------------------------------------------------------------
    // Five-voter scenarios
    // -----------------------------------------------------------------------

    #[test]
    fn five_voters_all_approve() {
        let voters = vec![alice(), bob(), carol(), dave(), eve()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&voters, 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        engine
            .approve(&pid, &carol(), &ctx, &sk_carol())
            .expect("ok");
        engine.approve(&pid, &dave(), &ctx, &sk_dave()).expect("ok");
        let (status, _) = engine.approve(&pid, &eve(), &ctx, &sk_eve()).expect("ok");

        assert_eq!(status, ProposalStatus::Approved);
    }

    #[test]
    fn five_voters_one_rejects_after_three_approvals() {
        let voters = vec![alice(), bob(), carol(), dave(), eve()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&voters, 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        engine
            .approve(&pid, &carol(), &ctx, &sk_carol())
            .expect("ok");

        // Dave rejects despite 3 approvals so far.
        let (status, _) = engine.reject(&pid, &dave(), &ctx, &sk_dave()).expect("ok");
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: dave() }
            }
        );
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn get_proposal_returns_none_for_missing() {
        let engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let fake_id = [0u8; 32];
        assert!(engine.get_proposal(&fake_id).is_none());
    }

    #[test]
    fn proposal_records_correct_epoch() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let mut ctx = voters_context(&[alice(), bob()], 1_700_000_000);
        ctx.current_epoch = Some(42);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        assert_eq!(proposal.created_at_epoch, Some(42));
    }

    #[test]
    fn proposal_events_contain_correct_voting_deadline() {
        let mut engine = UnanimityEngine::new(3600, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let (_, events) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");

        match &events[0] {
            GovernanceEvent::ProposalCreated {
                voting_deadline, ..
            } => {
                assert_eq!(*voting_deadline, ctx.now + 3600);
            }
            _ => panic!("expected ProposalCreated event"),
        }
    }

    #[test]
    fn two_voters_both_must_approve() {
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");
        let pid = proposal.proposal_id;

        // Only Alice has approved (as proposer) -> still pending.
        assert_eq!(proposal.status, ProposalStatus::Pending);

        // Bob approves -> 2 of 2 -> unanimity.
        let (status, _) = engine.approve(&pid, &bob(), &ctx, &sk_bob()).expect("ok");
        assert_eq!(status, ProposalStatus::Approved);
    }

    // -----------------------------------------------------------------------
    // verify_vote integration (defense-in-depth)
    // -----------------------------------------------------------------------

    #[test]
    fn propose_produces_verifiable_proposer_vote() {
        use crate::context::governance::verify_vote;

        let voters = vec![alice(), bob(), carol()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&voters, 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");

        // Proposer's implicit approval should be verifiable.
        assert_eq!(proposal.approvals.len(), 1);
        verify_vote(
            &proposal.proposal_id,
            &proposal.approvals[0],
            &sk_alice().verifying_key(),
        )
        .expect("proposer's vote should be verifiable");
    }

    #[test]
    fn approve_produces_verifiable_votes() {
        use crate::context::governance::verify_vote;

        let voters = vec![alice(), bob(), carol()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&voters, 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");

        engine
            .approve(&proposal.proposal_id, &bob(), &ctx, &sk_bob())
            .expect("ok");

        let p = engine.get_proposal(&proposal.proposal_id).unwrap();
        assert_eq!(p.approvals.len(), 2);
        verify_vote(
            &proposal.proposal_id,
            &p.approvals[1],
            &sk_bob().verifying_key(),
        )
        .expect("vote recorded by approve() should be verifiable");
    }

    #[test]
    fn tampered_vote_signature_rejected_by_verify_proposal_votes() {
        use crate::context::governance::verify_proposal_votes;

        let voters = vec![alice(), bob(), carol()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&voters, 1_700_000_000);

        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("ok");

        engine
            .approve(&proposal.proposal_id, &bob(), &ctx, &sk_bob())
            .expect("ok");

        // Serialize and deserialize to simulate persistence/sync boundary.
        let p = engine.get_proposal(&proposal.proposal_id).unwrap();
        let json = serde_json::to_string(p).unwrap();
        let mut deserialized: GovernanceProposal = serde_json::from_str(&json).unwrap();

        // Tamper with bob's vote signature.
        deserialized.approvals[1].signature[0] ^= 0xff;

        let result = verify_proposal_votes(
            &deserialized,
            "ctx",
            &crate::context::tree_key::LeafMaps::default(),
            &[],
            |did| {
                if *did == alice() {
                    Some(sk_alice().verifying_key())
                } else if *did == bob() {
                    Some(sk_bob().verifying_key())
                } else {
                    None
                }
            },
        );

        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            GovernanceError::VerificationFailed(_)
        ));
    }

    // -----------------------------------------------------------------------
    // Economic governance action tests — Unanimity (#334)
    // -----------------------------------------------------------------------

    #[test]
    fn unanimity_set_economic_policy() {
        let members = vec![alice(), bob()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid config");
        let ctx = voters_context(&members, 1_700_000_000);

        let action = GovernanceAction::SetEconomicPolicy {
            policy: crate::economy::types::EconomicPolicy {
                locked: false,
                cost_schedule: crate::economy::types::CostSchedule {
                    currency: crate::economy::types::CurrencyCode::from_code("USD").unwrap(),
                    per_message: Some(crate::economy::types::Amount::new(10)),
                    per_outlet_call: None,
                    per_join: None,
                    per_period: None,
                    per_byte_stored: None,
                },
                payment_adapters: vec![],
                pricing_formula: None,
                payee: DID::from("did:dht:z6MkPayee"),
            },
        };

        let (proposal, _) = engine
            .propose(
                &alice(),
                action.try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Pending);
    }

    #[test]
    fn unanimity_approve_spend() {
        let members = vec![alice(), bob()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid config");
        let ctx = voters_context(&members, 1_700_000_000);

        let action = GovernanceAction::ApproveSpend {
            spender: bob(),
            amount: crate::economy::types::Amount::new(2000),
            purpose: "agent budget".to_owned(),
        };

        let (proposal, _) = engine
            .propose(
                &alice(),
                action.try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Pending);
    }

    /// A `CreateChildContext` proposed under `Unanimity` stores the
    /// `child_params` its input carries, which hash to the action's
    /// `match_hash` (`05-contexts.md` §5.9.1 item 7).
    #[test]
    fn unanimity_stores_a_childs_params() {
        let child = crate::context::ChildParams::for_test_of(
            &crate::context::params::ContextParams::for_test(),
        )
        .expect("child params");
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid config");
        let ctx = voters_context(&[alice(), bob()], 1_700_000_000);
        let (proposal, _) = engine
            .propose(
                &alice(),
                ProposalInput::create_child_context(child.clone()),
                &ctx,
                &sk_alice(),
            )
            .expect("propose the child");
        let stored = engine
            .get_proposal(&proposal.proposal_id)
            .expect("the engine holds the proposal");
        assert_eq!(stored.child_params(), Some(&child));
        assert_eq!(
            stored.action(),
            &GovernanceAction::CreateChildContext {
                match_hash: child.match_hash()
            }
        );
    }

    #[test]
    fn unanimity_lock_economic_policy() {
        let members = vec![alice(), bob()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid config");
        let ctx = voters_context(&members, 1_700_000_000);

        let action = GovernanceAction::LockEconomicPolicy;

        let (proposal, _) = engine
            .propose(
                &alice(),
                action.try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .unwrap();
        assert_eq!(proposal.status, ProposalStatus::Pending);
    }

    // -----------------------------------------------------------------------
    // Epoch reset keeps the voter set (spec 07 §7.3.1.1)
    // -----------------------------------------------------------------------

    /// An epoch reset of Bob drops his recorded approval but leaves him
    /// among the required voters: the ADR-029 reset paths do not change who
    /// votes (spec 07 §7.3.1.1), so the proposal stays pending until he
    /// approves again, and that later approval is counted.
    #[test]
    fn epoch_reset_member_vote_counted_after_reset() {
        let voters = [alice(), bob(), carol()];
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        let ctx = voters_context(&voters, 1_700_000_000);
        let (proposal, _) = engine
            .propose(
                &alice(),
                default_action().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("propose");
        let pid = proposal.proposal_id;
        engine
            .approve(&pid, &bob(), &ctx, &sk_bob())
            .expect("bob approves");

        let (change, _) = engine
            .remove_departed_voter(&pid, &bob(), &ctx)
            .expect("reset");
        assert_eq!(change, None, "a reset resolves nothing here");
        assert!(engine.eligible_voters(&ctx).contains(&bob()));
        let (status, _) = engine
            .approve(&pid, &carol(), &ctx, &sk_carol())
            .expect("carol approves");
        assert_eq!(status, ProposalStatus::Pending, "Bob's reset vote is gone");

        let (status, _) = engine
            .approve(&pid, &bob(), &ctx, &sk_bob())
            .expect("bob approves again");
        assert_eq!(status, ProposalStatus::Approved);
        let approved = engine.get_proposal(&pid).expect("tracked");
        assert!(approved.approvals.iter().any(|v| v.voter_did == bob()));
    }

    /// The `Unanimity` voters are the members holding `GovernanceVote` (spec
    /// 05 §5.13.3): Dave, a member without the vote, is refused and is not
    /// required, so Alice (by proposing), Bob and Carol carry the proposal; once a role
    /// grants him the vote, the next proposal needs and counts his approval.
    #[test]
    fn unanimity_eligible_voters_are_members_holding_governance_vote() {
        let holders = vec![alice(), bob(), carol()];
        let mut members = holders.clone();
        members.push(dave());
        let mut ctx = voters_context(&members, 1_700_000_000);
        ctx.quorum = crate::context::governance::GovernanceRoster::vote_holders(&holders);
        let mut engine = UnanimityEngine::new(86_400, mock_resolver()).expect("valid");
        assert_eq!(engine.eligible_voters(&ctx), holders);

        let action = GovernanceAction::CloseContext { reason: None };
        let first = engine
            .propose(
                &alice(),
                action.clone().try_into().expect("a plain action"),
                &ctx,
                &sk_alice(),
            )
            .expect("propose")
            .0
            .proposal_id;
        assert!(matches!(
            engine.approve(&first, &dave(), &ctx, &sk_dave()),
            Err(GovernanceError::NotEligible(_))
        ));
        let mut status = ProposalStatus::Pending;
        // The proposal counts as Alice's approval.
        for (voter, key) in [(bob(), sk_bob()), (carol(), sk_carol())] {
            status = engine
                .approve(&first, &voter, &ctx, &key)
                .expect("approve")
                .0;
        }
        assert_eq!(status, ProposalStatus::Approved);

        let granted = voters_context(&members, 1_700_000_001);
        let next = engine
            .propose(
                &alice(),
                action.try_into().expect("a plain action"),
                &granted,
                &sk_alice(),
            )
            .expect("propose")
            .0
            .proposal_id;
        // The proposal counts as Alice's approval.
        for (voter, key) in [(bob(), sk_bob()), (carol(), sk_carol())] {
            let (status, _) = engine
                .approve(&next, &voter, &granted, &key)
                .expect("approve");
            assert_eq!(status, ProposalStatus::Pending, "Dave is now required");
        }
        let (status, _) = engine
            .approve(&next, &dave(), &granted, &sk_dave())
            .expect("dave approves");
        assert_eq!(status, ProposalStatus::Approved);
    }
}
