//! The rule that decides an `ExtendTtl` or `PromoteContext` proposal, and the
//! routing engine that keeps both actions out of every model engine.
//!
//! Every current member approves these two actions, in every governance model,
//! whether or not it holds `GovernanceVote` (`05-contexts.md` §5.9.1 check 4 and
//! §5.10.1 step 2; `07-trust-validation-and-capabilities.md` §7.3.1.1, the
//! approvals table and step 1.4). ADR-031 §4d enforces the override in the
//! running context, outside the model engine, so the rule lives here once:
//! [`missing_approvers`] and [`GovernanceAction::check_every_member_approved`]
//! decide whether the approvals meet it,
//! [`GovernanceAction::check_context_admits`] whether the context admits the
//! action at all, and [`EveryMemberStore`] holds the proposals of both actions
//! and resolves them by that rule. [`GovernanceEngines`] wraps the context's
//! model engine and the store and implements [`GovernanceEngine`], sending a
//! proposal of either action to the store and every other proposal to the
//! model engine, so no model engine ever holds one and no model's approval
//! point can mark one `Approved`.
//!
//! The proposals and votes are the ones cast against this engine. A vote from a
//! member on another device reaches it only once SCP-331, SCP-332, SCP-333 and
//! SCP-329 carry votes between members' runtimes.

use std::collections::HashMap;

use super::ProposalInput;
use super::{
    CheckpointAttestationStatus, CosignedCheckpoint, GovernanceAction, GovernanceContext,
    GovernanceEngine, GovernanceError, GovernanceEvent, GovernanceModelConfig, GovernanceProposal,
    GovernanceRoster, KeyResolver, ProposalId, ProposalStatus, ProposeIntent, RejectionReason,
    SignedVote, VoteIntent, VoteType, check_signed_vote, invalidate_in, proposal_id_for,
    proposer_vote_for, vote_sign_digest,
};
use crate::context::ContextError;
use crate::context::params::{ContextParams, PromotionPolicy};
use scp_did::DID;

/// Voting window of an `ExtendTtl` or `PromoteContext` proposal under
/// `SingleAdmin`, whose governance policy carries no `voting_window_secs`
/// (`05-contexts.md` §5.9.1; `09-security-model.md` §9.18.6).
pub const SINGLE_ADMIN_VOTING_WINDOW_SECS: u64 = 172_800;

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------

/// The current members that hold no approval among `approvals`.
///
/// An approval counts once per voter and only while its voter is a member, so
/// a repeated approval or an approval from a non-member never stands in for a
/// member's own.
#[must_use]
pub(crate) fn missing_approvers<'m>(
    members: &'m [(DID, String)],
    approvals: &[SignedVote],
) -> Vec<&'m DID> {
    members
        .iter()
        .map(|(did, _)| did)
        .filter(|did| !approvals.iter().any(|vote| vote.voter_did == **did))
        .collect()
}

/// Whether `voter` may vote on a proposal of an action every member approves:
/// any current member may (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1 step 1.4).
#[must_use]
pub(crate) fn may_approve(voter: &DID, members: &[(DID, String)]) -> bool {
    members.iter().any(|(did, _)| did == voter)
}

impl GovernanceAction {
    /// Refuses this action unless every current member holds an approval
    /// among `approvals`. Only an action whose
    /// [`requires_every_member`](GovernanceAction::requires_every_member) is
    /// true is checked; every other action passes.
    ///
    /// # Errors
    ///
    /// [`ContextError::PermissionDenied`] naming how many members have not
    /// approved.
    pub fn check_every_member_approved(
        &self,
        members: &[(DID, String)],
        approvals: &[SignedVote],
    ) -> Result<(), ContextError> {
        if !self.requires_every_member() {
            return Ok(());
        }
        let missing = missing_approvers(members, approvals).len();
        if missing == 0 {
            return Ok(());
        }
        Err(ContextError::PermissionDenied(format!(
            "{} needs an approval from every current member: {missing} of {} members have not approved",
            action_name(self),
            members.len()
        )))
    }

    /// Refuses an `ExtendTtl` or `PromoteContext` the context can never
    /// execute.
    ///
    /// Either action fails in a context with no TTL, and a `PromoteContext`
    /// fails in a context whose promotion policy is not `Promotable`
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6). Every
    /// other action passes.
    ///
    /// # Errors
    ///
    /// [`ContextError::PermissionDenied`] naming the missing TTL or the
    /// promotion policy.
    pub fn check_context_admits(&self, params: &ContextParams) -> Result<(), ContextError> {
        if !self.requires_every_member() {
            return Ok(());
        }
        if params.ttl.is_none() {
            return Err(ContextError::PermissionDenied(format!(
                "{} needs a context with a TTL, and this context has none",
                action_name(self)
            )));
        }
        if matches!(self, Self::PromoteContext)
            && params.promotion_policy != PromotionPolicy::Promotable
        {
            return Err(ContextError::PermissionDenied(
                "PromoteContext needs a context whose promotion_policy is Promotable".to_owned(),
            ));
        }
        Ok(())
    }
}

const fn action_name(action: &GovernanceAction) -> &'static str {
    if matches!(action, GovernanceAction::PromoteContext) {
        "PromoteContext"
    } else {
        "ExtendTtl"
    }
}

// ---------------------------------------------------------------------------
// EveryMemberStore
// ---------------------------------------------------------------------------

/// The proposals of the actions every member approves, resolved by
/// [`missing_approvers`].
///
/// A proposal starts `Pending` with the proposer's signed approval and a
/// voting window of `voting_window_secs`, and resolves at every evaluation
/// against the members of the [`GovernanceContext`] the call carries: a
/// `Reject` from any member makes it `Rejected { UnanimityBroken }`, an
/// approval from every current member makes it `Approved`, and the end of the
/// window makes it `Expired` (`05-contexts.md` §5.10.1 step 6). Votes of a
/// voter that is no longer a member are dropped at each evaluation.
#[derive(Clone)]
pub struct EveryMemberStore {
    proposals: HashMap<ProposalId, GovernanceProposal>,
    voting_window_secs: u64,
    key_resolver: KeyResolver,
}

impl EveryMemberStore {
    fn new(voting_window_secs: u64, key_resolver: KeyResolver) -> Self {
        Self {
            proposals: HashMap::new(),
            voting_window_secs,
            key_resolver,
        }
    }

    fn holds(&self, proposal_id: &ProposalId) -> bool {
        self.proposals.contains_key(proposal_id)
    }

    fn proposal(&self, proposal_id: &ProposalId) -> Result<&GovernanceProposal, GovernanceError> {
        self.proposals
            .get(proposal_id)
            .ok_or_else(|| GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            })
    }

    fn precheck_propose(
        &self,
        proposer: &DID,
        action: &GovernanceAction,
        context: &GovernanceContext,
    ) -> Result<ProposeIntent, GovernanceError> {
        if !may_approve(proposer, &context.members) {
            return Err(GovernanceError::NotEligible(
                "the proposer is not a member of the context".to_owned(),
            ));
        }
        let proposal_id = proposal_id_for(proposer, action, context)?;
        if self.holds(&proposal_id) {
            return Err(GovernanceError::DuplicateProposal(hex::encode(proposal_id)));
        }
        // The proposer is a member whose approval the rule requires, so it
        // signs one in every model.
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
        let vote = proposer_vote_for(&intent, proposer_vote)?.ok_or(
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
            &vote,
        )?;
        let voting_deadline = context.now.saturating_add(self.voting_window_secs);
        let proposal = GovernanceProposal {
            proposal_id,
            context_id: context.context_id.clone(),
            proposer_did: proposer.clone(),
            input,
            status: ProposalStatus::Pending,
            created_at: context.now,
            voting_deadline,
            approvals: vec![vote],
            rejections: Vec::new(),
            created_at_epoch: context.current_epoch,
        };
        self.proposals.insert(proposal_id, proposal);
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
        // A one-member context is approved at proposal.
        let (_, resolved) = self.resolve(&proposal_id, context)?;
        events.extend(resolved);
        let proposal = self.proposal(&proposal_id)?.clone();
        Ok((proposal, events))
    }

    /// The vote guards, in order: the proposal exists, is `Pending`, its
    /// window is open, the voter is a current member, and the voter has not
    /// voted.
    fn guard_vote(
        &self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(), GovernanceError> {
        let proposal = self.proposal(proposal_id)?;
        if !proposal.status.is_pending() {
            return Err(GovernanceError::ProposalNotPending {
                status: format!("{:?}", proposal.status),
            });
        }
        if context.now >= proposal.voting_deadline {
            return Err(GovernanceError::VotingWindowExpired {
                id: hex::encode(proposal_id),
            });
        }
        if !may_approve(voter, &context.members) {
            return Err(GovernanceError::NotEligible(
                "the voter is not a member of the context".to_owned(),
            ));
        }
        if proposal
            .approvals
            .iter()
            .chain(&proposal.rejections)
            .any(|v| v.voter_did == *voter)
        {
            return Err(GovernanceError::AlreadyVoted);
        }
        Ok(())
    }

    fn precheck_vote(
        &self,
        proposal_id: &ProposalId,
        voter: &DID,
        vote: &VoteType,
        context: &GovernanceContext,
    ) -> Result<VoteIntent, GovernanceError> {
        self.guard_vote(proposal_id, voter, context)?;
        let digest = vote_sign_digest(&self.key_resolver, proposal_id, voter, vote, context)?;
        Ok(VoteIntent::Sign {
            timestamp: context.now,
            digest,
        })
    }

    fn cast_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
        expected: VoteType,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        self.guard_vote(proposal_id, voter, context)?;
        check_signed_vote(
            &self.key_resolver,
            proposal_id,
            voter,
            &expected,
            context,
            &vote,
        )?;
        self.record_cast(proposal_id, voter, vote, expected, context)
    }

    /// Re-run the guards for `vote`'s voter, then record `vote`, which the
    /// tree-key arm verified, as the voter's `expected` vote at
    /// `context.now`.
    pub(super) fn cast_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: super::in_group::VerifiedVote,
        expected: VoteType,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let voter = vote.voter().clone();
        self.guard_vote(proposal_id, &voter, context)?;
        let signed = vote.into_signed(proposal_id, &expected, context)?;
        self.record_cast(proposal_id, &voter, signed, expected, context)
    }

    /// Records `vote`, whose signature already verified, and resolves.
    fn record_cast(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        vote: SignedVote,
        expected: VoteType,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let proposal = self.proposals.get_mut(proposal_id).ok_or_else(|| {
            GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            }
        })?;
        match expected {
            VoteType::Approve => proposal.approvals.push(vote),
            VoteType::Reject => proposal.rejections.push(vote),
        }
        let mut events = vec![GovernanceEvent::VoteCast {
            proposal_id: *proposal_id,
            voter_did: voter.clone(),
            vote: expected,
        }];
        let (status, resolved) = self.resolve(proposal_id, context)?;
        events.extend(resolved);
        Ok((status, events))
    }

    /// Removes a pending vote and returns no event: a withdrawal is a local
    /// record, never a canonical leaf (`05-contexts.md` §5.9.1).
    fn withdraw_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let proposal = self.proposal(proposal_id)?;
        if !proposal.status.is_pending() {
            return Err(GovernanceError::ProposalNotPending {
                status: format!("{:?}", proposal.status),
            });
        }
        if context.now >= proposal.voting_deadline {
            return Err(GovernanceError::VotingWindowExpired {
                id: hex::encode(proposal_id),
            });
        }
        let has_voted = proposal
            .approvals
            .iter()
            .chain(&proposal.rejections)
            .any(|v| v.voter_did == *voter);
        if !has_voted {
            return Err(GovernanceError::NotEligible(
                "voter has not voted on this proposal".to_owned(),
            ));
        }
        if let Some(proposal) = self.proposals.get_mut(proposal_id) {
            drop_votes_of(proposal, |did| did == voter);
        }
        Ok((ProposalStatus::Pending, Vec::new()))
    }

    /// Evaluates a pending proposal against the context's current members.
    fn resolve(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        let proposal = self.proposals.get_mut(proposal_id).ok_or_else(|| {
            GovernanceError::ProposalNotFound {
                id: hex::encode(proposal_id),
            }
        })?;
        if proposal.status.is_terminal() {
            return Ok((proposal.status.clone(), Vec::new()));
        }
        drop_votes_of(proposal, |did| !may_approve(did, &context.members));
        let status = if let Some(rejection) = proposal.rejections.first() {
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken {
                    rejector: rejection.voter_did.clone(),
                },
            }
        } else if missing_approvers(&context.members, &proposal.approvals).is_empty() {
            ProposalStatus::Approved
        } else if context.now >= proposal.voting_deadline {
            ProposalStatus::Expired
        } else {
            return Ok((ProposalStatus::Pending, Vec::new()));
        };
        proposal.status = status.clone();
        Ok((
            status.clone(),
            vec![GovernanceEvent::ProposalResolved {
                proposal_id: *proposal_id,
                status,
            }],
        ))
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
        drop_votes_of(proposal, |did| did == voter);
        let (status, events) = self.resolve(proposal_id, context)?;
        Ok((status.is_terminal().then_some(status), events))
    }

    /// Drops `voter`'s votes from every proposal whose status is `Pending` or
    /// `Approved`, without resolving any, so a member removed and added again
    /// approves again. The store has no executed status, so an `Approved`
    /// proposal loses the vote whether or not it has executed; one that has
    /// not fails the execute re-check, as it does when a member joins after
    /// the approvals.
    fn discard_votes_of_departed_member(&mut self, voter: &DID) {
        super::discard_member_votes_in(&mut self.proposals, voter);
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
        super::expire_in(&mut self.proposals, proposal_id)
    }
}

fn drop_votes_of(proposal: &mut GovernanceProposal, drop: impl Fn(&DID) -> bool) {
    proposal.approvals.retain(|v| !drop(&v.voter_did));
    proposal.rejections.retain(|v| !drop(&v.voter_did));
}

// ---------------------------------------------------------------------------
// GovernanceEngines
// ---------------------------------------------------------------------------

/// A context's governance engine: its model engine and the
/// [`EveryMemberStore`], routed by action.
///
/// `precheck_propose` and `propose_signed` for an action whose
/// [`GovernanceAction::requires_every_member`] is true go to the store, after
/// the model engine's `check_proposer`; every other proposal goes to the model
/// engine. A call that names a proposal id goes to whichever half holds it.
/// `check_proposer`, `model_config`, `eligible_voters` and the checkpoint calls
/// answer from the model engine. The context's governance state holds this
/// type, not a bare model engine, so no model engine holds a proposal of
/// either action.
pub struct GovernanceEngines {
    model: Box<dyn GovernanceEngine>,
    every_member: EveryMemberStore,
}

impl GovernanceEngines {
    /// Wraps `model`. `every_member_window_secs` is the voting window of an
    /// `ExtendTtl` or `PromoteContext` proposal: the model's
    /// `voting_window_secs`, or [`SINGLE_ADMIN_VOTING_WINDOW_SECS`] under
    /// `SingleAdmin`.
    #[must_use]
    pub fn new(
        model: Box<dyn GovernanceEngine>,
        every_member_window_secs: u64,
        key_resolver: KeyResolver,
    ) -> Self {
        Self {
            model,
            every_member: EveryMemberStore::new(every_member_window_secs, key_resolver),
        }
    }

    /// The model engine, which holds every proposal but those of the actions
    /// every member approves.
    #[must_use]
    pub fn model_engine(&self) -> &dyn GovernanceEngine {
        self.model.as_ref()
    }

    /// Inserts `proposal` into the store as it stands, votes and status
    /// included, with no check. Compiled only for tests, which seed a
    /// proposal whose votes no vote path accepts.
    #[cfg(any(test, feature = "testing"))]
    pub fn seed_every_member_proposal(&mut self, proposal: GovernanceProposal) {
        self.every_member
            .proposals
            .insert(proposal.proposal_id, proposal);
    }
}

impl Clone for GovernanceEngines {
    fn clone(&self) -> Self {
        Self {
            model: self.model.boxed_clone(),
            every_member: self.every_member.clone(),
        }
    }
}

impl GovernanceEngine for GovernanceEngines {
    fn precheck_propose(
        &self,
        proposer: &DID,
        action: &GovernanceAction,
        context: &GovernanceContext,
    ) -> Result<ProposeIntent, GovernanceError> {
        if action.requires_every_member() {
            self.model.check_proposer(proposer, context)?;
            self.every_member
                .precheck_propose(proposer, action, context)
        } else {
            self.model.precheck_propose(proposer, action, context)
        }
    }

    fn propose_signed(
        &mut self,
        proposer: &DID,
        input: ProposalInput,
        context: &GovernanceContext,
        proposer_vote: Option<SignedVote>,
    ) -> Result<(GovernanceProposal, Vec<GovernanceEvent>), GovernanceError> {
        if input.action().requires_every_member() {
            self.model.check_proposer(proposer, context)?;
            self.every_member
                .propose_signed(proposer, input, context, proposer_vote)
        } else {
            self.model
                .propose_signed(proposer, input, context, proposer_vote)
        }
    }

    fn check_proposer(
        &self,
        proposer: &DID,
        context: &GovernanceContext,
    ) -> Result<(), GovernanceError> {
        self.model.check_proposer(proposer, context)
    }

    fn precheck_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        vote: &VoteType,
        context: &GovernanceContext,
    ) -> Result<VoteIntent, GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member
                .precheck_vote(proposal_id, voter, vote, context)
        } else {
            self.model.precheck_vote(proposal_id, voter, vote, context)
        }
    }

    fn approve_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member
                .cast_signed(proposal_id, voter, context, vote, VoteType::Approve)
        } else {
            self.model.approve_signed(proposal_id, voter, context, vote)
        }
    }

    fn reject_signed(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
        vote: SignedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member
                .cast_signed(proposal_id, voter, context, vote, VoteType::Reject)
        } else {
            self.model.reject_signed(proposal_id, voter, context, vote)
        }
    }

    fn approve_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: super::in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member
                .cast_verified(proposal_id, context, vote, VoteType::Approve)
        } else {
            self.model.approve_verified(proposal_id, context, vote)
        }
    }

    fn reject_verified(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
        vote: super::in_group::VerifiedVote,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member
                .cast_verified(proposal_id, context, vote, VoteType::Reject)
        } else {
            self.model.reject_verified(proposal_id, context, vote)
        }
    }

    fn withdraw_vote(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member.withdraw_vote(proposal_id, voter, context)
        } else {
            self.model.withdraw_vote(proposal_id, voter, context)
        }
    }

    fn resolve(
        &mut self,
        proposal_id: &ProposalId,
        context: &GovernanceContext,
    ) -> Result<(ProposalStatus, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member.resolve(proposal_id, context)
        } else {
            self.model.resolve(proposal_id, context)
        }
    }

    fn boxed_clone(&self) -> Box<dyn GovernanceEngine> {
        Box::new(self.clone())
    }

    fn model_config(&self, quorum: &GovernanceRoster) -> Option<GovernanceModelConfig> {
        self.model.model_config(quorum)
    }

    fn eligible_voters(&self, context: &GovernanceContext) -> Vec<DID> {
        self.model.eligible_voters(context)
    }

    fn get_proposal(&self, proposal_id: &ProposalId) -> Option<&GovernanceProposal> {
        self.every_member
            .proposals
            .get(proposal_id)
            .or_else(|| self.model.get_proposal(proposal_id))
    }

    fn list_proposals(&self) -> Vec<GovernanceProposal> {
        let mut proposals = self.model.list_proposals();
        proposals.extend(self.every_member.proposals.values().cloned());
        proposals
    }

    fn pending_proposal_ids(&self) -> Vec<ProposalId> {
        let mut ids = self.model.pending_proposal_ids();
        ids.extend(
            self.every_member
                .proposals
                .iter()
                .filter(|(_, p)| p.status.is_pending())
                .map(|(id, _)| *id),
        );
        ids
    }

    fn remove_departed_voter(
        &mut self,
        proposal_id: &ProposalId,
        voter: &DID,
        context: &GovernanceContext,
    ) -> Result<(Option<ProposalStatus>, Vec<GovernanceEvent>), GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member
                .remove_departed_voter(proposal_id, voter, context)
        } else {
            self.model
                .remove_departed_voter(proposal_id, voter, context)
        }
    }

    fn invalidate_proposal(
        &mut self,
        proposal_id: &ProposalId,
        reason: String,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member.invalidate_proposal(proposal_id, reason)
        } else {
            self.model.invalidate_proposal(proposal_id, reason)
        }
    }

    fn expire_proposal(
        &mut self,
        proposal_id: &ProposalId,
    ) -> Result<Vec<GovernanceEvent>, GovernanceError> {
        if self.every_member.holds(proposal_id) {
            self.every_member.expire_proposal(proposal_id)
        } else {
            self.model.expire_proposal(proposal_id)
        }
    }

    /// The signer form reaches the model engine only: a vote on an
    /// `ExtendTtl` or `PromoteContext` counts by membership, which a signer
    /// removal leaves unchanged.
    fn discard_votes_of_departed_signer(&mut self, voter: &DID) {
        self.model.discard_votes_of_departed_signer(voter);
    }

    /// `voter` left the membership or its epoch was reset: its votes leave
    /// every proposal of both halves whose status is `Pending` or `Approved`.
    /// Neither half has an executed status, so an `Approved` proposal loses
    /// the vote whether or not it has executed. The store's votes count by
    /// membership (spec 07 §7.3.1.1 step 1.4); a departure from the signer
    /// set alone is [`GovernanceEngine::discard_votes_of_departed_signer`],
    /// which leaves the store untouched.
    fn discard_votes_of_departed_member(&mut self, voter: &DID) {
        self.every_member.discard_votes_of_departed_member(voter);
        self.model.discard_votes_of_departed_member(voter);
    }

    fn checkpoint_cosignature_requirements(&self, quorum: &GovernanceRoster) -> (Vec<DID>, usize) {
        self.model.checkpoint_cosignature_requirements(quorum)
    }

    fn validate_checkpoint_cosignatures(
        &self,
        quorum: &GovernanceRoster,
        cosignatures: &[CosignedCheckpoint],
        checkpoint_hash: &[u8; 32],
    ) -> Result<CheckpointAttestationStatus, GovernanceError> {
        self.model
            .validate_checkpoint_cosignatures(quorum, cosignatures, checkpoint_hash)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::context::governance::majority::MajorityVoteEngine;
    use crate::context::governance::multisig::ThresholdEngine;
    use crate::context::governance::unanimity::UnanimityEngine;
    use crate::context::governance::{GovernanceEngineRawKey as _, SingleAdminEngine};
    use scp_did::SigningKeyId;

    const NOW: u64 = 1_700_000_000;
    const WINDOW: u64 = 86_400;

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

    fn key(did: &DID) -> ed25519_dalek::SigningKey {
        let seed = match did.as_ref() {
            "did:dht:z6MkAlice" => 1,
            "did:dht:z6MkBob" => 2,
            "did:dht:z6MkCarol" => 3,
            _ => 4,
        };
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
    }

    fn resolver() -> KeyResolver {
        Arc::new(|did: &DID, _: SigningKeyId| Some(key(did).verifying_key()))
    }

    /// A context of `members` at `now`, whose roster names Alice as admin and
    /// every member as a voting signer and a vote holder, so each model lets
    /// Alice propose.
    fn context(members: &[DID], now: u64) -> GovernanceContext {
        GovernanceContext {
            quorum: GovernanceRoster {
                admin: Some(alice()),
                admin_is_member: true,
                vote_holders: GovernanceRoster::vote_holders(members).vote_holders,
                ..GovernanceRoster::all_members(members, 2)
            },
            context_id: "ctx-every-member".to_owned(),
            members: members
                .iter()
                .map(|did| (did.clone(), "member".to_owned()))
                .collect(),
            current_epoch: Some(1),
            now,
        }
    }

    fn abc() -> Vec<DID> {
        vec![alice(), bob(), carol()]
    }

    fn extend() -> GovernanceAction {
        GovernanceAction::ExtendTtl {
            additional_secs: 3_600,
        }
    }

    /// `action` as a proposal input; a `CreateChildContext` is refused.
    fn plain(action: GovernanceAction) -> Result<ProposalInput, GovernanceError> {
        ProposalInput::try_from(action).map_err(|e| GovernanceError::InvalidConfig(e.to_string()))
    }

    fn engines(model: Box<dyn GovernanceEngine>) -> GovernanceEngines {
        GovernanceEngines::new(model, WINDOW, resolver())
    }

    fn single_admin() -> GovernanceEngines {
        engines(Box::new(SingleAdminEngine::new(resolver())))
    }

    fn propose(
        engine: &mut GovernanceEngines,
        ctx: &GovernanceContext,
    ) -> Result<GovernanceProposal, GovernanceError> {
        Ok(engine
            .propose(&alice(), plain(extend())?, ctx, &key(&alice()))?
            .0)
    }

    /// The status of a tracked proposal; `None` when the engine holds none.
    fn status_of(engine: &GovernanceEngines, id: &ProposalId) -> Option<ProposalStatus> {
        engine.get_proposal(id).map(|p| p.status.clone())
    }

    /// For each model, an `ExtendTtl` and a `PromoteContext` proposal land in
    /// the store: the model engine holds neither, and an ordinary action still
    /// reaches the model engine.
    #[test]
    fn no_model_engine_holds_an_every_member_proposal() -> Result<(), GovernanceError> {
        let models: Vec<(&str, Box<dyn GovernanceEngine>)> = vec![
            ("SingleAdmin", Box::new(SingleAdminEngine::new(resolver()))),
            (
                "Threshold",
                Box::new(ThresholdEngine::new(WINDOW, resolver())?),
            ),
            (
                "Majority",
                Box::new(MajorityVoteEngine::new(WINDOW, 10_000, resolver())?),
            ),
            (
                "Unanimity",
                Box::new(UnanimityEngine::new(WINDOW, resolver())?),
            ),
        ];
        let ctx = context(&abc(), NOW);
        for (name, model) in models {
            let mut engine = engines(model);
            for action in [extend(), GovernanceAction::PromoteContext] {
                let (proposal, _) =
                    engine.propose(&alice(), plain(action.clone())?, &ctx, &key(&alice()))?;
                assert!(
                    engine
                        .model_engine()
                        .get_proposal(&proposal.proposal_id)
                        .is_none(),
                    "{name}: the model engine holds no {action:?} proposal"
                );
                assert_eq!(proposal.status, ProposalStatus::Pending, "{name}");
                assert!(engine.get_proposal(&proposal.proposal_id).is_some());
            }
            let (ordinary, _) = engine.propose(
                &alice(),
                plain(GovernanceAction::AddMember {
                    did: dave(),
                    role: "member".to_owned(),
                })?,
                &ctx,
                &key(&alice()),
            )?;
            assert!(
                engine
                    .model_engine()
                    .get_proposal(&ordinary.proposal_id)
                    .is_some(),
                "{name}: an ordinary action reaches the model engine"
            );
        }
        Ok(())
    }

    /// Only a current member may approve; the proposal is approved when every
    /// current member has, and not before.
    #[test]
    fn every_current_member_approves_and_only_members_may() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;

        let outsider = engine.approve(&id, &dave(), &ctx, &key(&dave()));
        assert!(
            matches!(outsider, Err(GovernanceError::NotEligible(_))),
            "{outsider:?}"
        );
        let (after_bob, _) = engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        assert_eq!(after_bob, ProposalStatus::Pending);
        let again = engine.approve(&id, &bob(), &ctx, &key(&bob()));
        assert!(
            matches!(again, Err(GovernanceError::AlreadyVoted)),
            "{again:?}"
        );
        let (after_carol, _) = engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(after_carol, ProposalStatus::Approved);
        Ok(())
    }

    /// The tally reads the members of each evaluation: a member added after
    /// the proposal must approve too, and the approval of a member who left is
    /// dropped.
    #[test]
    fn the_tally_reads_the_current_members() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ab = context(&[alice(), bob()], NOW);
        let id = propose(&mut engine, &ab)?.proposal_id;
        let (status, _) = engine.approve(&id, &bob(), &context(&abc(), NOW), &key(&bob()))?;
        assert_eq!(
            status,
            ProposalStatus::Pending,
            "Carol joined and must approve"
        );

        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        let (status, _) = engine.resolve(&id, &context(&[alice(), bob()], NOW))?;
        assert_eq!(status, ProposalStatus::Pending, "Bob still has to approve");
        assert!(
            engine
                .get_proposal(&id)
                .is_some_and(|p| p.approvals.iter().all(|v| v.voter_did != carol())),
            "the approval of a member who left is dropped"
        );
        Ok(())
    }

    /// A repeated approval or a non-member's approval never stands in for a
    /// member's own.
    #[test]
    fn missing_approvers_counts_each_member_once() {
        let members: Vec<(DID, String)> = [alice(), bob()]
            .into_iter()
            .map(|d| (d, "member".to_owned()))
            .collect();
        let vote = |did: DID| super::super::signed_vote(&VoteType::Approve, &did, NOW, [0; 64]);
        assert_eq!(
            missing_approvers(&members, &[vote(alice()), vote(alice())]),
            vec![&bob()]
        );
        assert_eq!(
            missing_approvers(&members, &[vote(alice()), vote(dave())]),
            vec![&bob()]
        );
        assert_eq!(
            missing_approvers(&members, &[vote(bob()), vote(alice())]),
            [] as [&DID; 0]
        );
        let refused = extend().check_every_member_approved(&members, &[vote(alice())]);
        assert!(
            matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("1 of 2 members")),
            "{refused:?}"
        );
    }

    /// A withdrawal while pending removes the vote and returns no event.
    #[test]
    fn a_withdrawal_removes_the_vote_and_records_no_event() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        let (status, events) = engine.withdraw_vote(&id, &bob(), &ctx)?;
        assert_eq!(status, ProposalStatus::Pending);
        assert!(events.is_empty(), "a withdrawal is never a leaf");
        engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Pending));
        let (status, _) = engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        assert_eq!(status, ProposalStatus::Approved);
        Ok(())
    }

    /// The proposal expires when its window ends with an approval missing,
    /// and a later approval is refused.
    #[test]
    fn a_proposal_short_of_an_approval_expires_at_its_deadline() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let proposal = propose(&mut engine, &ctx)?;
        assert_eq!(proposal.voting_deadline, NOW + WINDOW);
        let before = engine
            .resolve(&proposal.proposal_id, &context(&abc(), NOW + WINDOW - 1))?
            .0;
        assert_eq!(before, ProposalStatus::Pending);
        let at = engine
            .resolve(&proposal.proposal_id, &context(&abc(), NOW + WINDOW))?
            .0;
        assert_eq!(at, ProposalStatus::Expired);
        let late = engine.approve(
            &proposal.proposal_id,
            &bob(),
            &context(&abc(), NOW + WINDOW),
            &key(&bob()),
        );
        assert!(
            matches!(late, Err(GovernanceError::ProposalNotPending { .. })),
            "{late:?}"
        );
        Ok(())
    }

    /// A vote cast at or after the voting deadline is refused even when no
    /// resolution has yet marked the proposal `Expired`: the late approval
    /// that would complete the set and the late withdrawal both fail, and
    /// the proposal stays `Pending` with its earlier approvals.
    #[test]
    fn a_vote_at_the_deadline_is_refused_before_any_resolution() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        let late = context(&abc(), NOW + WINDOW);
        let approval = engine.approve(&id, &carol(), &late, &key(&carol()));
        assert!(
            matches!(approval, Err(GovernanceError::VotingWindowExpired { .. })),
            "{approval:?}"
        );
        let withdrawal = engine.withdraw_vote(&id, &bob(), &late);
        assert!(
            matches!(withdrawal, Err(GovernanceError::VotingWindowExpired { .. })),
            "{withdrawal:?}"
        );
        let proposal =
            engine
                .get_proposal(&id)
                .ok_or_else(|| GovernanceError::ProposalNotFound {
                    id: hex::encode(id),
                })?;
        assert_eq!(proposal.status, ProposalStatus::Pending);
        assert_eq!(
            proposal.approvals.len(),
            2,
            "Alice's and Bob's approvals stay"
        );
        Ok(())
    }

    /// The model engine still decides who may propose either action: under
    /// `SingleAdmin`, Bob, a member who is not the admin, cannot propose an
    /// `ExtendTtl` or a `PromoteContext`, and the store records nothing.
    #[test]
    fn only_a_proposer_the_model_admits_proposes_either_action() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        for action in [extend(), GovernanceAction::PromoteContext] {
            let refused = engine.propose(&bob(), plain(action.clone())?, &ctx, &key(&bob()));
            assert!(refused.is_err(), "{action:?}: {refused:?}");
        }
        assert!(
            engine.list_proposals().is_empty(),
            "no proposal is recorded"
        );
        Ok(())
    }

    /// A member's departure takes its approval off an `Approved` proposal
    /// that has not executed, so the proposal no longer covers every member
    /// once the member is back; the signer form leaves it.
    #[test]
    fn a_departed_members_approval_leaves_an_approved_proposal() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        let (status, _) = engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(status, ProposalStatus::Approved);
        engine.discard_votes_of_departed_signer(&carol());
        let approvals = |engine: &GovernanceEngines| {
            engine
                .get_proposal(&id)
                .map_or_default(|p| p.approvals.clone())
        };
        assert!(
            extend()
                .check_every_member_approved(&ctx.members, &approvals(&engine))
                .is_ok(),
            "a signer departure leaves the approval"
        );
        engine.discard_votes_of_departed_member(&carol());
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Approved));
        let refused = extend().check_every_member_approved(&ctx.members, &approvals(&engine));
        assert!(
            matches!(&refused, Err(ContextError::PermissionDenied(m)) if m.contains("1 of 3 members")),
            "{refused:?}"
        );
        Ok(())
    }

    /// A `Reject` from any member ends the proposal as `UnanimityBroken`.
    #[test]
    fn a_rejection_from_any_member_ends_the_proposal() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;
        let (status, _) = engine.reject(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(
            status,
            ProposalStatus::Rejected {
                reason: RejectionReason::UnanimityBroken { rejector: carol() }
            }
        );
        Ok(())
    }

    /// A one-member context is approved at proposal.
    #[test]
    fn a_one_member_context_is_approved_at_proposal() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let proposal = propose(&mut engine, &context(&[alice()], NOW))?;
        assert_eq!(proposal.status, ProposalStatus::Approved);
        Ok(())
    }

    /// `invalidate_proposal` accepts a `Pending` or an `Approved` proposal and
    /// refuses every other status.
    #[test]
    fn invalidation_takes_a_pending_or_approved_proposal_only() -> Result<(), GovernanceError> {
        let ctx = context(&abc(), NOW);

        let mut engine = single_admin();
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.invalidate_proposal(&id, "pending".to_owned())?;
        assert!(matches!(
            status_of(&engine, &id),
            Some(ProposalStatus::Invalidated { .. })
        ));

        let mut engine = single_admin();
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Approved));
        engine.invalidate_proposal(&id, "approved".to_owned())?;
        assert!(matches!(
            status_of(&engine, &id),
            Some(ProposalStatus::Invalidated { .. })
        ));

        let mut engine = single_admin();
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.resolve(&id, &context(&abc(), NOW + WINDOW))?;
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Expired));
        let refused = engine.invalidate_proposal(&id, "expired".to_owned());
        assert!(
            matches!(refused, Err(GovernanceError::ProposalNotPending { .. })),
            "{refused:?}"
        );
        Ok(())
    }

    /// A `CreateChildContext` proposed through the routed engines reaches the
    /// model engine, which stores the `child_params` its input carries, and
    /// the store holds nothing for it (`05-contexts.md` §5.9.1 item 7).
    #[test]
    fn routed_engines_store_a_childs_params() -> Result<(), GovernanceError> {
        let child = crate::context::ChildParams::for_test_of(
            &crate::context::params::ContextParams::for_test(),
        )
        .map_err(|e| GovernanceError::InvalidConfig(e.to_string()))?;
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let (proposal, _) = engine.propose(
            &alice(),
            ProposalInput::create_child_context(child.clone()),
            &ctx,
            &key(&alice()),
        )?;
        assert!(!engine.every_member.holds(&proposal.proposal_id));
        let stored = engine.get_proposal(&proposal.proposal_id).ok_or_else(|| {
            GovernanceError::ProposalNotFound {
                id: hex::encode(proposal.proposal_id),
            }
        })?;
        assert_eq!(stored.child_params(), Some(&child));
        Ok(())
    }

    /// `expire_proposal` marks an `Approved` proposal `Expired`, reports the
    /// resolution, and refuses a proposal that already ended.
    #[test]
    fn expiry_takes_an_approved_proposal_and_refuses_an_ended_one() -> Result<(), GovernanceError> {
        let ctx = context(&abc(), NOW);
        let mut engine = single_admin();
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Approved));
        let events = engine.expire_proposal(&id)?;
        assert!(
            matches!(
                events.as_slice(),
                [GovernanceEvent::ProposalResolved {
                    proposal_id,
                    status: ProposalStatus::Expired,
                }] if *proposal_id == id
            ),
            "{events:?}"
        );
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Expired));
        let refused = engine.expire_proposal(&id);
        assert!(
            matches!(refused, Err(GovernanceError::ProposalNotPending { .. })),
            "{refused:?}"
        );
        assert!(matches!(
            engine.expire_proposal(&[0xEE; 32]),
            Err(GovernanceError::ProposalNotFound { .. })
        ));
        Ok(())
    }

    /// `discard_votes_of_departed_member` drops a member's votes from every
    /// pending proposal without resolving it; the signer form leaves them.
    #[test]
    fn discarding_a_members_votes_leaves_the_proposal_pending() -> Result<(), GovernanceError> {
        let mut engine = single_admin();
        let ctx = context(&abc(), NOW);
        let id = propose(&mut engine, &ctx)?.proposal_id;
        engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        engine.discard_votes_of_departed_signer(&carol());
        assert!(
            engine
                .get_proposal(&id)
                .is_some_and(|p| p.approvals.iter().any(|v| v.voter_did == carol())),
            "a signer departure leaves an every-member approval"
        );
        engine.discard_votes_of_departed_member(&carol());
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Pending));
        engine.approve(&id, &bob(), &ctx, &key(&bob()))?;
        assert_eq!(status_of(&engine, &id), Some(ProposalStatus::Pending));
        let (status, _) = engine.approve(&id, &carol(), &ctx, &key(&carol()))?;
        assert_eq!(status, ProposalStatus::Approved);
        Ok(())
    }
}
