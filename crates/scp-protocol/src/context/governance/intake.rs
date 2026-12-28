//! Intake of governance proposals and votes, and executability.
//!
//! The rules are those of `05-contexts.md` §5.9.1 ("Receive path") and
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 ("When an action is
//! executable").
//!
//! [`GovernanceIntake`] holds the proposals and votes one party took in: the
//! running context and each member client that reads the messages in its
//! verified chain (§5.9.1). Every check of [`GovernanceIntake::accept_proposal`]
//! and [`GovernanceIntake::accept_vote`] reads the message, the receiver's
//! leaf maps and its governance state, and nothing else: no intake check and
//! no executability check reads a clock. The clock the intake holds stamps a
//! proposal's local voting window when it accepts the proposal, and only
//! [`GovernanceIntake::expire_due`] reads it, to mark a proposal `Expired`
//! locally.
//!
//! Each accepted vote is kept as its [`VerifiedVote`], the acceptance record
//! only verification builds, and [`GovernanceIntake::executable`] builds the
//! approvals a Commit carries from those records.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use scp_clock::Clock;
use scp_did::{DID, Identifier};

use super::every_member::SINGLE_ADMIN_VOTING_WINDOW_SECS;
use super::executability::{
    Electorate, LeafStanding, LimitError, SingleAdminRefusal, act_capabilities,
    check_action_limits, check_single_admin, current_leaf_key_hashes, required_approvals,
};
use super::in_group::{VerifiedVote, verify_proposal_in_group, verify_vote_in_group};
use super::state::{
    EconomicPolicyFormError, GovernanceConflict, GovernanceState, check_economic_policy_form,
};
use super::wire::{
    ApprovalRecord, GovernanceWireError, MAX_GOVERNANCE_ORPHAN_VOTES, ProposalRecord, VoteChoice,
    VoteMessage,
};
use super::{ApprovalEligibility, GovernanceAction, GovernanceModelConfig, ProposalId};
use crate::context::ContextError;
use crate::context::membership::ContextEvent;
use crate::context::params::Capability;
use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError};

/// The voting window of a `ReconfigureGovernance` proposal, the ADR-031 §10
/// deadlock fallback's "48-hour voting window".
pub const RECONFIGURE_GOVERNANCE_VOTING_WINDOW_SECS: u64 = 172_800;

/// The construction config of a [`GovernanceIntake`].
pub struct GovernanceIntakeConfig {
    /// The context's `context_id` in its text form, which every proposal and
    /// vote preimage binds.
    pub context_id: String,
    /// The clock that stamps a proposal's local voting window and that
    /// [`GovernanceIntake::expire_due`] reads. No intake or executability
    /// check reads it.
    pub clock: Arc<dyn Clock>,
}

/// What one received message carries besides its payload, and the
/// receiver's view it is checked against.
pub struct MessageContext<'a> {
    /// The receiver's governance state.
    pub state: &'a GovernanceState,
    /// The receiver's commit-ordered leaf count, which bounds `anchor_seq`.
    pub leaf_count: u64,
    /// The `governance_epoch` of the message's epoch.
    pub governance_epoch: u64,
    /// The receiver's leaf maps.
    pub maps: &'a LeafMaps,
    /// The MLS sender's leaf at the message's epoch.
    pub at: HeldRef,
    /// The `InnerEnvelope` sender.
    pub envelope_sender: Identifier,
}

/// What the receiver's state became after one Commit, for
/// [`GovernanceIntake::apply_commit`].
pub struct CommitApplied<'a> {
    /// The governance state after the Commit.
    pub state: &'a GovernanceState,
    /// The `governance_epoch` of the epoch the Commit created.
    pub governance_epoch: u64,
    /// The members the Commit added.
    pub added: &'a [Identifier],
    /// The identifier of this party's own member, when it has one: a member
    /// client's member, or none for a running context.
    pub own: Option<Identifier>,
}

/// The local events one accepted message produced. A held orphan vote
/// produces none until its proposal arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeOutcome {
    /// The events, in order.
    pub events: Vec<ContextEvent>,
}

/// Why intake refused a proposal or vote. A refused message changes
/// nothing.
#[derive(Debug, thiserror::Error)]
pub enum IntakeError {
    /// The payload is not a proposal record or a vote message
    /// (`05-contexts.md` §5.9.1 check 3).
    #[error("governance record refused: {0}")]
    Wire(#[from] GovernanceWireError),
    /// The `InnerEnvelope` sender is not the record's `proposer_did` or
    /// `voter_did` (§5.9.1 check 1).
    #[error("the envelope sender is not the record's signer")]
    SenderMismatch,
    /// The sender leaf, `leaf_key_hash` or signature check failed (§5.9.1
    /// checks 1 and 2).
    #[error("sender leaf check failed: {0}")]
    Leaf(#[from] TreeKeyError),
    /// `anchor_seq` exceeds the receiver's commit-ordered leaf count.
    #[error("anchor_seq {anchor_seq} exceeds the leaf count {leaf_count}")]
    AnchorAhead {
        /// The record's `anchor_seq`.
        anchor_seq: u64,
        /// The receiver's leaf count.
        leaf_count: u64,
    },
    /// `expires_epoch` lies below the `governance_epoch` of the message's
    /// epoch (§5.9.1 check 4).
    #[error("expires_epoch {expires_epoch} lies below governance_epoch {governance_epoch}")]
    Expired {
        /// The record's `expires_epoch`.
        expires_epoch: u64,
        /// The message's `governance_epoch`.
        governance_epoch: u64,
    },
    /// The proposal is in the executed set (§5.9 invariant 2).
    #[error("the proposal was already executed")]
    AlreadyExecuted,
    /// The proposer is not a member holding `GovernancePropose`.
    #[error("the proposer does not hold governance:propose")]
    ProposerLacksPropose,
    /// The voter may not vote on the proposal's action (§5.9.1 check 4).
    #[error("the voter may not vote on this action")]
    VoterLacksVote,
    /// A `ResolveConflict`, the action of the governance freeze that ADR-066's
    /// consequences withdraw from the protocol; no running context executes
    /// one.
    #[error("ResolveConflict is not a protocol governance action")]
    ResolveConflictWithdrawn,
    /// The governance model's table refuses the action (ADR-031 §6), or
    /// another context rule does.
    #[error(transparent)]
    Context(#[from] ContextError),
    /// The action breaks a limit or cannot apply to the state.
    #[error(transparent)]
    Limit(#[from] LimitError),
    /// The `SingleAdmin` proposer rule refuses the proposal (spec 07
    /// §7.3.1.1 step 2).
    #[error(transparent)]
    SingleAdmin(#[from] SingleAdminRefusal),
    /// A `SetEconomicPolicy` whose policy has no form under the general rules
    /// of §5.12.3.5 (§5.9.1 check 3).
    #[error(transparent)]
    EconomicPolicyForm(#[from] EconomicPolicyFormError),
    /// The proposal no longer takes votes: a `Reject` ended it, or its
    /// window expired.
    #[error("the proposal is {status:?}, not pending")]
    ProposalNotPending {
        /// The proposal's status.
        status: ProposalState,
    },
}

/// Why [`GovernanceIntake::executable`] found an action not executable.
#[derive(Debug, thiserror::Error)]
pub enum NotExecutable {
    /// The intake holds no proposal with this ID.
    #[error("no proposal with this ID")]
    Unknown,
    /// The proposal is not pending.
    #[error("the proposal is {status:?}, not pending")]
    NotPending {
        /// The proposal's status.
        status: ProposalState,
    },
    /// The proposal is in the executed set.
    #[error("the proposal was already executed")]
    AlreadyExecuted,
    /// The proposal's `expires_epoch` lies below the current
    /// `governance_epoch`.
    #[error("the proposal expired at governance_epoch {expires_epoch}")]
    ProposalExpired {
        /// The proposal's `expires_epoch`.
        expires_epoch: u64,
    },
    /// The proposer is no longer a member holding `GovernancePropose`
    /// (spec 07 §7.3.1.1 step 1.5).
    #[error("the proposer no longer holds governance:propose")]
    ProposerLacksPropose,
    /// A `SingleAdmin` proposer lacks a capability §5.5.1 names for the act.
    #[error("the SingleAdmin proposer lacks {capability}")]
    ProposerLacksCapability {
        /// The capability it lacks.
        capability: Capability,
    },
    /// The `SingleAdmin` proposer rule refuses the action.
    #[error(transparent)]
    SingleAdmin(#[from] SingleAdminRefusal),
    /// The model table refuses the action.
    #[error(transparent)]
    Context(#[from] ContextError),
    /// A `ModifyCeiling` or `SetEconomicPolicy` whose proposal no earlier
    /// Commit recorded (§5.9 invariant 5).
    #[error("the proposal was not recorded by an earlier Commit")]
    NotRecorded,
    /// A `ResolveConflict`, the action of the governance freeze that ADR-066's
    /// consequences withdraw from the protocol.
    #[error("ResolveConflict is not a protocol governance action")]
    ResolveConflictWithdrawn,
    /// The action conflicts under spec 07 §7.3.1.1 "Conflicts".
    #[error("the action conflicts: {0:?}")]
    Conflict(GovernanceConflict),
    /// A `LockEconomicPolicy`: no governance action sets the lock (spec 07
    /// §7.3.1.1 step 1.3).
    #[error("no governance action sets the economic policy lock")]
    LockNotGovernable,
    /// A `SetEconomicPolicy` in a context whose economic policy is locked
    /// (`19-economic-governance.md` §19.3).
    #[error("the context's economic policy is locked")]
    EconomicPolicyLocked,
    /// A `SetEconomicPolicy` whose policy sets `locked`, which only the
    /// creator sets, at creation.
    #[error("the action's economic policy sets locked")]
    ActionSetsLock,
    /// The action breaks a limit or cannot apply to the state.
    #[error(transparent)]
    Limit(#[from] LimitError),
    /// Fewer counted approvals than the requirement.
    #[error("{have} of {need} approvals")]
    InsufficientApprovals {
        /// Counted approvals.
        have: usize,
        /// Required approvals.
        need: usize,
    },
}

/// A proposal's local status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalState {
    /// It takes votes.
    Pending,
    /// A `Reject` on an `ExtendTtl` or `PromoteContext` ended it
    /// (`05-contexts.md` §5.10.1 step 6).
    Rejected,
    /// Its local voting window ended.
    Expired,
}

/// The receiver's view an executability decision reads.
pub struct ExecutabilityView<'a> {
    /// The governance state before the executing Commit.
    pub state: &'a GovernanceState,
    /// The `governance_epoch` of the epoch the executing Commit is sent in.
    pub governance_epoch: u64,
    /// The receiver's leaf maps.
    pub maps: &'a LeafMaps,
    /// The MLS epoch the executing Commit is sent in, whose ratchet tree's
    /// leaves a counted vote's `leaf_key_hash` must name.
    pub epoch: u64,
}

/// An executable proposal: the record the executing Commit carries and
/// exactly the approvals its requirement needs, in ascending order of the
/// voters' text forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Executable {
    /// The proposal record.
    pub record: ProposalRecord,
    /// The approvals, each built from an accepted vote's acceptance record.
    pub approvals: Vec<ApprovalRecord>,
}

/// One pending proposal and the votes taken for it, keyed by the voter's
/// text form.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    record: ProposalRecord,
    action: GovernanceAction,
    status: ProposalState,
    window_end: Option<u64>,
    votes: BTreeMap<String, VerifiedVote>,
}

/// The governance intake of one party.
pub struct GovernanceIntake {
    context_id: String,
    clock: Arc<dyn Clock>,
    proposals: BTreeMap<ProposalId, Pending>,
    orphans: VecDeque<VerifiedVote>,
}

impl std::fmt::Debug for GovernanceIntake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GovernanceIntake")
            .field("context_id", &self.context_id)
            .field("proposals", &self.proposals.len())
            .field("orphans", &self.orphans.len())
            .finish_non_exhaustive()
    }
}

/// The local voting window of `action` under `model`, in seconds, or `None`
/// for a `SingleAdmin` proposal that executes with no approval.
const fn voting_window(model: &GovernanceModelConfig, action: &GovernanceAction) -> Option<u64> {
    if matches!(action, GovernanceAction::ReconfigureGovernance { .. }) {
        return Some(RECONFIGURE_GOVERNANCE_VOTING_WINDOW_SECS);
    }
    match model {
        GovernanceModelConfig::SingleAdmin { .. } => {
            if action.requires_every_member() {
                Some(SINGLE_ADMIN_VOTING_WINDOW_SECS)
            } else {
                None
            }
        }
        GovernanceModelConfig::Threshold {
            voting_window_secs, ..
        }
        | GovernanceModelConfig::Majority {
            voting_window_secs, ..
        }
        | GovernanceModelConfig::Unanimity { voting_window_secs } => Some(*voting_window_secs),
    }
}

/// Whether `voter` may vote on `action` in `state` (§5.9.1 check 4): any
/// current member on an action every member approves, otherwise a holder of
/// `GovernanceVote`.
fn may_vote(state: &GovernanceState, action: &GovernanceAction, voter: &str) -> bool {
    match action.approval_eligibility() {
        ApprovalEligibility::AnyMember => state.members().contains_key(voter),
        ApprovalEligibility::HoldsGovernanceVote => state.holds(voter, &Capability::GovernanceVote),
    }
}

/// Records `vote` in `pending` and returns its event: an `Approve` or
/// `Reject` replaces the voter's earlier vote, a `Withdraw` removes it, and a
/// `Reject` on an action every member approves ends the proposal.
fn record_vote(pending: &mut Pending, vote: VerifiedVote) -> ContextEvent {
    let proposal_id = *vote.proposal_id();
    let voter_did = vote.voter().clone();
    let choice = vote.choice();
    match choice {
        VoteChoice::Withdraw => {
            pending.votes.remove(voter_did.as_ref());
            ContextEvent::GovernanceVoteWithdrawn {
                proposal_id,
                voter_did,
            }
        }
        VoteChoice::Approve | VoteChoice::Reject => {
            if choice == VoteChoice::Reject && pending.action.requires_every_member() {
                pending.status = ProposalState::Rejected;
            }
            pending.votes.insert(voter_did.to_string(), vote);
            ContextEvent::GovernanceVoteCast {
                proposal_id,
                voter_did,
                vote: choice,
            }
        }
    }
}

impl GovernanceIntake {
    /// An intake holding no proposal and no vote.
    #[must_use]
    pub fn create(config: GovernanceIntakeConfig) -> Self {
        Self {
            context_id: config.context_id,
            clock: config.clock,
            proposals: BTreeMap::new(),
            orphans: VecDeque::new(),
        }
    }

    /// The status of the proposal `proposal_id`, if the intake holds it.
    #[must_use]
    pub fn status(&self, proposal_id: &ProposalId) -> Option<ProposalState> {
        self.proposals
            .get(proposal_id)
            .map(|pending| pending.status)
    }

    /// The accepted votes of the proposal `proposal_id`, in ascending order
    /// of the voters' text forms.
    pub fn votes(&self, proposal_id: &ProposalId) -> impl Iterator<Item = &VerifiedVote> + '_ {
        self.proposals
            .get(proposal_id)
            .into_iter()
            .flat_map(|pending| pending.votes.values())
    }

    /// The orphan votes held, oldest first.
    pub fn orphans(&self) -> impl Iterator<Item = &VerifiedVote> + '_ {
        self.orphans.iter()
    }

    /// Takes in a `GovernanceProposal` message payload (`05-contexts.md`
    /// §5.9.1, "Receive path").
    ///
    /// It decodes the record through [`ProposalRecord::decode`], which runs
    /// every check-3 rule that reads only the bytes; checks that the
    /// envelope sender is `proposer_did`; verifies the sender leaf,
    /// `leaf_key_hash` and signature ([`verify_proposal_in_group`]); then
    /// checks `anchor_seq`, `expires_epoch`, the executed set,
    /// `GovernancePropose`, the model table, a `SetEconomicPolicy`'s form,
    /// the limits of §5.9 invariant 4 and the `SingleAdmin` proposer rule.
    /// A proposal whose ID the intake already holds replaces the stored
    /// record and keeps its votes, with no second event. The orphan votes
    /// held for the proposal are counted when they pass check 4 and dropped
    /// otherwise.
    ///
    /// # Errors
    ///
    /// The [`IntakeError`] of the first check the message fails; the intake
    /// is then unchanged.
    pub fn accept_proposal(
        &mut self,
        payload: &[u8],
        msg: &MessageContext<'_>,
    ) -> Result<IntakeOutcome, IntakeError> {
        let record = ProposalRecord::decode(payload)?;
        if record.proposer_did != msg.envelope_sender {
            return Err(IntakeError::SenderMismatch);
        }
        let proposal_id = verify_proposal_in_group(&record, &self.context_id, msg.maps, msg.at)?;
        let action = check_proposal(&record, &proposal_id, msg)?;
        if let Some(pending) = self.proposals.get_mut(&proposal_id) {
            if pending.status != ProposalState::Pending {
                return Err(IntakeError::ProposalNotPending {
                    status: pending.status,
                });
            }
            pending.record = record;
            return Ok(IntakeOutcome { events: Vec::new() });
        }
        let window_end = voting_window(msg.state.model(), &action)
            .map(|window| self.clock.now_secs().saturating_add(window));
        let mut pending = Pending {
            record,
            action,
            status: ProposalState::Pending,
            window_end,
            votes: BTreeMap::new(),
        };
        let mut events = vec![ContextEvent::GovernanceProposalCreated {
            proposal_id,
            proposer_did: DID::from(pending.record.proposer_did.to_string()),
        }];
        let (held, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.orphans)
            .into_iter()
            .partition(|vote| *vote.proposal_id() == proposal_id);
        self.orphans = kept.into();
        for vote in held {
            if pending.status == ProposalState::Pending
                && may_vote(msg.state, &pending.action, vote.voter().as_ref())
            {
                events.push(record_vote(&mut pending, vote));
            }
        }
        self.proposals.insert(proposal_id, pending);
        Ok(IntakeOutcome { events })
    }

    /// Takes in a `GovernanceVote` message payload (`05-contexts.md` §5.9.1,
    /// "Receive path").
    ///
    /// It decodes the message, checks that the envelope sender is
    /// `voter_did`, verifies the sender leaf, `leaf_key_hash` and signature
    /// under the message's `proposal_id` ([`verify_vote_in_group`]), and
    /// checks `expires_epoch` and the executed set. A vote for a proposal the
    /// intake holds then passes check 4 and is recorded; a vote for one it
    /// does not hold is kept as an orphan, at most
    /// [`MAX_GOVERNANCE_ORPHAN_VOTES`], the oldest dropped first, and its
    /// check 4 runs when the proposal arrives.
    ///
    /// # Errors
    ///
    /// The [`IntakeError`] of the first check the message fails; the intake
    /// is then unchanged.
    pub fn accept_vote(
        &mut self,
        payload: &[u8],
        msg: &MessageContext<'_>,
    ) -> Result<IntakeOutcome, IntakeError> {
        let VoteMessage { proposal_id, vote } = VoteMessage::decode(payload)?;
        if vote.voter_did != msg.envelope_sender {
            return Err(IntakeError::SenderMismatch);
        }
        let verified = verify_vote_in_group(
            &vote,
            &proposal_id,
            &self.context_id,
            msg.maps,
            msg.at,
            msg.governance_epoch,
        )?;
        if vote.expires_epoch < msg.governance_epoch {
            return Err(IntakeError::Expired {
                expires_epoch: vote.expires_epoch,
                governance_epoch: msg.governance_epoch,
            });
        }
        if msg.state.executed().contains(&proposal_id) {
            return Err(IntakeError::AlreadyExecuted);
        }
        let Some(pending) = self.proposals.get_mut(&proposal_id) else {
            self.hold_orphan(verified);
            return Ok(IntakeOutcome { events: Vec::new() });
        };
        if pending.status != ProposalState::Pending {
            return Err(IntakeError::ProposalNotPending {
                status: pending.status,
            });
        }
        if !may_vote(msg.state, &pending.action, verified.voter().as_ref()) {
            return Err(IntakeError::VoterLacksVote);
        }
        Ok(IntakeOutcome {
            events: vec![record_vote(pending, verified)],
        })
    }

    /// Keeps `vote` as an orphan: it replaces the voter's earlier orphan for
    /// the same proposal, a `Withdraw` keeps nothing, and the oldest orphan
    /// drops once more than [`MAX_GOVERNANCE_ORPHAN_VOTES`] are held.
    fn hold_orphan(&mut self, vote: VerifiedVote) {
        self.orphans.retain(|held| {
            held.proposal_id() != vote.proposal_id() || held.voter() != vote.voter()
        });
        if vote.choice() == VoteChoice::Withdraw {
            return;
        }
        self.orphans.push_back(vote);
        while self.orphans.len() > MAX_GOVERNANCE_ORPHAN_VOTES {
            self.orphans.pop_front();
        }
    }

    /// Applies one merged Commit: it drops every proposal the Commit's state
    /// holds in its executed set, every proposal whose proposer is no longer
    /// a member, every vote of a member that left, and every orphan whose
    /// `expires_epoch` lies below the new `governance_epoch`. When the Commit
    /// added a member and the party has its own member, it returns every
    /// pending proposal that member made, unchanged, for the runtime to send
    /// again in the new epoch (`05-contexts.md` §5.9.1, "Re-sending a
    /// proposal to an added member").
    pub fn apply_commit(&mut self, applied: &CommitApplied<'_>) -> Vec<ProposalRecord> {
        let state = applied.state;
        self.proposals.retain(|proposal_id, pending| {
            !state.executed().contains(proposal_id)
                && state
                    .members()
                    .contains_key(&pending.record.proposer_did.to_string())
        });
        for pending in self.proposals.values_mut() {
            pending
                .votes
                .retain(|voter, _| state.members().contains_key(voter));
        }
        self.orphans
            .retain(|vote| vote.expires_epoch() >= applied.governance_epoch);
        let Some(own) = applied.own.filter(|_| !applied.added.is_empty()) else {
            return Vec::new();
        };
        self.proposals
            .values()
            .filter(|pending| {
                pending.status == ProposalState::Pending && pending.record.proposer_did == own
            })
            .map(|pending| pending.record.clone())
            .collect()
    }

    /// Marks `Expired` every pending proposal whose local voting window has
    /// ended, and returns one `ProposalTimedOut` event per proposal it
    /// marked. This is the one function that reads the intake's clock.
    pub fn expire_due(&mut self) -> Vec<ContextEvent> {
        let now = self.clock.now_secs();
        let mut events = Vec::new();
        for (proposal_id, pending) in &mut self.proposals {
            if pending.status == ProposalState::Pending
                && pending.window_end.is_some_and(|end| end <= now)
            {
                pending.status = ProposalState::Expired;
                events.push(ContextEvent::ProposalTimedOut {
                    proposal_id: *proposal_id,
                    resolution_summary: "Expired".to_owned(),
                    resulting_epoch: None,
                });
            }
        }
        events
    }

    /// Whether the proposal `proposal_id` is executable against `view`
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "When an action
    /// is executable", "When a carried vote counts", steps 1.3 to 1.5 and
    /// step 2), and if so the record and exactly the approvals the executing
    /// Commit carries.
    ///
    /// A vote counts when it is an `Approve` from a voter in the action's
    /// electorate, its `expires_epoch` is at or after
    /// `view.governance_epoch`, and its `leaf_key_hash` names a current leaf
    /// of the voter in `view.epoch`. The approvals are the first counted
    /// votes in ascending order of the voters' text forms.
    ///
    /// # Errors
    ///
    /// The [`NotExecutable`] reason of the first rule the proposal fails.
    pub fn executable(
        &self,
        proposal_id: &ProposalId,
        view: &ExecutabilityView<'_>,
    ) -> Result<Executable, NotExecutable> {
        let pending = self
            .proposals
            .get(proposal_id)
            .ok_or(NotExecutable::Unknown)?;
        if pending.status != ProposalState::Pending {
            return Err(NotExecutable::NotPending {
                status: pending.status,
            });
        }
        let standing = LeafStanding {
            maps: view.maps,
            epoch: view.epoch,
        };
        let proposer = pending.record.proposer_did.to_string();
        check_execution(
            view.state,
            &Execution {
                proposal_id,
                proposer: &proposer,
                anchor_seq: pending.record.anchor_seq,
                expires_epoch: pending.record.expires_epoch,
                action: &pending.action,
            },
            view.governance_epoch,
            standing,
        )?;
        let requirement = required_approvals(view.state, &pending.action, standing);
        let approvals: Vec<ApprovalRecord> = pending
            .votes
            .iter()
            .filter(|(voter, vote)| counts(view, requirement.electorate, voter, vote))
            .filter_map(|(_, vote)| vote.approval())
            .take(requirement.count)
            .collect();
        if approvals.len() < requirement.count {
            return Err(NotExecutable::InsufficientApprovals {
                have: approvals.len(),
                need: requirement.count,
            });
        }
        Ok(Executable {
            record: pending.record.clone(),
            approvals,
        })
    }
}

/// The checks of a proposal that read the receiver's state, in the order
/// §5.9.1 lists them, returning the decoded action.
fn check_proposal(
    record: &ProposalRecord,
    proposal_id: &ProposalId,
    msg: &MessageContext<'_>,
) -> Result<GovernanceAction, IntakeError> {
    if record.anchor_seq > msg.leaf_count {
        return Err(IntakeError::AnchorAhead {
            anchor_seq: record.anchor_seq,
            leaf_count: msg.leaf_count,
        });
    }
    if record.expires_epoch < msg.governance_epoch {
        return Err(IntakeError::Expired {
            expires_epoch: record.expires_epoch,
            governance_epoch: msg.governance_epoch,
        });
    }
    if msg.state.executed().contains(proposal_id) {
        return Err(IntakeError::AlreadyExecuted);
    }
    let proposer = record.proposer_did.to_string();
    if !msg.state.holds(&proposer, &Capability::GovernancePropose) {
        return Err(IntakeError::ProposerLacksPropose);
    }
    let action = record.action.clone().into_action();
    if matches!(action, GovernanceAction::ResolveConflict { .. }) {
        return Err(IntakeError::ResolveConflictWithdrawn);
    }
    action.check_model(msg.state.model())?;
    if let GovernanceAction::SetEconomicPolicy { policy } = &action {
        check_economic_policy_form(policy)?;
    }
    let standing = LeafStanding {
        maps: msg.maps,
        epoch: msg.at.epoch,
    };
    let after = check_action_limits(msg.state, &action, standing)?;
    check_single_admin(msg.state, &after, &proposer)?;
    Ok(action)
}

/// The executability rules other than the approval count, for the proposal
/// `proposal_id` that `proposer` made of `action` at `anchor_seq`, which
/// expires at `expires_epoch`, against `state` in a Commit sent at
/// `governance_epoch` (spec 07 §7.3.1.1 steps 1.3, 1.5 and 2). The intake runs
/// them when it decides a proposal is executable, and the Commit check when a
/// Commit executes one.
pub(crate) fn check_execution(
    state: &GovernanceState,
    execution: &Execution<'_>,
    governance_epoch: u64,
    standing: LeafStanding<'_>,
) -> Result<(), NotExecutable> {
    let Execution {
        proposal_id,
        proposer,
        anchor_seq,
        expires_epoch,
        action,
    } = *execution;
    if state.executed().contains(proposal_id) {
        return Err(NotExecutable::AlreadyExecuted);
    }
    if expires_epoch < governance_epoch {
        return Err(NotExecutable::ProposalExpired { expires_epoch });
    }
    if !state.holds(proposer, &Capability::GovernancePropose) {
        return Err(NotExecutable::ProposerLacksPropose);
    }
    if matches!(action, GovernanceAction::ResolveConflict { .. }) {
        return Err(NotExecutable::ResolveConflictWithdrawn);
    }
    action.check_model(state.model())?;
    match action {
        GovernanceAction::LockEconomicPolicy => return Err(NotExecutable::LockNotGovernable),
        GovernanceAction::SetEconomicPolicy { policy } => {
            if state.economic_policy().is_some_and(|held| held.locked) {
                return Err(NotExecutable::EconomicPolicyLocked);
            }
            if policy.locked {
                return Err(NotExecutable::ActionSetsLock);
            }
        }
        _ => {}
    }
    if let Some(conflict) = state.conflicts(action, anchor_seq) {
        return Err(NotExecutable::Conflict(conflict));
    }
    let after = check_action_limits(state, action, standing)?;
    check_single_admin(state, &after, proposer)?;
    if matches!(state.model(), GovernanceModelConfig::SingleAdmin { .. })
        && let Some(capability) = act_capabilities(action)
            .iter()
            .find(|capability| !state.holds(proposer, capability))
    {
        return Err(NotExecutable::ProposerLacksCapability {
            capability: capability.clone(),
        });
    }
    let recorded = matches!(
        action,
        GovernanceAction::ModifyCeiling { .. } | GovernanceAction::SetEconomicPolicy { .. }
    );
    if recorded && !state.is_recorded(proposal_id) {
        return Err(NotExecutable::NotRecorded);
    }
    Ok(())
}

/// One proposal as [`check_execution`] reads it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Execution<'a> {
    /// The proposal ID recomputed from the record.
    pub(crate) proposal_id: &'a ProposalId,
    /// The proposer's identifier, in text form.
    pub(crate) proposer: &'a str,
    /// The record's `anchor_seq`.
    pub(crate) anchor_seq: u64,
    /// The record's `expires_epoch`.
    pub(crate) expires_epoch: u64,
    /// The decoded action.
    pub(crate) action: &'a GovernanceAction,
}

/// Whether `vote`, from `voter`, counts toward a requirement whose
/// electorate is `electorate` (spec 07 §7.3.1.1 step 1.4 and "When a carried
/// vote counts").
fn counts(
    view: &ExecutabilityView<'_>,
    electorate: Electorate,
    voter: &str,
    vote: &VerifiedVote,
) -> bool {
    let state = view.state;
    let eligible = match electorate {
        Electorate::Members => state.members().contains_key(voter),
        Electorate::Voters => state.holds(voter, &Capability::GovernanceVote),
        Electorate::Signers => {
            state.holds(voter, &Capability::GovernanceVote)
                && state
                    .signers()
                    .iter()
                    .any(|signer| signer.as_ref() == voter)
        }
    };
    eligible
        && vote.choice() == VoteChoice::Approve
        && vote.expires_epoch() >= view.governance_epoch
        && current_leaf_key_hashes(view.maps, view.epoch, voter).contains(vote.leaf_key_hash())
}

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tests;
