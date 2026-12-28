//! SCP-335: the receiver's check of a Commit's governance block
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1 steps 1.2 to 1.6, 2
//! and 3).
//!
//! Members of the fixtures, by number: 1 `admin`, 2 `voter`, 3 `member`
//! (no `GovernanceVote`), 4 `observer`, 5 `proposer` (`GovernancePropose`
//! and `GovernanceVote`, no act capability). The voters are 1, 2 and 5.
//! Every expected count is worked by hand from spec 07's approvals table.

use scp_crypto::signature_field::ScpSignature;
use scp_event_log::leaf::{Event, MemberLeafInputs};
use scp_event_log::payload::{RoleAssignedPayload, encode_payload};
use sha2::{Digest, Sha256};

use super::*;
use crate::context::governance::executability::LimitError;
use crate::context::governance::intake::fixtures::{
    CTX, EPOCH, EXPIRES, GOV_EPOCH, NOW, TestResult, World, approval, approval_with, did, id,
    intake, intake_at, majority, proposal, proposal_id, proposal_with, single_admin, text,
    threshold, unanimity, vote,
};
use crate::context::governance::wire::{VoteChoice, encode_action};
use crate::context::governance::{
    DeadlockJustification, GovernanceError, GovernanceLimit, GovernanceReconfigAction,
};
use crate::context::tree_key::LeafStatus;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The leaf hash of every fixture receiver's log head.
const LOG_HEAD: [u8; 32] = [0x4C; 32];

const ROSTER: [(u16, &str); 5] = [
    (1, "admin"),
    (2, "voter"),
    (3, "member"),
    (4, "observer"),
    (5, "proposer"),
];

fn change_role(member: u16, role: &str) -> GovernanceAction {
    GovernanceAction::ChangeRole {
        did: did(member),
        new_role: role.to_owned(),
    }
}

fn add_member(member: u16, role: &str) -> GovernanceAction {
    GovernanceAction::AddMember {
        did: did(member),
        role: role.to_owned(),
    }
}

/// A `ModifyCeiling` to the fixture ceiling, with or without
/// `GovernanceVote`.
fn ceiling_change(with_vote: bool) -> GovernanceAction {
    let mut new_ceiling = vec![
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::RoleAssign,
        Capability::GovernancePropose,
        Capability::ContextClose,
    ];
    if with_vote {
        new_ceiling.push(Capability::GovernanceVote);
    }
    GovernanceAction::ModifyCeiling { new_ceiling }
}

const EXTEND: GovernanceAction = GovernanceAction::ExtendTtl {
    additional_secs: 60,
};

/// One leaf before its fields are fixed.
type Spec = (EventType, EventPayload);

fn membership_spec(event_type: EventType, member: u16, role: &str) -> TestResult<Spec> {
    Ok((
        event_type,
        encode_payload(&MembershipChangePayload {
            subject_did: text(member),
            role_name: role.to_owned(),
        })?,
    ))
}

/// The `GovernanceActionExecuted` leaf of `action` under `proposal_id`.
fn executed_spec(action: &GovernanceAction, proposal_id: ProposalId) -> TestResult<Spec> {
    Ok((
        EventType::GovernanceActionExecuted,
        encode_payload(&GovernanceActionExecutedPayload {
            target_did: action.target_did().map_or("", AsRef::as_ref).to_owned(),
            action_type: action.variant_name().to_owned(),
            proposal_id,
            action_bytes: encode_action(action)?.as_bytes().to_vec(),
        })?,
    ))
}

/// The context leaf's leaves for `specs`, naming `actor`, from the
/// receiver's leaf count on, chained from [`LOG_HEAD`].
fn ctx_leaves(world: &World, actor: Actor, specs: Vec<Spec>) -> TestResult<Vec<Event>> {
    let mut prev_hash = LOG_HEAD;
    let mut leaves = Vec::new();
    for (sequence, (event_type, payload)) in (world.next_seq..).zip(specs) {
        let leaf = Event::context_leaf(ContextLeafInputs {
            event_type,
            actor_did: actor,
            timestamp: NOW,
            sequence,
            payload,
            prev_hash,
        })?;
        prev_hash = leaf.leaf_hash();
        leaves.push(leaf);
    }
    Ok(leaves)
}

fn bytes(leaves: &[Event]) -> Vec<Vec<u8>> {
    leaves.iter().map(|leaf| leaf.encode().to_vec()).collect()
}

/// One Commit a receiver checks.
struct Commit {
    body: Option<GovernanceBody>,
    plaintext: Option<Vec<u8>>,
    committer: CommitCommitter,
    adds: Vec<Identifier>,
    removes: Vec<u32>,
    /// The MLS sender of each Remove, by position; a Remove past its end is
    /// carried by value, so its sender is the committer.
    senders: Vec<CommitCommitter>,
    promotion: PromotionPolicy,
    group: CommitGroup,
    leaf_count: Option<u64>,
    reseat: Option<Identifier>,
    committer_update: Option<LeafStatus>,
}

impl Commit {
    /// The context leaf's Commit of `record` with `approvals` and the
    /// leaves `leaves`.
    fn executing(
        record: &ProposalRecord,
        approvals: Vec<ApprovalRecord>,
        leaves: &[Event],
    ) -> TestResult<Self> {
        let signatures = CommitSignatures {
            votes: approvals,
            signatures: Vec::new(),
        };
        let plaintext = (!signatures.is_empty())
            .then(|| signatures.encode_plaintext())
            .transpose()?;
        Ok(Self {
            body: Some(GovernanceBody::Proposal {
                proposal: record.to_block_record(),
                vote_digests: signatures.vote_digests()?,
                leaves: bytes(leaves),
            }),
            plaintext,
            committer: CommitCommitter::ContextLeaf,
            adds: Vec::new(),
            removes: Vec::new(),
            senders: Vec::new(),
            promotion: PromotionPolicy::Promotable,
            group: CommitGroup::Context,
            leaf_count: None,
            reseat: None,
            committer_update: None,
        })
    }

    /// A member's Commit with the empty block.
    fn empty(world: &World, committer: u16) -> TestResult<Self> {
        Ok(Self {
            body: None,
            plaintext: None,
            committer: CommitCommitter::Member {
                leaf_index: world.at(committer)?.leaf_index,
            },
            adds: Vec::new(),
            removes: Vec::new(),
            senders: Vec::new(),
            promotion: PromotionPolicy::Promotable,
            group: CommitGroup::Context,
            leaf_count: None,
            reseat: None,
            committer_update: None,
        })
    }

    fn check(&self, world: &World) -> Result<Authorized, CommitCheckError> {
        let signatures = self
            .plaintext
            .as_deref()
            .map_or(SignaturesField::Empty, SignaturesField::Opened);
        self.check_with(world, signatures)
    }

    fn check_with(
        &self,
        world: &World,
        signatures: SignaturesField<'_>,
    ) -> Result<Authorized, CommitCheckError> {
        let removes: Vec<RemoveProposal> = self
            .removes
            .iter()
            .enumerate()
            .map(|(index, &leaf_index)| RemoveProposal {
                leaf_index,
                sender: self.senders.get(index).copied().unwrap_or(self.committer),
            })
            .collect();
        check_commit(&CommitCheckInput {
            context_id: CTX,
            body: self.body.as_ref(),
            signatures,
            committer: self.committer,
            epoch: EPOCH,
            governance_epoch: GOV_EPOCH,
            maps: &world.maps,
            leaf_count: self.leaf_count.unwrap_or(world.next_seq),
            log_head: LOG_HEAD,
            state: &world.state,
            adds: &self.adds,
            removes: &removes,
            promotion_policy: self.promotion,
            group: self.group,
            reseat: self.reseat,
            committer_update: self.committer_update,
        })
    }
}

/// The executing Commit of `proposer`'s `action`, anchored at the leaf
/// count, approved by `approvers`, carrying `pre` before its
/// `GovernanceActionExecuted` leaf.
fn executing(
    world: &World,
    proposer: u16,
    action: &GovernanceAction,
    approvers: &[u16],
    pre: Vec<Spec>,
) -> TestResult<Commit> {
    let record = proposal(proposer, action, world.next_seq)?;
    executing_record(world, &record, approvers, pre)
}

fn executing_record(
    world: &World,
    record: &ProposalRecord,
    approvers: &[u16],
    mut pre: Vec<Spec>,
) -> TestResult<Commit> {
    let pid = proposal_id(record)?;
    let approvals = approvers
        .iter()
        .map(|&voter| approval(voter, &pid))
        .collect::<TestResult<Vec<_>>>()?;
    pre.push(executed_spec(record.action.action(), pid)?);
    let leaves = ctx_leaves(world, Actor::Identity(record.proposer_did), pre)?;
    Commit::executing(record, approvals, &leaves)
}

fn roster(model: GovernanceModelConfig) -> TestResult<World> {
    World::new(model, false, &ROSTER)
}

/// Asserts the Commit is authorized, that its state equals the one
/// `GovernanceState::from_leaves` folds from the log and its leaves, and
/// appends its leaves.
fn authorize(world: &mut World, commit: &Commit) -> TestResult<Authorized> {
    let authorized = commit.check(world)?;
    world.append(&authorized.leaves)?;
    assert_eq!(
        authorized.state, world.state,
        "the checked state is the folded state"
    );
    Ok(authorized)
}

macro_rules! assert_rejects {
    ($result:expr, $pattern:pat $(if $guard:expr)?) => {{
        let result = $result;
        assert!(
            matches!(result, Err($pattern) $(if $guard)?),
            "unexpected verdict: {result:?}"
        );
    }};
}

// ---------------------------------------------------------------------------
// Criterion 1: a valid body per model, and one rejection per check
// ---------------------------------------------------------------------------

#[test]
fn a_valid_body_is_authorized_under_each_model() -> TestResult {
    let cases: [(GovernanceModelConfig, &[u16]); 4] = [
        (single_admin(1), &[]),
        (threshold(&[1, 2, 5], 2), &[1, 2]),
        (majority(), &[1, 5]),
        (unanimity(), &[1, 2, 5]),
    ];
    for (model, approvers) in cases {
        let mut world = roster(model)?;
        let action = change_role(3, "observer");
        let commit = executing(&world, 1, &action, approvers, Vec::new())?;
        let authorized = authorize(&mut world, &commit)?;
        assert_eq!(authorized.leaves.len(), 1);
        assert_eq!(
            world.state.members().get(&text(3)).map(String::as_str),
            Some("observer")
        );
    }
    Ok(())
}

#[test]
fn an_executed_proposal_id_is_rejected() -> TestResult {
    let mut world = roster(majority())?;
    let action = change_role(3, "observer");
    let record = proposal(1, &action, world.next_seq)?;
    world.execute(&action, proposal_id(&record)?)?;
    let commit = executing_record(&world, &record, &[1, 2], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::AlreadyExecuted)
    );
    Ok(())
}

#[test]
fn an_anchor_above_the_leaf_count_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let mut commit = executing(&world, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    commit.leaf_count = Some(world.next_seq - 1);
    assert_rejects!(commit.check(&world), CommitCheckError::AnchorAhead { .. });
    Ok(())
}

/// A `signatures` field holding one vote record of `choice` by `voter`,
/// with the body digest naming it.
fn single_record(
    voter: u16,
    pid: &ProposalId,
    choice: VoteChoice,
) -> TestResult<(Vec<u8>, [u8; 32])> {
    let message =
        crate::context::governance::wire::VoteMessage::decode(&vote(voter, pid, choice)?)?;
    let record = message.vote.encode()?;
    let digest: [u8; 32] = Sha256::digest(&record).into();
    let mut plaintext = u32::try_from(1)?.to_be_bytes().to_vec();
    plaintext.extend_from_slice(&u32::try_from(record.len())?.to_be_bytes());
    plaintext.extend_from_slice(&record);
    plaintext.extend_from_slice(&0u32.to_be_bytes());
    Ok((plaintext, digest))
}

#[test]
fn a_reject_record_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let action = change_role(3, "observer");
    let record = proposal(1, &action, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let (plaintext, digest) = single_record(2, &pid, VoteChoice::Reject)?;
    let leaves = ctx_leaves(
        &world,
        Actor::Identity(id(1)),
        vec![executed_spec(&action, pid)?],
    )?;
    let mut commit = Commit::executing(&record, Vec::new(), &leaves)?;
    commit.body = Some(GovernanceBody::Proposal {
        proposal: record.to_block_record(),
        vote_digests: vec![digest],
        leaves: bytes(&leaves),
    });
    commit.plaintext = Some(plaintext);
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Wire(GovernanceWireError::VoteNotApprove { .. })
    );
    Ok(())
}

#[test]
fn a_voter_with_two_approvals_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let commit = executing(&world, 1, &change_role(3, "observer"), &[2, 2], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::DuplicateApproval { voter } if voter == id(2)
    );
    Ok(())
}

#[test]
fn a_voter_without_governance_vote_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let commit = executing(&world, 1, &change_role(4, "member"), &[1, 3], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::VoterNotEligible { voter } if voter == id(3)
    );
    Ok(())
}

/// The executing Commit of `record` whose approvals are `approvals`.
fn with_approvals(
    world: &World,
    record: &ProposalRecord,
    approvals: Vec<ApprovalRecord>,
) -> TestResult<Commit> {
    let pid = proposal_id(record)?;
    let leaves = ctx_leaves(
        world,
        Actor::Identity(record.proposer_did),
        vec![executed_spec(record.action.action(), pid)?],
    )?;
    Commit::executing(record, approvals, &leaves)
}

#[test]
fn a_vote_expiring_below_the_governance_epoch_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let record = proposal(1, &change_role(3, "observer"), world.next_seq)?;
    let pid = proposal_id(&record)?;
    let approvals = vec![
        approval(1, &pid)?,
        approval_with(2, &pid, GOV_EPOCH - 1, 2)?,
    ];
    let commit = with_approvals(&world, &record, approvals)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::VoteExpired { voter, .. } if voter == id(2)
    );
    Ok(())
}

#[test]
fn a_block_record_expiring_below_the_governance_epoch_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let action = change_role(3, "observer");
    let record = proposal_with(1, &action, world.next_seq, GOV_EPOCH - 1, 1, 1)?;
    let commit = executing_record(&world, &record, &[1, 2], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::ProposalExpired { .. })
    );
    Ok(())
}

#[test]
fn a_vote_naming_no_leaf_of_the_voter_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let record = proposal(1, &change_role(3, "observer"), world.next_seq)?;
    let pid = proposal_id(&record)?;
    let approvals = vec![approval(1, &pid)?, approval_with(2, &pid, EXPIRES, 900)?];
    let commit = with_approvals(&world, &record, approvals)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::NoSignerLeaf { signer } if signer == id(2)
    );
    Ok(())
}

#[test]
fn a_leaf_key_binding_another_identifier_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let record = proposal(1, &change_role(3, "observer"), world.next_seq)?;
    let pid = proposal_id(&record)?;
    // Voter 2's approval names and is signed by member 5's leaf key.
    let approvals = vec![approval(1, &pid)?, approval_with(2, &pid, EXPIRES, 5)?];
    let commit = with_approvals(&world, &record, approvals)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::LeafBindsAnother { signer } if signer == id(2)
    );
    Ok(())
}

#[test]
fn one_approval_too_few_is_rejected() -> TestResult {
    let world = roster(unanimity())?;
    let commit = executing(&world, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::InsufficientApprovals { have: 2, need: 3 }
    );
    Ok(())
}

#[test]
fn a_signatures_field_that_breaks_step_1_4_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let commit = executing(&world, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    // Absent beside digests.
    assert_rejects!(
        commit.check_with(&world, SignaturesField::Empty),
        CommitCheckError::SignaturesAbsent
    );
    // Does not open.
    assert_rejects!(
        commit.check_with(&world, SignaturesField::Unopened),
        CommitCheckError::SignaturesUnopened
    );
    // Present without digests.
    let unanimous = World::new(single_admin(1), false, &ROSTER)?;
    let lone = executing(&unanimous, 1, &change_role(3, "observer"), &[], Vec::new())?;
    assert_rejects!(
        lone.check_with(
            &unanimous,
            SignaturesField::Opened(&[0, 0, 0, 0, 0, 0, 0, 0])
        ),
        CommitCheckError::SignaturesUnexpected
    );
    // A vote record whose SHA-256 differs from its digest.
    let mut wrong = executing(&world, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    if let Some(GovernanceBody::Proposal { vote_digests, .. }) = &mut wrong.body {
        vote_digests[1][0] ^= 1;
    }
    assert_rejects!(
        wrong.check(&world),
        CommitCheckError::Wire(GovernanceWireError::VoteDigestMismatch { index: 1 })
    );
    Ok(())
}

/// A member-authored leaf of `member` naming the field `field(byte)`.
fn member_leaf(world: &World, member: u16, byte: u8) -> TestResult<(Event, ScpSignature)> {
    let mut bytes = vec![0u8; 4732];
    bytes[..3].copy_from_slice(&[0, 1, byte]);
    let field = ScpSignature::decode(&bytes)?;
    let leaf = Event::member_leaf(
        MemberLeafInputs {
            event_type: EventType::MemberLeft,
            actor: id(member),
            timestamp: NOW,
            sequence: world.next_seq,
            payload: encode_payload(&MembershipChangePayload {
                subject_did: text(3),
                role_name: "member".to_owned(),
            })?,
            prev_hash: LOG_HEAD,
            key_state_head: [0x0B; 32],
        },
        &field,
    )?;
    Ok((leaf, field))
}

#[test]
fn a_signature_whose_sha_256_differs_from_its_digest_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let (leaf, _) = member_leaf(&world, 1, 0x5A)?;
    let (_, other) = member_leaf(&world, 1, 0x5B)?;
    let plaintext = CommitSignatures {
        votes: Vec::new(),
        signatures: vec![other],
    }
    .encode_plaintext()?;
    let mut commit = Commit::empty(&world, 1)?;
    commit.body = Some(GovernanceBody::NoProposal {
        leaves: bytes(&[leaf]),
        reset_requests: Vec::new(),
    });
    commit.removes = vec![world.at(3)?.leaf_index];
    commit.plaintext = Some(plaintext);
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Wire(GovernanceWireError::SignatureDigestMismatch { index: 0 })
    );
    Ok(())
}

/// A member's Commit with no proposal reaches the member-leaf verifier,
/// whose refusal it returns unchanged (PQ-014).
#[test]
fn a_member_authored_leaf_returns_the_verifiers_refusal() -> TestResult {
    let world = roster(majority())?;
    let (leaf, field) = member_leaf(&world, 1, 0x5A)?;
    let mut commit = Commit::empty(&world, 1)?;
    commit.body = Some(GovernanceBody::NoProposal {
        leaves: bytes(&[leaf]),
        reset_requests: Vec::new(),
    });
    let removed = world.at(3)?.leaf_index;
    commit.removes = vec![removed];
    // Member 3's own current leaf sends the Remove of its last leaf, so
    // step 2's `MemberLeft` rule passes and the verifier decides.
    commit.senders = vec![CommitCommitter::Member {
        leaf_index: removed,
    }];
    commit.plaintext = Some(
        CommitSignatures {
            votes: Vec::new(),
            signatures: vec![field],
        }
        .encode_plaintext()?,
    );
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::MemberLeaf {
            index: 0,
            source: TreeKeyError::ActiveSignaturePending
        }
    );
    Ok(())
}

/// A member with no capability removes every leaf of another member: the
/// `MemberLeft` rule refuses it before the member-leaf signature check, so
/// the refusal holds whatever that check accepts.
#[test]
fn a_remove_of_another_members_last_leaf_not_sent_by_it_is_rejected() -> TestResult {
    let world = roster(majority())?;
    assert!(!world.state.holds(&text(4), &Capability::MemberRemove));
    let (leaf, field) = member_leaf(&world, 4, 0x5A)?;
    let mut commit = Commit::empty(&world, 4)?;
    commit.body = Some(GovernanceBody::NoProposal {
        leaves: bytes(&[leaf]),
        reset_requests: Vec::new(),
    });
    let removed = world.at(3)?.leaf_index;
    commit.removes = vec![removed];
    commit.plaintext = Some(
        CommitSignatures {
            votes: Vec::new(),
            signatures: vec![field],
        }
        .encode_plaintext()?,
    );
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::RemoveNotAuthorized { leaf_index } if leaf_index == removed
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 2: the voter and TTL member limits
// ---------------------------------------------------------------------------

fn voters(first: u16, count: u16) -> Vec<(u16, &'static str)> {
    World::many(first, count, "proposer")
}

#[test]
fn ninety_six_approvals_in_a_unanimity_context_of_96_voters_are_authorized() -> TestResult {
    let mut world = World::new(unanimity(), false, &voters(1, 96))?;
    let approvers: Vec<u16> = (1..=96).collect();
    let commit = executing(&world, 1, &change_role(2, "voter"), &approvers, Vec::new())?;
    authorize(&mut world, &commit)?;
    Ok(())
}

/// A world at its voter limit: `Unanimity` with 96 voters or `Majority`
/// with 191, plus member 900 holding `member`.
fn at_voter_limit(model: GovernanceModelConfig) -> TestResult<World> {
    let count = if matches!(model, GovernanceModelConfig::Unanimity { .. }) {
        96
    } else {
        191
    };
    let mut members = voters(1, count);
    members.push((900, "member"));
    World::new(model, false, &members)
}

fn assert_voter_limit(world: &World, record: &ProposalRecord) -> TestResult {
    let action = record.action.action();
    let commit = executing_record(world, record, &[], Vec::new())?;
    let result = commit.check(world);
    assert!(
        matches!(
            &result,
            Err(CommitCheckError::Execution(NotExecutable::Limit(
                LimitError::Governance(GovernanceError::LimitExceeded {
                    limit: GovernanceLimit::UnanimityVoters | GovernanceLimit::MajorityVoters
                })
            )))
        ),
        "{}: {result:?}",
        action.variant_name()
    );
    Ok(())
}

#[test]
fn an_add_member_with_governance_vote_past_the_voter_limit_is_rejected() -> TestResult {
    for model in [unanimity(), majority()] {
        let world = at_voter_limit(model)?;
        assert_voter_limit(
            &world,
            &proposal(1, &add_member(901, "voter"), world.next_seq)?,
        )?;
    }
    Ok(())
}

#[test]
fn a_change_role_giving_governance_vote_past_the_voter_limit_is_rejected() -> TestResult {
    for model in [unanimity(), majority()] {
        let world = at_voter_limit(model)?;
        assert_voter_limit(
            &world,
            &proposal(1, &change_role(900, "voter"), world.next_seq)?,
        )?;
    }
    Ok(())
}

#[test]
fn a_restore_access_giving_governance_vote_past_the_voter_limit_is_rejected() -> TestResult {
    for model in [unanimity(), majority()] {
        let mut world = at_voter_limit(model)?;
        world.execute(&change_role(900, "voter"), [0x61; 32])?;
        world.execute(
            &GovernanceAction::SuspendCapability {
                did: did(900),
                capabilities: vec![Capability::GovernanceVote],
            },
            [0x62; 32],
        )?;
        let restore = GovernanceAction::RestoreAccess {
            did: did(900),
            capabilities: vec![Capability::GovernanceVote],
        };
        assert_voter_limit(&world, &proposal(1, &restore, world.next_seq)?)?;
    }
    Ok(())
}

/// One more than the limit of members hold a voting role under a ceiling
/// without `GovernanceVote`, so no member votes; a `ModifyCeiling` that adds
/// `GovernanceVote` gives it to all of them at once.
#[test]
fn a_modify_ceiling_giving_governance_vote_past_the_voter_limit_is_rejected() -> TestResult {
    for (model, over) in [(unanimity(), 96), (majority(), 191)] {
        let mut members = vec![(1, "admin")];
        members.extend(World::many(2, over, "voter"));
        let mut world = World::new(model, false, &members)?;
        world.execute(&ceiling_change(false), [0x63; 32])?;
        assert!(world.state.voters().is_empty());
        let record = proposal(1, &ceiling_change(true), world.next_seq)?;
        assert_voter_limit(&world, &record)?;
    }
    Ok(())
}

#[test]
fn an_add_member_to_a_ttl_context_of_96_members_is_rejected_under_each_model() -> TestResult {
    for model in [
        single_admin(1),
        threshold(&[1, 2], 2),
        majority(),
        unanimity(),
    ] {
        let name = format!("{model:?}");
        let mut members = vec![(1, "admin"), (2, "voter")];
        members.extend(World::many(3, 94, "member"));
        let world = World::new(model, true, &members)?;
        let commit = executing(&world, 1, &add_member(900, "member"), &[], Vec::new())?;
        let result = commit.check(&world);
        assert!(
            matches!(
                &result,
                Err(CommitCheckError::Execution(NotExecutable::Limit(
                    LimitError::Governance(GovernanceError::LimitExceeded {
                        limit: GovernanceLimit::TtlMembers
                    })
                )))
            ),
            "{name}: {result:?}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 3: the derived leaves
// ---------------------------------------------------------------------------

/// The leaf specs of a `ChangeRole` Commit of 3, with `edit` applied to the
/// `GovernanceActionExecuted` payload.
fn edited_executed(
    world: &World,
    actor: Actor,
    edit: impl FnOnce(&mut GovernanceActionExecutedPayload),
) -> TestResult<(ProposalRecord, Vec<Event>)> {
    let action = change_role(3, "observer");
    let record = proposal(1, &action, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let mut payload = GovernanceActionExecutedPayload {
        target_did: text(3),
        action_type: action.variant_name().to_owned(),
        proposal_id: pid,
        action_bytes: encode_action(&action)?.as_bytes().to_vec(),
    };
    edit(&mut payload);
    let leaves = ctx_leaves(
        world,
        actor,
        vec![(
            EventType::GovernanceActionExecuted,
            encode_payload(&payload)?,
        )],
    )?;
    Ok((record, leaves))
}

fn single_admin_world() -> TestResult<World> {
    roster(single_admin(1))
}

#[test]
fn a_leaf_naming_another_proposal_id_is_rejected() -> TestResult {
    let world = single_admin_world()?;
    let (record, leaves) = edited_executed(&world, Actor::Identity(id(1)), |p| {
        p.proposal_id[0] ^= 1;
    })?;
    let commit = Commit::executing(&record, Vec::new(), &leaves)?;
    assert_rejects!(commit.check(&world), CommitCheckError::ProposalIdMismatch);
    Ok(())
}

#[test]
fn a_leaf_naming_another_target_or_action_type_is_rejected() -> TestResult {
    let world = single_admin_world()?;
    for edit in [
        (|p: &mut GovernanceActionExecutedPayload| p.target_did = text(4))
            as fn(&mut GovernanceActionExecutedPayload),
        |p| p.action_type = "RemoveMember".to_owned(),
    ] {
        let (record, leaves) = edited_executed(&world, Actor::Identity(id(1)), edit)?;
        let commit = Commit::executing(&record, Vec::new(), &leaves)?;
        assert_rejects!(
            commit.check(&world),
            CommitCheckError::Leaf {
                index: 0,
                source: LeafError::Mismatch { .. }
            }
        );
    }
    Ok(())
}

#[test]
fn a_leaf_naming_another_actor_is_rejected() -> TestResult {
    let world = single_admin_world()?;
    let (record, leaves) = edited_executed(&world, Actor::Identity(id(2)), |_| {})?;
    let commit = Commit::executing(&record, Vec::new(), &leaves)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Leaf {
            index: 0,
            source: LeafError::Mismatch { .. }
        }
    );
    Ok(())
}

#[test]
fn a_leaf_the_derivation_does_not_produce_is_rejected() -> TestResult {
    let world = single_admin_world()?;
    let extra = (
        EventType::RoleAssigned,
        encode_payload(&RoleAssignedPayload {
            subject_did: text(3),
            role: "observer".to_owned(),
        })?,
    );
    let commit = executing(&world, 1, &change_role(3, "observer"), &[], vec![extra])?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::LeafCount {
            derived: 1,
            carried: 2
        }
    );
    Ok(())
}

#[test]
fn an_extend_ttl_omitting_its_ttl_extended_leaf_is_rejected() -> TestResult {
    let world = World::new(single_admin(1), true, &ROSTER)?;
    let commit = executing(&world, 1, &EXTEND, &[1, 2, 3, 4, 5], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::LeafCount {
            derived: 2,
            carried: 1
        }
    );
    Ok(())
}

#[test]
fn a_body_with_a_proposal_and_no_or_two_executed_leaves_is_rejected() -> TestResult {
    let world = single_admin_world()?;
    let action = change_role(3, "observer");
    let record = proposal(1, &action, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let joined = membership_spec(EventType::MemberJoined, 900, "member")?;
    let none = ctx_leaves(&world, Actor::Identity(id(1)), vec![joined])?;
    let commit = Commit::executing(&record, Vec::new(), &none)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::ProposalLeaves {
            executed: 0,
            total: 1
        }
    );
    let two = ctx_leaves(
        &world,
        Actor::Identity(id(1)),
        vec![executed_spec(&action, pid)?, executed_spec(&action, pid)?],
    )?;
    let commit = Commit::executing(&record, Vec::new(), &two)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::ProposalLeaves {
            executed: 2,
            total: 2
        }
    );
    Ok(())
}

#[test]
fn action_bytes_other_than_the_signed_ones_are_rejected() -> TestResult {
    let world = single_admin_world()?;
    let signed = proposal(1, &change_role(3, "observer"), world.next_seq)?;
    let other = change_role(3, "voter");
    let mut unsigned = signed;
    unsigned.action = encode_action(&other)?;
    let pid = proposal_id(&unsigned)?;
    let leaves = ctx_leaves(
        &world,
        Actor::Identity(id(1)),
        vec![executed_spec(&other, pid)?],
    )?;
    let commit = Commit::executing(&unsigned, Vec::new(), &leaves)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Signature { signer, .. } if signer == id(1)
    );
    Ok(())
}

#[test]
fn action_bytes_not_in_rfc_8785_form_are_rejected() -> TestResult {
    let world = single_admin_world()?;
    let (record, leaves) = edited_executed(&world, Actor::Identity(id(1)), |p| {
        p.action_bytes.push(b' ');
    })?;
    let commit = Commit::executing(&record, Vec::new(), &leaves)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Wire(
            GovernanceWireError::ActionNotCanonical | GovernanceWireError::ActionUndecodable { .. }
        )
    );
    Ok(())
}

#[test]
fn membership_actions_derive_their_leaves_and_proposals() -> TestResult {
    let mut world = single_admin_world()?;
    // AddMember: one Add of the new member and its MemberJoined leaf.
    let action = add_member(900, "member");
    let joined = membership_spec(EventType::MemberJoined, 900, "member")?;
    let mut commit = executing(&world, 1, &action, &[], vec![joined])?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::ProposalsDiffer(ProposalShape::Adds)
    );
    commit.adds = vec![id(900)];
    authorize(&mut world, &commit)?;
    world.admit_leaf(900)?;
    // RemoveMember: a Remove of each leaf the member holds and its
    // MemberLeft leaf.
    let action = GovernanceAction::RemoveMember {
        did: did(4),
        reason: None,
    };
    let left = membership_spec(EventType::MemberLeft, 4, "observer")?;
    let mut commit = executing(&world, 1, &action, &[], vec![left])?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::ProposalsDiffer(ProposalShape::Removes)
    );
    commit.removes = vec![world.at(4)?.leaf_index];
    authorize(&mut world, &commit)?;
    assert!(!world.state.members().contains_key(&text(4)));
    // ResetMember: a Remove and an Add of the member and MemberReset
    // [X, nil, nil, ""].
    let action = GovernanceAction::ResetMember {
        did: did(3),
        reason: "Corrupted".to_owned(),
    };
    let reset = (
        EventType::MemberReset,
        encode_payload(&MemberResetPayload {
            subject_did: text(3),
            last_known_epoch: None,
            reset_counter: None,
            reason: String::new(),
        })?,
    );
    let mut commit = executing(&world, 1, &action, &[], vec![reset])?;
    commit.removes = vec![world.at(3)?.leaf_index];
    commit.adds = vec![id(3)];
    authorize(&mut world, &commit)?;
    Ok(())
}

#[test]
fn an_extend_ttl_derives_its_ttl_extended_leaf() -> TestResult {
    let mut world = World::new(single_admin(1), true, &ROSTER)?;
    let old = world.state.ttl_deadline().ok_or("ttl")?;
    let record = proposal(1, &EXTEND, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let mut consenting: Vec<String> = (1..=5).map(text).collect();
    consenting.sort();
    let ttl = (
        EventType::TtlExtended,
        encode_payload(&TtlExtendedPayload {
            old_deadline_unix: old,
            new_deadline_unix: old + 60,
            proposal_id: pid,
            consenting_members: consenting,
        })?,
    );
    let commit = executing_record(&world, &record, &[5, 4, 3, 2, 1], vec![ttl])?;
    authorize(&mut world, &commit)?;
    assert_eq!(world.state.ttl_deadline(), Some(old + 60));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 4: conflicts
// ---------------------------------------------------------------------------

#[test]
fn a_change_role_conflicts_with_one_executed_at_or_after_its_anchor() -> TestResult {
    let mut world = single_admin_world()?;
    let anchor = world.next_seq;
    let record = proposal(1, &change_role(3, "voter"), anchor)?;
    let mut earlier = single_admin_world()?;
    earlier.execute(&change_role(3, "observer"), [0x71; 32])?;
    let after = proposal(1, &change_role(3, "voter"), earlier.next_seq)?;
    let commit = executing_record(&earlier, &after, &[], Vec::new())?;
    authorize(&mut earlier, &commit)?;
    world.execute(&change_role(3, "observer"), [0x72; 32])?;
    let commit = executing_record(&world, &record, &[], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::Conflict(_))
    );
    Ok(())
}

#[test]
fn an_action_naming_a_member_that_rejoined_after_its_anchor_conflicts() -> TestResult {
    let mut world = single_admin_world()?;
    let record = proposal(1, &change_role(3, "voter"), world.next_seq)?;
    world.depart(3)?;
    world.admit(3, "member")?;
    let commit = executing_record(&world, &record, &[], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::Conflict(_))
    );
    Ok(())
}

#[test]
fn a_modify_ceiling_conflicts_through_the_ceiling_key() -> TestResult {
    let mut world = single_admin_world()?;
    let record = proposal(1, &ceiling_change(true), world.next_seq)?;
    // Another ceiling change executes at the anchor.
    world.execute(&ceiling_change(true), [0x73; 32])?;
    let commit = executing_record(&world, &record, &[], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::Conflict(_))
    );
    Ok(())
}

#[test]
fn a_restore_access_conflicts_with_a_suspension_after_its_anchor() -> TestResult {
    for suspension in [
        GovernanceAction::SuspendCapability {
            did: did(2),
            capabilities: vec![Capability::GovernanceVote],
        },
        GovernanceAction::SuspendAccess { did: did(2) },
        GovernanceAction::RevokeAccess {
            did: did(2),
            access: AccessScope::Read,
        },
    ] {
        let mut world = single_admin_world()?;
        let restore = GovernanceAction::RestoreAccess {
            did: did(2),
            capabilities: vec![Capability::GovernanceVote],
        };
        let record = proposal(1, &restore, world.next_seq)?;
        world.execute(&suspension, [0x74; 32])?;
        let commit = executing_record(&world, &record, &[], Vec::new())?;
        assert_rejects!(
            commit.check(&world),
            CommitCheckError::Execution(NotExecutable::Conflict(_))
        );
    }
    Ok(())
}

#[test]
fn an_add_member_conflicts_through_the_member_key() -> TestResult {
    let mut world = single_admin_world()?;
    let record = proposal(1, &add_member(900, "member"), world.next_seq)?;
    world.admit(900, "member")?;
    world.depart(900)?;
    let mut commit = executing_record(
        &world,
        &record,
        &[],
        vec![membership_spec(EventType::MemberJoined, 900, "member")?],
    )?;
    commit.adds = vec![id(900)];
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::Conflict(_))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 5: the checked state is the folded state
// ---------------------------------------------------------------------------

#[test]
fn the_state_the_check_builds_equals_the_folded_state() -> TestResult {
    let mut world = World::new(threshold(&[1, 2, 5], 2), true, &ROSTER)?;
    let commit = executing(&world, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    authorize(&mut world, &commit)?;
    let mut add = executing(
        &world,
        1,
        &add_member(900, "voter"),
        &[2, 5],
        vec![membership_spec(EventType::MemberJoined, 900, "voter")?],
    )?;
    add.adds = vec![id(900)];
    authorize(&mut world, &add)?;
    world.admit_leaf(900)?;
    let old = world.state.ttl_deadline().ok_or("ttl")?;
    let record = proposal(1, &EXTEND, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let approvers = [1, 2, 3, 4, 5, 900];
    let mut consenting: Vec<String> = approvers.iter().map(|&n| text(n)).collect();
    consenting.sort();
    let ttl = (
        EventType::TtlExtended,
        encode_payload(&TtlExtendedPayload {
            old_deadline_unix: old,
            new_deadline_unix: old + 60,
            proposal_id: pid,
            consenting_members: consenting,
        })?,
    );
    let commit = executing_record(&world, &record, &approvers, vec![ttl])?;
    authorize(&mut world, &commit)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 7: the model table, the approval cap and the electorates
// ---------------------------------------------------------------------------

fn reconfigure(unavailable: &[u16]) -> GovernanceAction {
    GovernanceAction::ReconfigureGovernance {
        changes: vec![GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 }],
        justification: DeadlockJustification {
            unavailable_dids: unavailable.iter().map(|&n| did(n)).collect(),
            missed_windows: Vec::new(),
            detected_at: NOW,
        },
    }
}

#[test]
fn a_reconfigure_governance_outside_threshold_is_rejected_by_the_model_table() -> TestResult {
    for model in [majority(), unanimity()] {
        let world = roster(model)?;
        let commit = executing(&world, 1, &reconfigure(&[]), &[], Vec::new())?;
        assert_rejects!(
            commit.check(&world),
            CommitCheckError::Execution(NotExecutable::Context(_))
        );
    }
    Ok(())
}

/// Five signers of a 5-of-5 context, `10` to `14`, with `departed` gone from
/// the context.
fn five_of_five(departed: &[u16]) -> TestResult<World> {
    let mut world = World::new(
        threshold(&[10, 11, 12, 13, 14], 5),
        false,
        &World::many(10, 5, "admin"),
    )?;
    for &signer in departed {
        world.depart(signer)?;
    }
    Ok(world)
}

/// Two signers of a 5-of-5 context whose other three hold current leaves
/// list those three as unavailable: the Commit needs the model's 5
/// approvals.
#[test]
fn a_reconfigure_governance_listing_current_signers_as_unavailable_needs_the_threshold()
-> TestResult {
    let world = five_of_five(&[])?;
    let commit = executing(
        &world,
        10,
        &reconfigure(&[12, 13, 14]),
        &[10, 11],
        Vec::new(),
    )?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::InsufficientApprovals { have: 2, need: 5 }
    );
    Ok(())
}

/// With three signers removed from a 5-of-5 context, the remaining two are
/// fewer than `threshold`, and their two approvals execute the fallback.
#[test]
fn a_reconfigure_governance_in_a_detected_deadlock_takes_the_fallback_quorum() -> TestResult {
    let mut world = five_of_five(&[12, 13, 14])?;
    let commit = executing(&world, 10, &reconfigure(&[]), &[10, 11], Vec::new())?;
    authorize(&mut world, &commit)?;
    Ok(())
}

#[test]
fn a_threshold_extend_ttl_needs_every_member() -> TestResult {
    let mut world = World::new(threshold(&[1, 2, 5], 2), true, &ROSTER)?;
    let record = proposal(1, &EXTEND, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let old = world.state.ttl_deadline().ok_or("ttl")?;
    let ttl = |approvers: &[u16]| -> TestResult<Spec> {
        let mut consenting: Vec<String> = approvers.iter().map(|&n| text(n)).collect();
        consenting.sort();
        Ok((
            EventType::TtlExtended,
            encode_payload(&TtlExtendedPayload {
                old_deadline_unix: old,
                new_deadline_unix: old + 60,
                proposal_id: pid,
                consenting_members: consenting,
            })?,
        ))
    };
    let signers = [1, 2, 5];
    let commit = executing_record(&world, &record, &signers, vec![ttl(&signers)?])?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::InsufficientApprovals { have: 3, need: 5 }
    );
    let everyone = [1, 2, 3, 4, 5];
    let commit = executing_record(&world, &record, &everyone, vec![ttl(&everyone)?])?;
    authorize(&mut world, &commit)?;
    Ok(())
}

#[test]
fn a_majority_promote_context_needs_the_members_without_governance_vote() -> TestResult {
    let world = World::new(majority(), true, &ROSTER)?;
    let commit = executing(
        &world,
        1,
        &GovernanceAction::PromoteContext,
        &[1, 2, 5],
        Vec::new(),
    )?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::InsufficientApprovals { have: 3, need: 5 }
    );
    Ok(())
}

/// A `Threshold` approval from a signer whose `GovernanceVote` is
/// suspended. The criterion names a `ModifyCeiling`, whose executing Commit
/// needs a recorded proposal, and the state folds no
/// `GovernanceProposalRecorded` leaf until criterion 12; a `ChangeRole`
/// reads the same electorate.
#[test]
fn a_threshold_approval_from_a_signer_without_governance_vote_is_rejected() -> TestResult {
    let mut world = roster(threshold(&[1, 2, 5], 2))?;
    world.execute(
        &GovernanceAction::SuspendCapability {
            did: did(2),
            capabilities: vec![Capability::GovernanceVote],
        },
        [0x75; 32],
    )?;
    let commit = executing(&world, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::VoterNotEligible { voter } if voter == id(2)
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 8: two receivers, different intakes and clocks, one verdict
// ---------------------------------------------------------------------------

#[test]
fn two_receivers_with_different_votes_and_clocks_reach_one_verdict() -> TestResult {
    let world = roster(majority())?;
    let first = World::new(majority(), false, &ROSTER)?;
    let action = change_role(3, "observer");
    let record = proposal(1, &action, world.next_seq)?;
    let pid = proposal_id(&record)?;
    let (mut early, _) = intake();
    let mut late = intake_at(NOW + 86_400);
    early.accept_proposal(&record.encode()?, &world.msg(1)?)?;
    late.accept_proposal(&record.encode()?, &first.msg(1)?)?;
    early.accept_vote(&vote(2, &pid, VoteChoice::Approve)?, &world.msg(2)?)?;
    late.accept_vote(&vote(5, &pid, VoteChoice::Reject)?, &first.msg(5)?)?;
    let commit = executing_record(&world, &record, &[1, 2], Vec::new())?;
    let a = commit.check(&world)?;
    let b = commit.check(&first)?;
    assert_eq!(a, b);
    let short = executing_record(&world, &record, &[1], Vec::new())?;
    let (a, b) = (short.check(&world), short.check(&first));
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert!(a.is_err());
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 10: an action identifier that is not a 56-byte text form
// ---------------------------------------------------------------------------

#[test]
fn a_57_byte_did_is_rejected_before_any_leaf_is_derived() -> TestResult {
    let world = single_admin_world()?;
    let long = format!("{}a", text(900));
    assert_eq!(long.len(), 57);
    let action = GovernanceAction::AddMember {
        did: scp_did::DID::from(long),
        role: "member".to_owned(),
    };
    let bytes = serde_json::to_vec(&action)?;
    let (record, leaves) = edited_executed(&world, Actor::Identity(id(1)), |p| {
        p.action_bytes = bytes;
    })?;
    let commit = Commit::executing(&record, Vec::new(), &leaves)?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Wire(GovernanceWireError::InvalidActionIdentifier { .. })
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 11: PromoteContext
// ---------------------------------------------------------------------------

#[test]
fn a_promote_context_needs_a_promotable_context_with_a_ttl() -> TestResult {
    let everyone = [1, 2, 3, 4, 5];
    let promote = GovernanceAction::PromoteContext;
    let mut world = World::new(majority(), true, &ROSTER)?;
    let mut commit = executing(&world, 1, &promote, &everyone, Vec::new())?;
    commit.promotion = PromotionPolicy::NoPromotion;
    assert_rejects!(commit.check(&world), CommitCheckError::NoPromotion);
    let no_ttl = roster(majority())?;
    let commit = executing(&no_ttl, 1, &promote, &everyone, Vec::new())?;
    assert_rejects!(
        commit.check(&no_ttl),
        CommitCheckError::Execution(NotExecutable::Limit(LimitError::State(
            GovernanceStateError::NoTtlDeadline { .. }
        )))
    );
    let commit = executing(&world, 1, &promote, &everyone, Vec::new())?;
    authorize(&mut world, &commit)?;
    assert_eq!(world.state.ttl_deadline(), None);
    let again = executing(&world, 5, &promote, &everyone, Vec::new())?;
    assert_rejects!(
        again.check(&world),
        CommitCheckError::Execution(NotExecutable::Limit(LimitError::State(
            GovernanceStateError::NoTtlDeadline { .. }
        )))
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 21: a Commit with an empty block
// ---------------------------------------------------------------------------

#[test]
fn an_empty_block_removing_another_members_only_leaf_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let before = world.state.clone();
    let mut commit = Commit::empty(&world, 1)?;
    commit.removes = vec![world.at(3)?.leaf_index];
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::LeafCount {
            derived: 1,
            carried: 0
        }
    );
    assert_eq!(world.state, before);
    Ok(())
}

#[test]
fn an_empty_block_adding_a_non_member_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let before = world.state.clone();
    let mut commit = Commit::empty(&world, 1)?;
    commit.adds = vec![id(900)];
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::ProposalsDiffer(ProposalShape::Adds)
    );
    assert_eq!(world.state, before);
    Ok(())
}

#[test]
fn an_empty_block_removing_and_re_adding_a_member_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let before = world.state.clone();
    let mut commit = Commit::empty(&world, 1)?;
    commit.removes = vec![world.at(3)?.leaf_index];
    commit.adds = vec![id(3)];
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::LeafCount {
            derived: 1,
            carried: 0
        }
    );
    assert_eq!(world.state, before);
    Ok(())
}

// ---------------------------------------------------------------------------
// Step 2 without a proposal: the Remove and committer rules
// ---------------------------------------------------------------------------

/// The epoch-[`EPOCH`] leaves of member `n`, ascending.
fn leaves_of(world: &World, n: u16) -> Vec<u32> {
    world
        .maps
        .iter()
        .filter(|(epoch, _)| *epoch == EPOCH)
        .flat_map(|(_, map)| map.iter())
        .filter(|(_, entry)| entry.identifier == id(n))
        .map(|(index, _)| index)
        .collect()
}

/// The roster with member 3 holding a second leaf, and that leaf's index.
fn second_leaf_of_three() -> TestResult<(World, u32)> {
    let mut world = roster(majority())?;
    world.admit_leaf(3)?;
    let second = *leaves_of(&world, 3).get(1).ok_or("no second leaf")?;
    Ok((world, second))
}

#[test]
fn a_remove_of_another_members_second_leaf_without_member_remove_is_rejected() -> TestResult {
    let (world, second) = second_leaf_of_three()?;
    let before = world.state.clone();
    let mut commit = Commit::empty(&world, 4)?;
    commit.removes = vec![second];
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::RemoveNotAuthorized { leaf_index } if leaf_index == second
    );
    assert_eq!(world.state, before);
    Ok(())
}

#[test]
fn a_remove_its_own_current_leaf_proposed_is_authorized() -> TestResult {
    let (world, second) = second_leaf_of_three()?;
    let mut commit = Commit::empty(&world, 4)?;
    commit.removes = vec![second];
    commit.senders = vec![CommitCommitter::Member { leaf_index: second }];
    let authorized = commit.check(&world)?;
    assert!(authorized.leaves().is_empty());
    assert_eq!(authorized.state(), &world.state);
    Ok(())
}

#[test]
fn an_own_device_remove_is_authorized() -> TestResult {
    let (world, second) = second_leaf_of_three()?;
    let mut commit = Commit::empty(&world, 3)?;
    commit.removes = vec![second];
    let authorized = commit.check(&world)?;
    assert!(authorized.leaves().is_empty());
    Ok(())
}

#[test]
fn a_remove_by_a_committer_holding_member_remove_is_authorized() -> TestResult {
    let (world, second) = second_leaf_of_three()?;
    assert!(world.state.holds(&text(1), &Capability::MemberRemove));
    let mut commit = Commit::empty(&world, 1)?;
    commit.removes = vec![second];
    let authorized = commit.check(&world)?;
    assert!(authorized.leaves().is_empty());
    Ok(())
}

/// A cut-off committer's Commit whose only change is an `UpdatePath` to a
/// current leaf of its own is authorized and changes no state.
#[test]
fn a_cut_off_committer_replacing_its_own_leaf_by_a_current_one_is_authorized() -> TestResult {
    let mut world = roster(majority())?;
    world.set_status(3, LeafStatus::Stale)?;
    let mut commit = Commit::empty(&world, 3)?;
    commit.committer_update = Some(LeafStatus::Current);
    let authorized = commit.check(&world)?;
    assert!(authorized.leaves().is_empty());
    assert_eq!(authorized.state(), &world.state);
    Ok(())
}

/// The same Commit is refused when the new leaf is not current, or when it
/// also carries a Remove.
#[test]
fn a_cut_off_committers_update_to_a_non_current_leaf_or_with_a_remove_is_rejected() -> TestResult {
    let (mut world, second) = second_leaf_of_three()?;
    world.set_status(3, LeafStatus::Stale)?;
    let committer = world.at(3)?.leaf_index;
    let mut stale = Commit::empty(&world, 3)?;
    stale.committer_update = Some(LeafStatus::Stale);
    assert_rejects!(
        stale.check(&world),
        CommitCheckError::CommitterNotCurrent { leaf_index } if leaf_index == committer
    );
    let mut with_remove = Commit::empty(&world, 3)?;
    with_remove.committer_update = Some(LeafStatus::Current);
    with_remove.removes = vec![second];
    assert_rejects!(
        with_remove.check(&world),
        CommitCheckError::CommitterNotCurrent { leaf_index } if leaf_index == committer
    );
    Ok(())
}

/// A committer whose epoch-E leaf is not current is refused on the
/// own-device, empty-Commit and Remove paths.
#[test]
fn a_committer_whose_leaf_is_not_current_is_rejected() -> TestResult {
    let (mut world, second) = second_leaf_of_three()?;
    world.set_status(3, LeafStatus::Stale)?;
    let committer = world.at(3)?.leaf_index;
    let mut own_device = Commit::empty(&world, 3)?;
    own_device.removes = vec![second];
    assert_rejects!(
        own_device.check(&world),
        CommitCheckError::CommitterNotCurrent { leaf_index } if leaf_index == committer
    );
    assert_rejects!(
        Commit::empty(&world, 3)?.check(&world),
        CommitCheckError::CommitterNotCurrent { leaf_index } if leaf_index == committer
    );
    let (mut world, second) = second_leaf_of_three()?;
    world.set_status(1, LeafStatus::Stale)?;
    let committer = world.at(1)?.leaf_index;
    let mut remove = Commit::empty(&world, 1)?;
    remove.removes = vec![second];
    assert_rejects!(
        remove.check(&world),
        CommitCheckError::CommitterNotCurrent { leaf_index } if leaf_index == committer
    );
    Ok(())
}

#[test]
fn an_empty_block_re_seating_a_requester_is_authorized() -> TestResult {
    let world = roster(majority())?;
    let mut commit = Commit::empty(&world, 1)?;
    commit.removes = vec![world.at(3)?.leaf_index];
    commit.adds = vec![id(3)];
    commit.reseat = Some(id(3));
    let authorized = commit.check(&world)?;
    assert!(authorized.leaves.is_empty());
    assert_eq!(authorized.state, world.state);
    commit.reseat = Some(id(4));
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::ProposalsDiffer(ProposalShape::Removes)
    );
    Ok(())
}

#[test]
fn an_empty_block_with_no_proposals_is_authorized_and_changes_nothing() -> TestResult {
    let world = roster(majority())?;
    let authorized = Commit::empty(&world, 1)?.check(&world)?;
    assert!(authorized.leaves.is_empty());
    assert_eq!(authorized.state, world.state);
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 22: a signer whose leaf is not current at E
// ---------------------------------------------------------------------------

/// Both receivers hold the signer's leaf `Stale`, the standing
/// `KeyPositions::leaf_standing` gives a key a recorded `RootRecovery` cut
/// off (`StaleCause::CutOffByRecovery`).
fn cut_off(signer: u16) -> TestResult<(World, World)> {
    let mut first = roster(majority())?;
    let mut second = roster(majority())?;
    first.set_status(signer, LeafStatus::Stale)?;
    second.set_status(signer, LeafStatus::Stale)?;
    Ok((first, second))
}

#[test]
fn a_proposal_record_whose_signer_leaf_is_not_current_is_rejected() -> TestResult {
    let (first, second) = cut_off(1)?;
    let commit = executing(&first, 1, &change_role(3, "observer"), &[2, 5], Vec::new())?;
    for world in [&first, &second] {
        assert_rejects!(
            commit.check(world),
            CommitCheckError::SignerNotCurrent { signer } if signer == id(1)
        );
    }
    Ok(())
}

#[test]
fn a_vote_whose_signer_leaf_is_not_current_is_rejected() -> TestResult {
    let (first, second) = cut_off(2)?;
    let commit = executing(&first, 1, &change_role(3, "observer"), &[1, 2], Vec::new())?;
    for world in [&first, &second] {
        assert_rejects!(
            commit.check(world),
            CommitCheckError::SignerNotCurrent { signer } if signer == id(2)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Error text
// ---------------------------------------------------------------------------

/// A string a Commit carries reaches an error's text escaped, whether the
/// variant holds it or wraps an error that does.
#[test]
fn error_text_escapes_the_strings_a_commit_carries() {
    let carried = "outlet\n\u{1b}[31mforged";
    for error in [
        CommitCheckError::OutletNotHeld {
            outlet_id: carried.to_owned(),
        },
        CommitCheckError::State(GovernanceStateError::NotAMember(carried.to_owned())),
        CommitCheckError::Execution(NotExecutable::Limit(LimitError::State(
            GovernanceStateError::UnknownRole(carried.to_owned()),
        ))),
    ] {
        let text = error.to_string();
        assert!(!text.contains('\n'), "{text:?}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
    }
}

// ---------------------------------------------------------------------------
// The governance freeze's action and event types fail closed
// ---------------------------------------------------------------------------

fn resolve_conflict() -> GovernanceAction {
    GovernanceAction::ResolveConflict {
        proposal_a: [0x0A; 32],
        proposal_b: [0x0B; 32],
        resolution: crate::context::governance::ConflictResolution::InvalidateBoth,
    }
}

#[test]
fn an_executing_resolve_conflict_is_rejected() -> TestResult {
    let world = roster(majority())?;
    let commit = executing(&world, 1, &resolve_conflict(), &[1, 2, 5], Vec::new())?;
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::Execution(NotExecutable::ResolveConflictWithdrawn)
    );
    Ok(())
}

/// A body carrying one context leaf of `event_type`, with no proposal.
fn assert_freeze_leaf_rejected(event_type: EventType) -> TestResult {
    let world = roster(majority())?;
    let leaves = ctx_leaves(
        &world,
        Actor::Identity(id(1)),
        vec![membership_spec(event_type, 3, "member")?],
    )?;
    let mut commit = Commit::empty(&world, 1)?;
    commit.body = Some(GovernanceBody::NoProposal {
        leaves: bytes(&leaves),
        reset_requests: Vec::new(),
    });
    assert_rejects!(
        commit.check(&world),
        CommitCheckError::FreezeLeaf { index: 0, event_type: found } if found == event_type
    );
    Ok(())
}

#[test]
fn a_governance_conflict_detected_leaf_is_rejected() -> TestResult {
    assert_freeze_leaf_rejected(EventType::GovernanceConflictDetected)
}

#[test]
fn a_governance_conflict_resolved_leaf_is_rejected() -> TestResult {
    assert_freeze_leaf_rejected(EventType::GovernanceConflictResolved)
}

#[test]
fn a_governance_freeze_expired_leaf_is_rejected() -> TestResult {
    assert_freeze_leaf_rejected(EventType::GovernanceFreezeExpired)
}
