//! SCP-332: remote proposal and vote intake, and executability
//! (`05-contexts.md` §5.9.1 "Receive path";
//! `07-trust-validation-and-capabilities.md` §7.3.1.1).
//!
//! Members of the fixtures, by number: 1 `admin`, 2 `voter`, 3 `member`
//! (no `GovernanceVote`), 4 `observer`, 5 `proposer` (`GovernancePropose`
//! and `GovernanceVote`, no act capability). Every expected count below is
//! worked by hand from the tables of spec 07 §7.3.1.1.

use rmpv::Value;

use super::fixtures::{
    EXPIRES, GOV_EPOCH, NOW, TestResult, WINDOW, World, did, id, intake, intake_at, majority,
    proposal, proposal_id, proposal_with, sign_proposal, single_admin, text, threshold, unanimity,
    vote, vote_with,
};
use super::*;
use crate::context::governance::child_params::ChildParams;
use crate::context::governance::executability::SingleAdminRefusal;
use crate::context::governance::state::{EconomicPolicyFormError, governance_state_hash};
use crate::context::governance::wire::GovernanceWireError;
use crate::context::governance::{DeadlockJustification, GovernanceReconfigAction};
use crate::context::params::ContextParams;
use crate::context::tree_key::LeafStatus;
use crate::economy::types::{Amount, CostSchedule, CurrencyCode, EconomicPolicy};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type Snapshot = (BTreeMap<ProposalId, Pending>, VecDeque<VerifiedVote>);

fn snapshot(intake: &GovernanceIntake) -> Snapshot {
    (intake.proposals.clone(), intake.orphans.clone())
}

/// Submits `record` from member `sender`'s leaf, with `sender` as the
/// envelope sender.
fn submit(
    intake: &mut GovernanceIntake,
    world: &World,
    sender: u16,
    record: &ProposalRecord,
) -> TestResult<Result<IntakeOutcome, IntakeError>> {
    Ok(intake.accept_proposal(&record.encode()?, &world.msg(sender)?))
}

/// Submits `record` and expects it accepted, returning its ID.
fn accepted(
    intake: &mut GovernanceIntake,
    world: &World,
    sender: u16,
    record: &ProposalRecord,
) -> TestResult<ProposalId> {
    submit(intake, world, sender, record)??;
    proposal_id(record)
}

/// Casts `voter`'s `choice` on `proposal_id`.
fn cast(
    intake: &mut GovernanceIntake,
    world: &World,
    voter: u16,
    proposal_id: &ProposalId,
    choice: VoteChoice,
) -> TestResult<Result<IntakeOutcome, IntakeError>> {
    Ok(intake.accept_vote(&vote(voter, proposal_id, choice)?, &world.msg(voter)?))
}

/// The approvals and rejections the intake holds for `proposal_id`.
fn tally(intake: &GovernanceIntake, proposal_id: &ProposalId) -> (usize, usize) {
    let count = |choice| {
        intake
            .votes(proposal_id)
            .filter(|vote| vote.choice() == choice)
            .count()
    };
    (count(VoteChoice::Approve), count(VoteChoice::Reject))
}

/// Runs `refuse` and checks that it fails as `expect` says and leaves the
/// intake unchanged.
fn assert_refused(
    intake: &mut GovernanceIntake,
    refuse: impl FnOnce(&mut GovernanceIntake) -> TestResult<Result<IntakeOutcome, IntakeError>>,
    expect: impl FnOnce(&IntakeError) -> bool,
    case: &str,
) -> TestResult {
    let before = snapshot(intake);
    let result = refuse(intake)?;
    assert!(result.as_ref().is_err_and(expect), "{case}: got {result:?}");
    assert!(
        snapshot(intake) == before,
        "{case}: the refusal changed the intake"
    );
    Ok(())
}

fn rotate(n: u16) -> GovernanceAction {
    GovernanceAction::RotateContentKeys {
        reason: Some(format!("rotation {n}")),
    }
}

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

const EXTEND: GovernanceAction = GovernanceAction::ExtendTtl {
    additional_secs: 60,
};

/// The five-member roster: 1 `admin`, 2 `voter`, 3 `member`, 4 `observer`,
/// 5 `proposer`.
const ROSTER: [(u16, &str); 5] = [
    (1, "admin"),
    (2, "voter"),
    (3, "member"),
    (4, "observer"),
    (5, "proposer"),
];

fn majority_world() -> TestResult<World> {
    World::new(majority(), false, &ROSTER)
}

// ---------------------------------------------------------------------------
// Criterion 1: refusals, each with no state change
// ---------------------------------------------------------------------------

/// §5.9.1 check 1: the envelope sender is the record's signer, for a
/// proposal and for a vote.
#[test]
fn intake_rejects_a_record_whose_envelope_sender_is_not_its_signer() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal(1, &rotate(1), 0)?;
    assert_refused(
        &mut intake,
        |intake| Ok(intake.accept_proposal(&record.encode()?, &world.msg_from(1, 2)?)),
        |e| matches!(e, IntakeError::SenderMismatch),
        "proposal",
    )?;
    let pid = accepted(&mut intake, &world, 1, &record)?;
    assert_refused(
        &mut intake,
        |intake| {
            Ok(intake.accept_vote(&vote(2, &pid, VoteChoice::Approve)?, &world.msg_from(2, 1)?))
        },
        |e| matches!(e, IntakeError::SenderMismatch),
        "vote",
    )
}

/// §5.9.1 check 1: the record's signer is the identifier the sender leaf's
/// attestation binds.
#[test]
fn intake_rejects_a_record_whose_signer_is_not_the_leafs() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal(2, &rotate(1), 0)?;
    assert_refused(
        &mut intake,
        |intake| Ok(intake.accept_proposal(&record.encode()?, &world.msg_from(1, 2)?)),
        |e| matches!(e, IntakeError::Leaf(TreeKeyError::SignerMismatch)),
        "proposal",
    )?;
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    assert_refused(
        &mut intake,
        |intake| {
            Ok(intake.accept_vote(&vote(2, &pid, VoteChoice::Approve)?, &world.msg_from(5, 2)?))
        },
        |e| matches!(e, IntakeError::Leaf(TreeKeyError::SignerMismatch)),
        "vote",
    )
}

/// §5.9.1 check 2: `leaf_key_hash` names the sender leaf's key.
#[test]
fn intake_rejects_a_leaf_key_hash_that_does_not_name_the_sender_leaf() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal_with(1, &rotate(1), 0, EXPIRES, 9, 9)?;
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 1, &record),
        |e| matches!(e, IntakeError::Leaf(TreeKeyError::LeafKeyHashMismatch)),
        "proposal",
    )?;
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    assert_refused(
        &mut intake,
        |intake| {
            Ok(intake.accept_vote(
                &vote_with(2, &pid, VoteChoice::Approve, EXPIRES, 9, 9)?,
                &world.msg(2)?,
            ))
        },
        |e| matches!(e, IntakeError::Leaf(TreeKeyError::LeafKeyHashMismatch)),
        "vote",
    )
}

/// §5.9.1 check 2: the signature verifies under the sender leaf's key.
#[test]
fn intake_rejects_a_bad_signature() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal_with(1, &rotate(1), 0, EXPIRES, 1, 9)?;
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 1, &record),
        |e| matches!(e, IntakeError::Leaf(TreeKeyError::LeafSignatureInvalid)),
        "proposal",
    )?;
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    assert_refused(
        &mut intake,
        |intake| {
            Ok(intake.accept_vote(
                &vote_with(2, &pid, VoteChoice::Approve, EXPIRES, 2, 9)?,
                &world.msg(2)?,
            ))
        },
        |e| matches!(e, IntakeError::Leaf(TreeKeyError::LeafSignatureInvalid)),
        "vote",
    )
}

#[test]
fn intake_rejects_a_proposer_without_governance_propose() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 3, &proposal(3, &rotate(1), 0)?),
        |e| matches!(e, IntakeError::ProposerLacksPropose),
        "member",
    )
}

#[test]
fn intake_rejects_a_voter_without_governance_vote() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        1,
        &proposal(1, &change_role(3, "voter"), 0)?,
    )?;
    assert_refused(
        &mut intake,
        |intake| cast(intake, &world, 4, &pid, VoteChoice::Approve),
        |e| matches!(e, IntakeError::VoterLacksVote),
        "observer",
    )
}

/// `anchor_seq` at most the receiver's commit-ordered leaf count, which is
/// 5 after the five joins.
#[test]
fn intake_rejects_an_anchor_above_the_leaf_count() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    assert_eq!(world.next_seq, 5);
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 1, &proposal(1, &rotate(1), 6)?),
        |e| {
            matches!(
                e,
                IntakeError::AnchorAhead {
                    anchor_seq: 6,
                    leaf_count: 5
                }
            )
        },
        "anchor 6",
    )?;
    submit(&mut intake, &world, 1, &proposal(1, &rotate(1), 5)?)??;
    Ok(())
}

/// §5.9.1 check 4: `expires_epoch` at or after the message's
/// `governance_epoch`, for a proposal and for a vote.
#[test]
fn intake_rejects_a_record_expiring_before_the_message_epoch() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let stale = proposal_with(1, &rotate(1), 0, GOV_EPOCH - 1, 1, 1)?;
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 1, &stale),
        |e| matches!(e, IntakeError::Expired { .. }),
        "proposal",
    )?;
    let pid = accepted(
        &mut intake,
        &world,
        1,
        &proposal_with(1, &rotate(1), 0, GOV_EPOCH, 1, 1)?,
    )?;
    assert_refused(
        &mut intake,
        |intake| {
            Ok(intake.accept_vote(
                &vote_with(2, &pid, VoteChoice::Approve, GOV_EPOCH - 1, 2, 2)?,
                &world.msg(2)?,
            ))
        },
        |e| matches!(e, IntakeError::Expired { .. }),
        "vote",
    )?;
    intake.accept_vote(
        &vote_with(2, &pid, VoteChoice::Approve, GOV_EPOCH, 2, 2)?,
        &world.msg(2)?,
    )?;
    Ok(())
}

#[test]
fn intake_rejects_an_executed_proposal_id() -> TestResult {
    let mut world = majority_world()?;
    let record = proposal(1, &rotate(1), 0)?;
    let pid = proposal_id(&record)?;
    world.execute(&rotate(1), pid)?;
    let (mut intake, _) = intake();
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 1, &record),
        |e| matches!(e, IntakeError::AlreadyExecuted),
        "proposal",
    )?;
    assert_refused(
        &mut intake,
        |intake| cast(intake, &world, 2, &pid, VoteChoice::Approve),
        |e| matches!(e, IntakeError::AlreadyExecuted),
        "vote",
    )
}

/// §5.9.1 check 3: an `AddMember` whose `did` is 55 bytes, 57 bytes, or 56
/// bytes that are not an identifier's text form.
#[test]
fn intake_rejects_an_action_did_that_is_not_an_identifier() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let good = text(7);
    let cases = [
        good[..55].to_owned(),
        format!("{good}a"),
        format!("x{}", &good[1..]),
    ];
    let template = proposal(1, &rotate(1), 0)?;
    for bad in cases {
        let action = format!(r#"{{"AddMember":{{"did":"{bad}","role":"member"}}}}"#);
        let items = Value::Array(vec![
            Value::String(text(1).into()),
            Value::Binary(action.into_bytes()),
            Value::Integer(0.into()),
            Value::Integer(EXPIRES.into()),
            Value::Binary(template.leaf_key_hash.to_vec()),
            Value::Binary(template.signature.as_bytes().to_vec()),
        ]);
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &items)?;
        assert_refused(
            &mut intake,
            |intake| Ok(intake.accept_proposal(&bytes, &world.msg(1)?)),
            |e| {
                matches!(
                    e,
                    IntakeError::Wire(GovernanceWireError::InvalidActionIdentifier { .. })
                )
            },
            &bad,
        )?;
    }
    Ok(())
}

/// ADR-031 §6, the model table: `ReconfigureGovernance` outside
/// `Threshold`, and `TransferAdmin` outside `SingleAdmin` (ruling V5).
#[test]
fn intake_rejects_an_action_the_model_forbids() -> TestResult {
    let reconfigure = GovernanceAction::ReconfigureGovernance {
        changes: vec![GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 }],
        justification: DeadlockJustification {
            unavailable_dids: Vec::new(),
            missed_windows: Vec::new(),
            detected_at: NOW,
        },
    };
    let transfer = GovernanceAction::TransferAdmin { new_admin: did(5) };
    let cases = [
        (majority(), &reconfigure, "Majority"),
        (unanimity(), &reconfigure, "Unanimity"),
        (threshold(&[1, 2], 1), &transfer, "Threshold"),
        (majority(), &transfer, "Majority"),
        (unanimity(), &transfer, "Unanimity"),
    ];
    for (model, action, name) in cases {
        let world = World::new(model, false, &ROSTER)?;
        let (mut intake, _) = intake();
        assert_refused(
            &mut intake,
            |intake| submit(intake, &world, 1, &proposal(1, action, 0)?),
            |e| {
                matches!(
                    e,
                    IntakeError::Context(ContextError::GovernanceModelForbidsAction { model, .. })
                        if *model == name
                )
            },
            &format!("{} under {name}", action.variant_name()),
        )?;
    }
    Ok(())
}

/// §5.9.1 check 3: a `SetEconomicPolicy` whose policy has no form under the
/// general rules of §5.12.3.5 (a repeated payment adapter).
#[test]
fn intake_rejects_a_set_economic_policy_without_a_form() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let policy = EconomicPolicy {
        locked: false,
        cost_schedule: CostSchedule {
            currency: CurrencyCode::from_code("USD")?,
            per_message: Some(Amount::new(1)),
            per_outlet_call: None,
            per_join: None,
            per_period: None,
            per_byte_stored: None,
        },
        payment_adapters: vec!["stripe".to_owned(), "stripe".to_owned()],
        pricing_formula: None,
        payee: did(1),
    };
    assert_refused(
        &mut intake,
        |intake| {
            submit(
                intake,
                &world,
                1,
                &proposal(1, &GovernanceAction::SetEconomicPolicy { policy }, 0)?,
            )
        },
        |e| {
            matches!(
                e,
                IntakeError::EconomicPolicyForm(EconomicPolicyFormError::ListOrder { .. })
            )
        },
        "repeated adapter",
    )
}

/// Spec 07 §7.3.1.1 step 2 (rulings V2, V3): under `SingleAdmin` only
/// `admin_did` proposes, and an action whose result leaves `admin_did`
/// without a member holding `GovernancePropose` is refused, one test per
/// action; a `TransferAdmin` to a holder of `GovernancePropose` passes.
#[test]
fn intake_applies_the_single_admin_proposer_rule() -> TestResult {
    let world = World::new(single_admin(1), false, &ROSTER)?;
    let (mut intake, _) = intake();
    assert_refused(
        &mut intake,
        |intake| submit(intake, &world, 5, &proposal(5, &rotate(1), 0)?),
        |e| matches!(e, IntakeError::SingleAdmin(SingleAdminRefusal::NotAdmin)),
        "proposer 5 is not admin_did",
    )?;
    let cases = [
        (
            GovernanceAction::RemoveMember {
                did: did(1),
                reason: None,
            },
            "RemoveMember of admin_did",
        ),
        (change_role(1, "voter"), "ChangeRole of admin_did"),
        (
            GovernanceAction::TransferAdmin { new_admin: did(2) },
            "TransferAdmin to a member without governance:propose",
        ),
    ];
    for (action, case) in cases {
        assert_refused(
            &mut intake,
            |intake| submit(intake, &world, 1, &proposal(1, &action, 0)?),
            |e| {
                matches!(
                    e,
                    IntakeError::SingleAdmin(SingleAdminRefusal::AdminLosesProposer)
                )
            },
            case,
        )?;
    }
    submit(
        &mut intake,
        &world,
        1,
        &proposal(1, &GovernanceAction::TransferAdmin { new_admin: did(5) }, 0)?,
    )??;
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 2: the acceptance record
// ---------------------------------------------------------------------------

/// Executability builds each approval from the accepted vote's
/// `VerifiedVote`, field for field: `Majority` of voters 1, 2 and 5 needs 2,
/// and 1 and 2 approve.
#[test]
fn executability_builds_approvals_from_the_acceptance_records() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    for voter in [1, 2] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    let executable = intake.executable(&pid, &world.view())?;
    let from_records: Vec<ApprovalRecord> = intake
        .votes(&pid)
        .filter_map(VerifiedVote::approval)
        .collect();
    assert_eq!(executable.approvals, from_records);
    for (approval, vote) in executable.approvals.iter().zip(intake.votes(&pid)) {
        assert_eq!(approval.voter_did, *vote.voter_identifier());
        assert_eq!(approval.leaf_key_hash, *vote.leaf_key_hash());
        assert_eq!(approval.expires_epoch, vote.expires_epoch());
        assert_eq!(approval.signature, *vote.signature());
        assert_eq!(vote.governance_epoch(), GOV_EPOCH);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 3: a member that joined after the anchor
// ---------------------------------------------------------------------------

/// `Majority`, voters 1 and 2 at the anchor (5); member 6 joins as `admin`
/// at sequence 5, making 3 voters, so floor(3 / 2) + 1 = 2 approvals.
#[test]
fn a_member_joined_after_the_anchor_with_governance_vote_counts() -> TestResult {
    let mut world = World::new(
        majority(),
        false,
        &[(1, "admin"), (2, "voter"), (3, "member")],
    )?;
    let record = proposal(1, &change_role(3, "observer"), world.next_seq)?;
    let (mut intake, _) = intake();
    let pid = accepted(&mut intake, &world, 1, &record)?;
    world.admit(6, "admin")?;
    cast(&mut intake, &world, 6, &pid, VoteChoice::Approve)??;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::InsufficientApprovals { have: 1, need: 2 })
    ));
    cast(&mut intake, &world, 1, &pid, VoteChoice::Approve)??;
    let executable = intake.executable(&pid, &world.view())?;
    assert_eq!(executable.approvals.len(), 2);
    assert!(executable.approvals.iter().any(|a| a.voter_did == id(6)));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 4: replacement, withdrawal, and a Reject that ends a TTL action
// ---------------------------------------------------------------------------

#[test]
fn a_second_vote_replaces_the_first_and_withdraw_removes_it() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    for (choice, expected) in [
        (VoteChoice::Approve, (1, 0)),
        (VoteChoice::Reject, (0, 1)),
        (VoteChoice::Approve, (1, 0)),
        (VoteChoice::Withdraw, (0, 0)),
    ] {
        cast(&mut intake, &world, 2, &pid, choice)??;
        assert_eq!(tally(&intake, &pid), expected, "after {choice}");
    }
    Ok(())
}

/// `05-contexts.md` §5.10.1 step 6: a `Reject` on an `ExtendTtl` or a
/// `PromoteContext` ends the proposal, and a later vote from that member is refused.
#[test]
fn a_reject_on_an_every_member_action_ends_the_proposal() -> TestResult {
    let world = World::new(majority(), true, &ROSTER)?;
    for action in [&EXTEND, &GovernanceAction::PromoteContext] {
        let (mut intake, _) = intake();
        let pid = accepted(&mut intake, &world, 1, &proposal(1, action, 0)?)?;
        cast(&mut intake, &world, 3, &pid, VoteChoice::Reject)??;
        assert_eq!(intake.status(&pid), Some(ProposalState::Rejected));
        assert_refused(
            &mut intake,
            |intake| cast(intake, &world, 3, &pid, VoteChoice::Approve),
            |e| {
                matches!(
                    e,
                    IntakeError::ProposalNotPending {
                        status: ProposalState::Rejected
                    }
                )
            },
            action.variant_name(),
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 5: orphan votes
// ---------------------------------------------------------------------------

#[test]
fn an_orphan_vote_counts_once_its_proposal_arrives() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal(1, &rotate(1), 0)?;
    let pid = proposal_id(&record)?;
    let held = cast(&mut intake, &world, 2, &pid, VoteChoice::Approve)??;
    assert_eq!(
        held.events,
        [] as [crate::context::membership::ContextEvent; 0]
    );
    assert_eq!(intake.orphans().count(), 1);
    let outcome = submit(&mut intake, &world, 1, &record)??;
    assert_eq!(outcome.events.len(), 2);
    assert!(matches!(
        &outcome.events[1],
        ContextEvent::GovernanceVoteCast { voter_did, vote: VoteChoice::Approve, .. }
            if *voter_did == did(2)
    ));
    assert_eq!(tally(&intake, &pid), (1, 0));
    assert_eq!(intake.orphans().count(), 0);
    Ok(())
}

/// 257 orphans for 257 proposals: the first drops; the second still counts.
#[test]
fn the_257th_orphan_vote_drops_the_oldest() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let records = (0..257)
        .map(|n| proposal(1, &rotate(n), 0))
        .collect::<TestResult<Vec<_>>>()?;
    for record in &records {
        cast(
            &mut intake,
            &world,
            2,
            &proposal_id(record)?,
            VoteChoice::Approve,
        )??;
    }
    assert_eq!(intake.orphans().count(), MAX_GOVERNANCE_ORPHAN_VOTES);
    let first = accepted(&mut intake, &world, 1, &records[0])?;
    assert_eq!(tally(&intake, &first), (0, 0));
    let second = accepted(&mut intake, &world, 1, &records[1])?;
    assert_eq!(tally(&intake, &second), (1, 0));
    Ok(())
}

/// An orphan with `expires_epoch` 6 survives a Commit into governance epoch
/// 6 and drops at 7; its proposal then counts nothing.
#[test]
fn an_orphan_vote_is_dropped_once_governance_epoch_passes_its_expiry() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal(1, &rotate(1), 0)?;
    let pid = proposal_id(&record)?;
    intake.accept_vote(
        &vote_with(2, &pid, VoteChoice::Approve, 6, 2, 2)?,
        &world.msg(2)?,
    )?;
    let commit = |governance_epoch| CommitApplied {
        state: &world.state,
        governance_epoch,
        added: &[],
        own: None,
    };
    intake.apply_commit(&commit(6));
    assert_eq!(intake.orphans().count(), 1);
    intake.apply_commit(&commit(7));
    assert_eq!(intake.orphans().count(), 0);
    accepted(&mut intake, &world, 1, &record)?;
    assert_eq!(tally(&intake, &pid), (0, 0));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 6: the executability table
// ---------------------------------------------------------------------------

/// Takes `action` in from `proposer`, then checks it becomes executable at
/// exactly `need` approvals from `approvers` (which holds exactly `need`
/// members). The first approver in text order first casts an approval that
/// expired before the view's `governance_epoch`, which would otherwise
/// sort first, and casts its fresh approval last; `extra` members also
/// approve, and their approvals must not count.
fn assert_executable_at(
    world: &World,
    proposer: u16,
    action: &GovernanceAction,
    approvers: &[u16],
    extra: &[u16],
    need: usize,
    case: &str,
) -> TestResult {
    assert_eq!(approvers.len(), need, "{case}: one approver per approval");
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        world,
        proposer,
        &proposal(proposer, action, 0)?,
    )?;
    let mut ordered = approvers.to_vec();
    ordered.sort_by_key(|&n| text(n));
    if let Some(&first) = ordered.first() {
        let mut stale = world.msg(first)?;
        stale.governance_epoch = GOV_EPOCH - 1;
        intake.accept_vote(
            &vote_with(
                first,
                &pid,
                VoteChoice::Approve,
                GOV_EPOCH - 1,
                first,
                first,
            )?,
            &stale,
        )?;
        ordered.rotate_left(1);
    }
    for &member in extra {
        cast(&mut intake, world, member, &pid, VoteChoice::Approve)??;
    }
    for (have, &member) in ordered.iter().enumerate() {
        let result = intake.executable(&pid, &world.view());
        assert!(
            matches!(result, Err(NotExecutable::InsufficientApprovals { have: h, need: n }) if h == have && n == need),
            "{case}: {have} approvals: {result:?}"
        );
        cast(&mut intake, world, member, &pid, VoteChoice::Approve)??;
    }
    let executable = intake.executable(&pid, &world.view())?;
    assert_eq!(executable.approvals.len(), need, "{case}");
    assert!(
        executable
            .approvals
            .iter()
            .all(|approval| approval.expires_epoch >= GOV_EPOCH),
        "{case}: an expired approval was returned"
    );
    let mut voters: Vec<String> = executable
        .approvals
        .iter()
        .map(|approval| approval.voter_did.to_string())
        .collect();
    let sorted = {
        let mut sorted = voters.clone();
        sorted.sort();
        sorted
    };
    assert_eq!(voters, sorted, "{case}: approvals in ascending text order");
    voters.sort();
    let mut expected: Vec<String> = approvers.iter().map(|&n| text(n)).collect();
    expected.sort();
    assert_eq!(voters, expected, "{case}");
    Ok(())
}

#[test]
fn executability_table_per_model() -> TestResult {
    let single = World::new(single_admin(1), false, &ROSTER)?;
    assert_executable_at(
        &single,
        1,
        &add_member(50, "member"),
        &[],
        &[2],
        0,
        "SingleAdmin",
    )?;

    // 2-of-3 signers 1, 2 and 5; member 6, an admin outside the signers,
    // approves and does not count.
    let mut members = ROSTER.to_vec();
    members.push((6, "admin"));
    let two_of_three = World::new(threshold(&[1, 2, 5], 2), false, &members)?;
    assert_executable_at(
        &two_of_three,
        1,
        &rotate(1),
        &[1, 2],
        &[6],
        2,
        "Threshold 2-of-3",
    )?;

    let five = World::new(majority(), false, &World::many(10, 5, "proposer"))?;
    assert_executable_at(
        &five,
        10,
        &rotate(1),
        &[10, 11, 12],
        &[],
        3,
        "Majority of 5",
    )?;
    let four = World::new(majority(), false, &World::many(10, 4, "admin"))?;
    assert_executable_at(
        &four,
        10,
        &rotate(1),
        &[10, 11, 12],
        &[],
        3,
        "Majority of 4",
    )?;
    let all = World::new(unanimity(), false, &World::many(10, 4, "admin"))?;
    assert_executable_at(
        &all,
        10,
        &rotate(1),
        &[10, 11, 12, 13],
        &[],
        4,
        "Unanimity of 4",
    )
}

/// `ExtendTtl` and `PromoteContext` need every one of the 5 members under
/// every model, 3 and 4 without `GovernanceVote` and, under `Threshold`
/// with signers 1 and 2, 3 to 5 outside the signers.
#[test]
fn executability_table_every_member_actions() -> TestResult {
    for model in [
        single_admin(1),
        threshold(&[1, 2], 2),
        majority(),
        unanimity(),
    ] {
        let name = model.model_name();
        let world = World::new(model, true, &ROSTER)?;
        for action in [&EXTEND, &GovernanceAction::PromoteContext] {
            assert_executable_at(
                &world,
                1,
                action,
                &[1, 2, 3, 4, 5],
                &[],
                5,
                &format!("{} under {name}", action.variant_name()),
            )?;
        }
    }
    Ok(())
}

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

/// The fallback applies only in a deadlock the receiver's state shows: with
/// every signer holding a current leaf, a `ReconfigureGovernance` needs the
/// model's 5 approvals; with three signers gone, active 2 needs 2.
#[test]
fn executability_table_deadlock_fallback() -> TestResult {
    assert_executable_at(
        &five_of_five(&[])?,
        10,
        &reconfigure(&[]),
        &[10, 11, 12, 13, 14],
        &[],
        5,
        "no deadlock",
    )?;
    assert_executable_at(
        &five_of_five(&[12, 13, 14])?,
        10,
        &reconfigure(&[]),
        &[10, 11],
        &[],
        2,
        "active 2",
    )
}

/// The fallback's minimum of 2: one active signer of five approves, and the
/// action needs 2.
#[test]
fn the_deadlock_fallback_needs_at_least_two_approvals() -> TestResult {
    let world = five_of_five(&[11, 12, 13, 14])?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        10,
        &proposal(10, &reconfigure(&[]), 0)?,
    )?;
    cast(&mut intake, &world, 10, &pid, VoteChoice::Approve)??;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::InsufficientApprovals { have: 1, need: 2 })
    ));
    Ok(())
}

/// Two signers of a 5-of-5 context whose other three hold current leaves
/// list those three as unavailable: the list narrows no count, so the two
/// approvals fall three short.
#[test]
fn unavailable_dids_do_not_lower_the_quorum() -> TestResult {
    let world = five_of_five(&[])?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        10,
        &proposal(10, &reconfigure(&[12, 13, 14]), 0)?,
    )?;
    for voter in [10, 11] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::InsufficientApprovals { have: 2, need: 5 })
    ));
    Ok(())
}

/// A signer that is a member but whose leaf is not current is not active:
/// in a 3-of-3 context with one signer's leaf stale, two signers execute.
#[test]
fn a_signer_without_a_current_leaf_is_not_active() -> TestResult {
    let mut world = World::new(
        threshold(&[10, 11, 12], 3),
        false,
        &World::many(10, 3, "admin"),
    )?;
    world.set_status(12, LeafStatus::Stale)?;
    assert_executable_at(
        &world,
        10,
        &reconfigure(&[]),
        &[10, 11],
        &[],
        2,
        "active 2 of 3",
    )
}

#[test]
fn a_departed_proposers_proposal_is_not_executable() -> TestResult {
    let mut world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(&mut intake, &world, 5, &proposal(5, &rotate(1), 0)?)?;
    for voter in [1, 2, 5] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    world.depart(5)?;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::ProposerLacksPropose)
    ));
    Ok(())
}

/// `05-contexts.md` §5.9 invariant 5: a `ModifyCeiling` or
/// `SetEconomicPolicy` no earlier Commit recorded is not executable.
#[test]
fn a_modify_ceiling_is_not_executable_until_recorded() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let action = GovernanceAction::ModifyCeiling {
        new_ceiling: vec![Capability::MessagesRead, Capability::GovernanceVote],
    };
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &action, 0)?)?;
    for voter in [1, 2, 5] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    assert!(!world.state.is_recorded(&pid));
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::NotRecorded)
    ));
    Ok(())
}

/// Spec 07 §7.3.1.1 "Conflicts" rule 1: a `ChangeRole` of 3 anchored at 5,
/// after another `ChangeRole` of 3 executed at sequence 5.
#[test]
fn a_conflicting_action_is_not_executable() -> TestResult {
    let mut world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        1,
        &proposal(1, &change_role(3, "voter"), 5)?,
    )?;
    for voter in [1, 2, 5] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    world.execute(&change_role(3, "observer"), [0x77; 32])?;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::Conflict(_))
    ));
    Ok(())
}

/// Spec 07 "When a carried vote counts": a vote whose `leaf_key_hash` no
/// longer names a current leaf of its voter (its leaf key replaced) does not
/// count.
#[test]
fn a_vote_naming_a_replaced_leaf_key_does_not_count() -> TestResult {
    let mut world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    for voter in [1, 2] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    assert!(intake.executable(&pid, &world.view()).is_ok());
    world.rebuild_maps(&[(2, 99)])?;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::InsufficientApprovals { have: 1, need: 2 })
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 7: the local voting window
// ---------------------------------------------------------------------------

/// `Majority` of 4 needs 3: with 2 approvals, and with 2 approvals and 2
/// rejections, the proposal is `Expired` once its window ends.
#[test]
fn majority_at_half_is_not_executable_after_the_window() -> TestResult {
    for rejections in [false, true] {
        let world = World::new(majority(), false, &World::many(10, 4, "proposer"))?;
        let (mut intake, clock) = intake();
        let pid = accepted(&mut intake, &world, 10, &proposal(10, &rotate(1), 0)?)?;
        for voter in [10, 11] {
            cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
        }
        if rejections {
            for voter in [12, 13] {
                cast(&mut intake, &world, voter, &pid, VoteChoice::Reject)??;
            }
        }
        clock.advance(WINDOW);
        let events = intake.expire_due();
        assert_eq!(events.len(), 1);
        assert!(matches!(
            intake.executable(&pid, &world.view()),
            Err(NotExecutable::NotPending {
                status: ProposalState::Expired
            })
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 9: no intake or executability check reads a clock
// ---------------------------------------------------------------------------

/// One message sequence on three intakes whose clocks read now, a year
/// ahead and a year behind gives equal outcomes, errors and
/// executability results.
#[test]
fn intake_ignores_the_clock() -> TestResult {
    const YEAR: u64 = 31_536_000;
    let world = majority_world()?;
    let record = proposal(1, &rotate(1), 0)?;
    let pid = proposal_id(&record)?;
    // Each message as (is a proposal, payload, sender leaf, envelope
    // sender), signed once, because a composite signature is randomized.
    let mut messages = vec![
        (true, record.encode()?, 1, 2),
        (true, record.encode()?, 2, 1),
        (true, proposal(3, &rotate(2), 0)?.encode()?, 3, 3),
        (true, proposal(1, &rotate(3), 99)?.encode()?, 1, 1),
        (false, vote(2, &pid, VoteChoice::Approve)?, 2, 2),
        (true, record.encode()?, 1, 1),
        (false, vote(4, &pid, VoteChoice::Approve)?, 4, 4),
    ];
    for voter in [1, 5] {
        messages.push((false, vote(voter, &pid, VoteChoice::Approve)?, voter, voter));
    }
    let run = |mut intake: GovernanceIntake| -> TestResult<Vec<String>> {
        let mut out = Vec::new();
        for (is_proposal, payload, leaf, envelope) in &messages {
            let msg = world.msg_from(*leaf, *envelope)?;
            let result = if *is_proposal {
                intake.accept_proposal(payload, &msg)
            } else {
                intake.accept_vote(payload, &msg)
            };
            out.push(format!("{result:?}"));
        }
        out.push(format!("{:?}", intake.executable(&pid, &world.view())));
        Ok(out)
    };
    let now = run(intake_at(NOW))?;
    assert!(
        now.last().is_some_and(|last| last.starts_with("Ok(")),
        "{now:?}"
    );
    assert_eq!(run(intake_at(NOW + YEAR))?, now);
    assert_eq!(run(intake_at(NOW - YEAR))?, now);
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 10: local events, and no state change
// ---------------------------------------------------------------------------

#[test]
fn accepting_records_a_context_event_and_appends_no_leaf() -> TestResult {
    let world = majority_world()?;
    let before = governance_state_hash(&world.state);
    let (mut intake, _) = intake();
    let record = proposal(1, &rotate(1), 0)?;
    let pid = proposal_id(&record)?;
    let created = submit(&mut intake, &world, 1, &record)??;
    assert_eq!(
        created.events,
        vec![ContextEvent::GovernanceProposalCreated {
            proposal_id: pid,
            proposer_did: did(1),
        }]
    );
    let cast_event = cast(&mut intake, &world, 2, &pid, VoteChoice::Approve)??;
    assert_eq!(
        cast_event.events,
        vec![ContextEvent::GovernanceVoteCast {
            proposal_id: pid,
            voter_did: did(2),
            vote: VoteChoice::Approve,
        }]
    );
    let withdrawn = cast(&mut intake, &world, 2, &pid, VoteChoice::Withdraw)??;
    assert_eq!(
        withdrawn.events,
        vec![ContextEvent::GovernanceVoteWithdrawn {
            proposal_id: pid,
            voter_did: did(2),
        }]
    );
    assert_eq!(governance_state_hash(&world.state), before);
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 11: votes from members without GovernanceVote
// ---------------------------------------------------------------------------

#[test]
fn a_non_voter_approves_extend_ttl_and_promote_context() -> TestResult {
    let world = World::new(majority(), true, &ROSTER)?;
    for action in [&EXTEND, &GovernanceAction::PromoteContext] {
        let (mut intake, _) = intake();
        let pid = accepted(&mut intake, &world, 1, &proposal(1, action, 0)?)?;
        cast(&mut intake, &world, 3, &pid, VoteChoice::Approve)??;
        cast(&mut intake, &world, 4, &pid, VoteChoice::Approve)??;
        assert_eq!(tally(&intake, &pid), (2, 0), "{}", action.variant_name());
    }
    Ok(())
}

#[test]
fn a_non_voters_vote_on_change_role_is_rejected() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        1,
        &proposal(1, &change_role(2, "admin"), 0)?,
    )?;
    assert_refused(
        &mut intake,
        |intake| cast(intake, &world, 3, &pid, VoteChoice::Approve),
        |e| matches!(e, IntakeError::VoterLacksVote),
        "member 3",
    )
}

#[test]
fn a_non_voters_orphan_vote_is_rejected_when_a_change_role_arrives() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let record = proposal(1, &change_role(2, "admin"), 0)?;
    let pid = proposal_id(&record)?;
    cast(&mut intake, &world, 3, &pid, VoteChoice::Approve)??;
    assert_eq!(intake.orphans().count(), 1);
    let outcome = submit(&mut intake, &world, 1, &record)??;
    assert_eq!(outcome.events.len(), 1);
    assert_eq!(tally(&intake, &pid), (0, 0));
    assert_eq!(intake.orphans().count(), 0);
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 12: re-sending to an added member
// ---------------------------------------------------------------------------

#[test]
fn pending_proposals_are_resent_after_an_add_in_every_model() -> TestResult {
    let cases = [
        (single_admin(1), true, EXTEND.clone()),
        (
            threshold(&[1, 2], 2),
            true,
            GovernanceAction::PromoteContext,
        ),
        (unanimity(), false, change_role(3, "observer")),
        (
            majority(),
            false,
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::MessagesRead, Capability::GovernanceVote],
            },
        ),
    ];
    for (model, ttl, action) in cases {
        let name = model.model_name();
        let mut world = World::new(model, ttl, &ROSTER)?;
        let (mut intake, _) = intake();
        let record = proposal(1, &action, 0)?;
        let pid = accepted(&mut intake, &world, 1, &record)?;
        cast(&mut intake, &world, 2, &pid, VoteChoice::Approve)??;
        world.admit(6, "voter")?;
        let resent = intake.apply_commit(&CommitApplied {
            state: &world.state,
            governance_epoch: GOV_EPOCH,
            added: &[id(6)],
            own: Some(id(1)),
        });
        assert_eq!(resent.len(), 1, "{name}");
        assert_eq!(resent[0].anchor_seq, record.anchor_seq, "{name}");
        assert_eq!(resent[0].action, record.action, "{name}");
        assert_eq!(proposal_id(&resent[0])?, pid, "{name}");
        assert_eq!(
            tally(&intake, &pid),
            (1, 0),
            "{name}: the vote still counts"
        );
    }
    Ok(())
}

#[test]
fn no_resend_after_a_commit_without_an_add() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    accepted(&mut intake, &world, 1, &proposal(1, &rotate(1), 0)?)?;
    let resent = intake.apply_commit(&CommitApplied {
        state: &world.state,
        governance_epoch: GOV_EPOCH,
        added: &[],
        own: Some(id(1)),
    });
    assert_eq!(
        resent,
        [] as [crate::context::governance::wire::ProposalRecord; 0]
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 13: SingleAdmin executability
// ---------------------------------------------------------------------------

/// Inserts `record` as pending, bypassing intake, so an executability rule
/// that intake also applies can be checked on its own.
fn insert_pending(intake: &mut GovernanceIntake, record: ProposalRecord) -> TestResult<ProposalId> {
    let pid = proposal_id(&record)?;
    let action = record.action.clone().into_action();
    intake.proposals.insert(
        pid,
        Pending {
            record,
            action,
            status: ProposalState::Pending,
            window_end: None,
            votes: BTreeMap::new(),
        },
    );
    Ok(pid)
}

#[test]
fn single_admin_executes_with_no_approval_when_the_proposer_holds_the_capability() -> TestResult {
    let world = World::new(single_admin(1), false, &ROSTER)?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        1,
        &proposal(1, &add_member(50, "member"), 0)?,
    )?;
    let executable = intake.executable(&pid, &world.view())?;
    assert_eq!(
        executable.approvals,
        [] as [crate::context::governance::wire::ApprovalRecord; 0]
    );
    Ok(())
}

/// The admin 5 (`proposer`, no `member:invite`) proposes an `AddMember`:
/// intake accepts it and executability refuses it, whatever commits it; the
/// view has no committer to vary.
#[test]
fn single_admin_proposal_without_the_capability_is_not_executable() -> TestResult {
    let world = World::new(single_admin(5), false, &ROSTER)?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        5,
        &proposal(5, &add_member(50, "member"), 0)?,
    )?;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::ProposerLacksCapability {
            capability: Capability::MemberInvite
        })
    ));
    Ok(())
}

/// A proposal accepted from the admin is not executable once a
/// `TransferAdmin` made another member the admin.
#[test]
fn single_admin_proposal_from_a_former_admin_is_not_executable() -> TestResult {
    let mut world = World::new(single_admin(1), false, &ROSTER)?;
    let (mut intake, _) = intake();
    let pid = accepted(
        &mut intake,
        &world,
        1,
        &proposal(1, &add_member(50, "member"), 0)?,
    )?;
    world.execute(
        &GovernanceAction::TransferAdmin { new_admin: did(5) },
        [0x66; 32],
    )?;
    assert!(matches!(
        intake.executable(&pid, &world.view()),
        Err(NotExecutable::SingleAdmin(SingleAdminRefusal::NotAdmin))
    ));
    Ok(())
}

/// Executability applies the rule that keeps `admin_did` a proposer, one
/// test per action of criterion 1. Each is anchored after every join, so no
/// target counts as rejoined (spec 07 §7.3.1.1 "Conflicts").
#[test]
fn single_admin_action_leaving_no_proposer_is_not_executable() -> TestResult {
    let world = World::new(single_admin(1), false, &ROSTER)?;
    let (mut intake, _) = intake();
    for action in [
        GovernanceAction::RemoveMember {
            did: did(1),
            reason: None,
        },
        change_role(1, "voter"),
        GovernanceAction::TransferAdmin { new_admin: did(2) },
    ] {
        let pid = insert_pending(&mut intake, proposal(1, &action, world.next_seq)?)?;
        assert!(
            matches!(
                intake.executable(&pid, &world.view()),
                Err(NotExecutable::SingleAdmin(
                    SingleAdminRefusal::AdminLosesProposer
                ))
            ),
            "{}",
            action.variant_name()
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Criterion 14: CreateChildContext records
// ---------------------------------------------------------------------------

fn child_params() -> TestResult<ChildParams> {
    Ok(ChildParams::for_test_of(&ContextParams::for_test())?)
}

/// A `CreateChildContext` record by member 1 whose action carries
/// `match_hash` and whose item 7 is `item_7`, or absent when it is `None`,
/// as raw bytes. The record is signed with the fixture `child_params`.
fn child_record_bytes(match_hash: [u8; 32], item_7: Option<&[u8]>) -> TestResult<Vec<u8>> {
    let mut record = proposal(1, &GovernanceAction::CreateChildContext { match_hash }, 0)?;
    record.child_params = Some(child_params()?);
    sign_proposal(&mut record, 1)?;
    let mut items = vec![
        Value::String(text(1).into()),
        Value::Binary(record.action.as_bytes().to_vec()),
        Value::Integer(record.anchor_seq.into()),
        Value::Integer(record.expires_epoch.into()),
        Value::Binary(record.leaf_key_hash.to_vec()),
        Value::Binary(record.signature.as_bytes().to_vec()),
    ];
    if let Some(item_7) = item_7 {
        items.push(Value::Binary(item_7.to_vec()));
    }
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, &Value::Array(items))?;
    Ok(bytes)
}

/// The fixture `child_params` with `bytes` written at `offset` past the
/// end of `c_child` (`creator` at 0, `operator_threshold` at 32, the
/// operator count at 36, the one operator at 40, its role length at 72, its
/// role `admin` at 73, `leaf_operator` at 78).
fn child_params_with(offset: usize, bytes: &[u8]) -> TestResult<Vec<u8>> {
    let good = child_params()?;
    let at = 4 + good.c_child().c().len() + offset;
    let mut edited = good.as_bytes().to_vec();
    edited
        .get_mut(at..at + bytes.len())
        .ok_or("offset past the end")?
        .copy_from_slice(bytes);
    Ok(edited)
}

#[test]
fn intake_refuses_each_create_child_context_case_of_check_3() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let good = child_params()?;
    let hash = good.match_hash();
    let c = good.c_child().c().to_vec();
    let mut trailing = good.as_bytes().to_vec();
    trailing.push(0);
    let mut spaced = u32::try_from(c.len() + 1)?.to_be_bytes().to_vec();
    spaced.extend_from_slice(b"{ ");
    spaced.extend_from_slice(c.get(1..).ok_or("empty c")?);
    spaced.extend_from_slice(good.as_bytes().get(4 + c.len()..).ok_or("short")?);
    assert_eq!(
        &good.as_bytes()[4 + c.len() + 73..4 + c.len() + 78],
        b"admin"
    );
    let cases = [
        (hash, None, "no item 7"),
        (
            [0x5c; 32],
            Some(good.as_bytes().to_vec()),
            "a match_hash of other child_params",
        ),
        (hash, Some(trailing), "a trailing byte"),
        (hash, Some(spaced), "a c_child that fails acceptance"),
        (
            hash,
            Some(child_params_with(0, id(77).as_bytes())?),
            "a creator outside the operators",
        ),
        (
            hash,
            Some(child_params_with(32, &0u32.to_be_bytes())?),
            "operator_threshold 0",
        ),
        (
            hash,
            Some(child_params_with(32, &2u32.to_be_bytes())?),
            "operator_threshold above the operators",
        ),
        (
            hash,
            Some(child_params_with(36, &0u32.to_be_bytes())?),
            "no operator",
        ),
        (
            hash,
            Some(child_params_with(73, b"zzzzz")?),
            "a role c_child does not define",
        ),
        (
            hash,
            Some(child_params_with(78, id(77).as_bytes())?),
            "a leaf_operator outside the operators",
        ),
    ];
    for (match_hash, item_7, case) in cases {
        let bytes = child_record_bytes(match_hash, item_7.as_deref())?;
        assert_refused(
            &mut intake,
            |intake| Ok(intake.accept_proposal(&bytes, &world.msg(1)?)),
            |e| matches!(e, IntakeError::Wire(_)),
            case,
        )?;
    }
    Ok(())
}

#[test]
fn the_recorded_create_child_context_holds_its_child_params_and_executes() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let child = child_params()?;
    let bytes = child_record_bytes(child.match_hash(), Some(child.as_bytes()))?;
    let outcome = intake.accept_proposal(&bytes, &world.msg(1)?)?;
    let Some(ContextEvent::GovernanceProposalCreated {
        proposal_id: pid, ..
    }) = outcome.events.first().cloned()
    else {
        return Err("no GovernanceProposalCreated event".into());
    };
    let stored = intake.proposals.get(&pid).ok_or("not stored")?;
    assert_eq!(stored.record.child_params.as_ref(), Some(&child));
    for voter in [1, 2, 5] {
        cast(&mut intake, &world, voter, &pid, VoteChoice::Approve)??;
    }
    let executable = intake.executable(&pid, &world.view())?;
    assert_eq!(executable.approvals.len(), 2);
    assert_eq!(executable.record.child_params, Some(child));
    Ok(())
}

/// Intake refuses a `ResolveConflict` proposal: the governance freeze's
/// action is not a protocol governance action.
#[test]
fn a_resolve_conflict_proposal_is_refused() -> TestResult {
    let world = majority_world()?;
    let (mut intake, _) = intake();
    let action = GovernanceAction::ResolveConflict {
        proposal_a: [0x0A; 32],
        proposal_b: [0x0B; 32],
        resolution: crate::context::governance::ConflictResolution::InvalidateBoth,
    };
    let result = submit(&mut intake, &world, 5, &proposal(5, &action, 0)?)?;
    assert!(
        matches!(result, Err(IntakeError::ResolveConflictWithdrawn)),
        "{result:?}"
    );
    Ok(())
}
