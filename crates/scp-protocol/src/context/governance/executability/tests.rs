//! SCP-332 criterion 8: the limits of `05-contexts.md` §5.9 invariant 4 and
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 "The approval cap",
//! each refused at intake with `GovernanceError::LimitExceeded` naming it.

use super::*;
use crate::context::governance::intake::fixtures::{
    TestResult, World, did, intake, majority, proposal, single_admin, threshold, unanimity,
};
use crate::context::governance::intake::{IntakeError, IntakeOutcome};
use crate::context::governance::wire::ProposalRecord;

/// Submits member 1's proposal of `action` in `world`.
fn submit(
    world: &World,
    action: &GovernanceAction,
) -> TestResult<Result<IntakeOutcome, IntakeError>> {
    let (mut intake, _) = intake();
    let record: ProposalRecord = proposal(1, action, 0)?;
    Ok(intake.accept_proposal(&record.encode()?, &world.msg(1)?))
}

fn assert_limit(
    result: &Result<IntakeOutcome, IntakeError>,
    expected: GovernanceLimit,
    case: &str,
) {
    assert!(
        matches!(
            result,
            Err(IntakeError::Limit(LimitError::Governance(GovernanceError::LimitExceeded { limit })))
                if *limit == expected
        ),
        "{case}: {result:?}"
    );
}

fn add(member: u16, role: &str) -> GovernanceAction {
    GovernanceAction::AddMember {
        did: did(member),
        role: role.to_owned(),
    }
}

fn grant_vote_ceiling(with_vote: bool) -> GovernanceAction {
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

#[test]
fn limit_names_and_values() {
    for (limit, value) in [
        (GovernanceLimit::MajorityVoters, 191),
        (GovernanceLimit::UnanimityVoters, 96),
        (GovernanceLimit::TtlMembers, 96),
        (GovernanceLimit::MaxGovernanceApprovals, 96),
    ] {
        assert_eq!(limit.value(), value, "{limit}");
        assert_eq!(limit.to_string(), format!("{} ({value})", limit.name()));
    }
}

/// A `Majority` context of 191 eligible voters and a `Unanimity` context of
/// 96: member 1 is `admin`, members 2 to the limit are `voter`, member 900 a
/// `member` and member 901 a `voter` whose `GovernanceVote` is suspended.
/// An `AddMember` in a voting role, a `ChangeRole` of 900 to `voter` and a
/// `RestoreAccess` of 901's `GovernanceVote` each make one more voter and are
/// refused; an `AddMember` of a `member`, which adds no voter, is accepted.
#[test]
fn voter_limits_refuse_one_more_voter() -> TestResult {
    for (model, limit) in [
        (majority(), GovernanceLimit::MajorityVoters),
        (unanimity(), GovernanceLimit::UnanimityVoters),
    ] {
        let at_limit = u16::try_from(limit.value())?;
        let mut members = vec![(1, "admin")];
        members.extend(World::many(2, at_limit - 1, "voter"));
        members.extend([(900, "member"), (901, "voter")]);
        let mut world = World::new(model, false, &members)?;
        world.execute(
            &GovernanceAction::SuspendCapability {
                did: did(901),
                capabilities: vec![Capability::GovernanceVote],
            },
            [0x31; 32],
        )?;
        assert_eq!(world.state.voters().len(), limit.value(), "{limit}");
        let name = limit.name();
        assert_limit(
            &submit(&world, &add(1000, "voter"))?,
            limit,
            &format!("{name} AddMember"),
        );
        assert_limit(
            &submit(
                &world,
                &GovernanceAction::ChangeRole {
                    did: did(900),
                    new_role: "voter".to_owned(),
                },
            )?,
            limit,
            &format!("{name} ChangeRole"),
        );
        assert_limit(
            &submit(
                &world,
                &GovernanceAction::RestoreAccess {
                    did: did(901),
                    capabilities: vec![Capability::GovernanceVote],
                },
            )?,
            limit,
            &format!("{name} RestoreAccess"),
        );
        assert!(
            submit(&world, &add(1000, "member"))?.is_ok(),
            "{name}: a non-voter"
        );
    }
    Ok(())
}

/// One more than the limit of members hold a voting role under a ceiling
/// without `GovernanceVote`, so no member votes; a `ModifyCeiling` that adds
/// `GovernanceVote` gives it to all of them at once and is refused, and one
/// that leaves it out is accepted.
#[test]
fn voter_limits_refuse_a_modify_ceiling_that_grants_governance_vote() -> TestResult {
    for (model, limit) in [
        (majority(), GovernanceLimit::MajorityVoters),
        (unanimity(), GovernanceLimit::UnanimityVoters),
    ] {
        let over = u16::try_from(limit.value())?;
        let mut members = vec![(1, "admin")];
        members.extend(World::many(2, over, "voter"));
        let mut world = World::new(model, false, &members)?;
        world.execute(&grant_vote_ceiling(false), [0x32; 32])?;
        assert!(world.state.voters().is_empty(), "{limit}");
        assert_limit(
            &submit(&world, &grant_vote_ceiling(true))?,
            limit,
            limit.name(),
        );
        assert!(
            submit(&world, &grant_vote_ceiling(false))?.is_ok(),
            "{limit}"
        );
    }
    Ok(())
}

/// A context with a TTL and 96 members refuses an `AddMember` under every
/// model; the added `member` holds no `GovernanceVote`, so only the TTL
/// limit applies.
#[test]
fn ttl_member_limit_refuses_an_add_under_every_model() -> TestResult {
    for model in [single_admin(1), threshold(&[1], 1), majority(), unanimity()] {
        let name = model.model_name();
        let mut members = vec![(1, "admin")];
        members.extend(World::many(2, 95, "member"));
        let world = World::new(model, true, &members)?;
        assert_eq!(world.state.members().len(), 96);
        assert_limit(
            &submit(&world, &add(1000, "member"))?,
            GovernanceLimit::TtlMembers,
            name,
        );
    }
    Ok(())
}

/// `Threshold` has no voter limit: with 300 eligible voters and no TTL an
/// `AddMember` of a voter is accepted.
#[test]
fn threshold_without_a_ttl_accepts_an_add_at_300_voters() -> TestResult {
    let mut members = vec![(1, "admin")];
    members.extend(World::many(2, 299, "voter"));
    let world = World::new(threshold(&[1], 1), false, &members)?;
    assert_eq!(world.state.voters().len(), 300);
    assert!(submit(&world, &add(1000, "voter"))?.is_ok());
    Ok(())
}

/// A context already above a limit is not frozen: in a `Threshold` context
/// with a TTL and 100 members, above the 96 the TTL limit allows, a
/// `ChangeRole`, which adds no member, passes, and an `AddMember` is refused.
/// (A `Majority` context above 191 voters needs more approvals than the cap
/// allows, so every action there breaks the approval cap instead.)
#[test]
fn an_action_that_does_not_raise_the_count_passes_above_a_limit() -> TestResult {
    let mut members = vec![(1, "admin")];
    members.extend(World::many(2, 99, "member"));
    let world = World::new(threshold(&[1], 1), true, &members)?;
    let after = check_action_limits(
        &world.state,
        &GovernanceAction::ChangeRole {
            did: did(2),
            new_role: "voter".to_owned(),
        },
        world.standing(),
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(after.members().len(), 100);
    assert!(matches!(
        check_action_limits(&world.state, &add(1000, "member"), world.standing()),
        Err(LimitError::Governance(GovernanceError::LimitExceeded {
            limit: GovernanceLimit::TtlMembers
        }))
    ));
    Ok(())
}
