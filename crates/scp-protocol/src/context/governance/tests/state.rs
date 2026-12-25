//! Tests of the governance state (RCTX-062, SCP-361).
//!
//! Every expected value is written by hand from
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 ("Governance state
//! every member holds identically" and "Conflicts") and §7.2.2: the sequences
//! are the sequences of the leaves each test builds, and the role and signer
//! outcomes follow from the fixture roles below. The fixture identifiers are
//! those of `25-test-vectors.md` §25.1.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use scp_did::DID;
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event};
use scp_event_log::payload::{
    ContextExpiredPayload, GovernanceActionExecutedPayload, MemberResetPayload,
    MembershipChangePayload, TtlExtendedPayload, encode_payload,
};
use scp_event_log::{EventPayload, EventType};

use super::*;
use crate::context::governance::wire::encode_action;
use crate::context::governance::{ConflictResolution, DeadlockJustification, PruningPolicy};
use crate::context::outlets::interface::OutletInterface;
use crate::context::outlets::{OutletKind, OutletRegistration, OutletSchema};
use crate::context::params::ContextParams;
use crate::economy::antispam::HardRateLimitConfig;
use crate::economy::types::{Amount, CostSchedule, CurrencyCode};
use crate::trust::CapabilityRequirements;

type TestResult = Result<(), Box<dyn std::error::Error>>;
type BoxResult<T> = Result<T, Box<dyn std::error::Error>>;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// Member A, `admin`, a `Threshold` signer. In ascending byte order the
/// four identifiers run C, A, D, B.
const A: &str = "scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa";
/// Member B, `member`.
const B: &str = "scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja";
/// Member C, `voter`, a `Threshold` signer.
const C: &str = "scp:bbxkpyevxkco6odwvddqgluf3ug2a3qj3lacn4olgxtpshuk4a6a";
/// D, never a member of the roster fixture.
const D: &str = "scp:ufveadjgygwpujfense3z6e6jwthxmug26owvhrjnvzdfjkjrq5q";
/// A 55-byte text: one byte short of an identifier.
const SHORT: &str = "scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqf";

/// The genesis TTL deadline of every fixture.
const TTL: u64 = 1_000;

fn did(text: &str) -> DID {
    DID::from(text)
}

/// The fixture ceiling. It holds `GovernanceVote`, so the `admin` role, which
/// holds the whole ceiling, grants it.
fn ceiling() -> CapabilityCeiling {
    CapabilityCeiling::new([
        Capability::MessagesRead,
        Capability::MessagesWrite,
        Capability::MemberInvite,
        Capability::MemberRemove,
        Capability::RoleAssign,
        Capability::GovernancePropose,
        Capability::GovernanceVote,
        Capability::ContextClose,
    ])
}

/// The custom role `voter`: `GovernanceVote` and `messages:read`.
fn voter_role() -> RoleDefinition {
    RoleDefinition {
        name: "voter".to_owned(),
        capabilities: HashSet::from([Capability::GovernanceVote, Capability::MessagesRead]),
    }
}

fn threshold(signers: &[&str], threshold: u32) -> GovernanceModelConfig {
    GovernanceModelConfig::Threshold {
        signers: signers.iter().map(|signer| did(signer)).collect(),
        threshold,
        voting_window_secs: 3_600,
    }
}

fn single_admin(admin: &str) -> GovernanceModelConfig {
    GovernanceModelConfig::SingleAdmin {
        admin_did: did(admin),
    }
}

fn majority() -> GovernanceModelConfig {
    GovernanceModelConfig::Majority {
        voting_window_secs: 3_600,
        min_participation_bps: 5_000,
    }
}

fn genesis(model: GovernanceModelConfig) -> GenesisGovernance {
    GenesisGovernance {
        custom_roles: vec![voter_role()],
        ceiling: ceiling(),
        model,
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Ephemeral,
        ttl_deadline: Some(TTL),
    }
}

fn policy(per_message: u64) -> EconomicPolicy {
    EconomicPolicy {
        locked: false,
        cost_schedule: CostSchedule {
            currency: CurrencyCode::from("USD"),
            per_message: Some(Amount::new(per_message)),
            per_outlet_call: None,
            per_join: None,
            per_period: None,
            per_byte_stored: None,
        },
        payment_adapters: Vec::new(),
        pricing_formula: None,
        payee: did(A),
    }
}

/// The 32 bytes whose `ctx-` form is the fixture context's `context_id`.
const CONTEXT_ID: [u8; 32] = [0x11; 32];

/// The timestamp of every fixture leaf. The state reads no timestamp.
const TIMESTAMP: u64 = 1_700_000_000;

/// The author spec 07 §7.3.1.1 step 1.6, "Author fields of a context leaf's
/// leaves", gives a leaf of `event_type` in the fixtures: the context for
/// `ContextExpired`, and otherwise A, the operator of the founding Adds and
/// the proposer of every executing Commit. The state reads no author.
fn author(event_type: EventType) -> BoxResult<Actor> {
    Ok(match event_type {
        EventType::ContextExpired => Actor::Context(CONTEXT_ID),
        _ => A.parse()?,
    })
}

/// A leaf the context leaf authors, built by the constructor the running
/// context uses (`leaf::Event::context_leaf`).
fn leaf(event_type: EventType, sequence: u64, payload: EventPayload) -> BoxResult<Event> {
    Ok(Event::context_leaf(ContextLeafInputs {
        event_type,
        actor_did: author(event_type)?,
        timestamp: TIMESTAMP,
        sequence,
        payload,
        prev_hash: [0; 32],
    })?)
}

fn membership(event_type: EventType, sequence: u64, member: &str, role: &str) -> BoxResult<Event> {
    leaf(
        event_type,
        sequence,
        encode_payload(&MembershipChangePayload {
            subject_did: member.to_owned(),
            role_name: role.to_owned(),
        })?,
    )
}

fn joined(sequence: u64, member: &str, role: &str) -> BoxResult<Event> {
    membership(EventType::MemberJoined, sequence, member, role)
}

fn left(sequence: u64, member: &str, role: &str) -> BoxResult<Event> {
    membership(EventType::MemberLeft, sequence, member, role)
}

/// The `MemberReset` leaf of an executed `ResetMember` action, which
/// carries nil for both integers (spec 07 §7.3.1.1 "The leaf bound").
fn reset(sequence: u64, member: &str) -> BoxResult<Event> {
    leaf(
        EventType::MemberReset,
        sequence,
        encode_payload(&MemberResetPayload {
            subject_did: member.to_owned(),
            last_known_epoch: None,
            reset_counter: None,
            reason: "Corrupted".to_owned(),
        })?,
    )
}

/// The `MemberReset` leaf of a requested reset, which carries the request's
/// `reset_counter`. A member who commits the request authors that leaf (spec
/// 07 step 1.6 "Without a proposal"); `leaf::Event` gains the member
/// constructor in SCP-335's Commit check, whose criterion 20 rebuilds this
/// leaf with `leaf::Event::member`. Until then the leaf is built with
/// `leaf::Event::context_leaf`, which gives it another author; the state
/// reads no author.
fn requested_reset(sequence: u64, member: &str, reset_counter: u64) -> BoxResult<Event> {
    leaf(
        EventType::MemberReset,
        sequence,
        encode_payload(&MemberResetPayload {
            subject_did: member.to_owned(),
            last_known_epoch: Some(3),
            reset_counter: Some(reset_counter),
            reason: "Corrupted".to_owned(),
        })?,
    )
}

fn ttl_extended(sequence: u64, old: u64, new: u64) -> BoxResult<Event> {
    leaf(
        EventType::TtlExtended,
        sequence,
        encode_payload(&TtlExtendedPayload {
            old_deadline_unix: old,
            new_deadline_unix: new,
            proposal_id: [9; 32],
            consenting_members: vec![A.to_owned()],
        })?,
    )
}

/// A `ContextExpired` leaf whose payload is `[deadline_unix]`, the form
/// `07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.6 fixes.
fn expired(sequence: u64, deadline_unix: u64) -> BoxResult<Event> {
    leaf(
        EventType::ContextExpired,
        sequence,
        encode_payload(&ContextExpiredPayload { deadline_unix })?,
    )
}

fn executed_raw(
    sequence: u64,
    target_did: &str,
    action_type: &str,
    proposal_byte: u8,
    action_bytes: Vec<u8>,
) -> BoxResult<Event> {
    leaf(
        EventType::GovernanceActionExecuted,
        sequence,
        encode_payload(&GovernanceActionExecutedPayload {
            target_did: target_did.to_owned(),
            action_type: action_type.to_owned(),
            proposal_id: [proposal_byte; 32],
            action_bytes,
        })?,
    )
}

/// The `GovernanceActionExecuted` leaf of `action`, with `proposal_id` 32
/// bytes of `proposal_byte`.
fn executed(sequence: u64, proposal_byte: u8, action: &GovernanceAction) -> BoxResult<Event> {
    let target = action.target_did().map_or("", AsRef::as_ref).to_owned();
    executed_raw(
        sequence,
        &target,
        action.variant_name(),
        proposal_byte,
        encode_action(action)?.as_bytes().to_vec(),
    )
}

/// Genesis under `model`, then A joins as `admin` at 0, B as `member` at 1
/// and C as `voter` at 2.
fn roster(model: GovernanceModelConfig) -> BoxResult<GovernanceState> {
    Ok(GovernanceState::from_leaves(
        genesis(model),
        &[
            joined(0, A, "admin")?,
            joined(1, B, "member")?,
            joined(2, C, "voter")?,
        ],
    )?)
}

/// The roster under `Threshold` with signers C and A, in ascending byte
/// order, and threshold 1.
fn threshold_roster() -> BoxResult<GovernanceState> {
    roster(threshold(&[C, A], 1))
}

/// Folds one leaf the way [`GovernanceState::from_leaves`] does: through
/// [`classify_leaf`], applying the leaves the governance state owns and
/// passing over the rest.
trait Fold {
    fn fold(&mut self, leaf: &Event) -> Result<(), GovernanceStateError>;
}

impl Fold for GovernanceState {
    fn fold(&mut self, leaf: &Event) -> Result<(), GovernanceStateError> {
        match classify_leaf(leaf) {
            LeafOwner::Governance(leaf)
            | LeafOwner::GovernanceAndSeat {
                governance: leaf, ..
            } => self.apply_leaf(leaf),
            LeafOwner::KeyPositions(_) | LeafOwner::Unfolded(_) => Ok(()),
        }
    }
}

/// Applies `leaf`, expects a refusal, and checks the state did not change.
fn refuse(state: &mut GovernanceState, leaf: &Event) -> BoxResult<GovernanceStateError> {
    let before = state.clone();
    let Err(err) = state.fold(leaf) else {
        return Err("the leaf was applied".into());
    };
    assert_eq!(*state, before, "a refused leaf changed the state");
    Ok(err)
}

fn member_key(member: &str) -> GovernanceConflictKey {
    GovernanceConflictKey::Member(member.to_owned())
}

fn role_key(member: &str) -> GovernanceConflictKey {
    GovernanceConflictKey::Role(member.to_owned())
}

fn access_key(member: &str) -> GovernanceConflictKey {
    GovernanceConflictKey::Access(member.to_owned())
}

fn caps(capabilities: &[Capability]) -> HashSet<Capability> {
    capabilities.iter().cloned().collect()
}

// ---------------------------------------------------------------------------
// Genesis
// ---------------------------------------------------------------------------

#[test]
fn genesis_holds_its_values_and_no_member() -> TestResult {
    let mut values = genesis(single_admin(A));
    values.economic_policy = Some(policy(7));
    values.pseudonym_rotation = Some(PseudonymRotationPolicy {
        interval_secs: None,
        on_membership_change: true,
    });
    let state = GovernanceState::genesis(values)?;
    assert!(state.members().is_empty());
    assert_eq!(state.ttl_deadline(), Some(TTL));
    assert_eq!(state.memory_scope(), MemoryScope::Ephemeral);
    assert_eq!(state.economic_policy(), Some(&policy(7)));
    assert_eq!(
        state.pseudonym_rotation(),
        Some(&PseudonymRotationPolicy {
            interval_secs: None,
            on_membership_change: true,
        })
    );
    assert_eq!(state.ceiling(), &ceiling());
    assert_eq!(state.model(), &single_admin(A));
    assert_eq!(state.closed_at(), None);
    assert!(state.executed().is_empty());
    assert!(state.change_seqs().is_empty());
    assert!(state.recorded_proposals.is_empty());
    assert!(state.ucan_revocations.is_empty());
    let names: BTreeSet<&str> = state
        .role_definitions()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "admin",
            "author",
            "member",
            "moderator",
            "observer",
            "subscriber",
            "voter"
        ])
    );
    Ok(())
}

#[test]
fn genesis_rejects_a_custom_role_outside_the_ceiling() {
    let mut values = genesis(majority());
    values.custom_roles = vec![RoleDefinition {
        name: "closer".to_owned(),
        capabilities: HashSet::from([Capability::MemberBan]),
    }];
    assert!(matches!(
        GovernanceState::genesis(values),
        Err(GovernanceStateError::Role(
            RoleError::CapabilityOutsideCeiling { .. }
        ))
    ));
}

#[test]
fn genesis_rejects_a_repeated_signer() {
    assert!(matches!(
        GovernanceState::genesis(genesis(threshold(&[A, A], 1))),
        Err(GovernanceStateError::SignerOrder(signer)) if signer == A
    ));
}

#[test]
fn genesis_rejects_signers_out_of_ascending_order() {
    assert!(matches!(
        GovernanceState::genesis(genesis(threshold(&[A, C], 1))),
        Err(GovernanceStateError::SignerOrder(signer)) if signer == C
    ));
}

#[test]
fn genesis_rejects_a_malformed_signer() {
    assert!(matches!(
        GovernanceState::genesis(genesis(threshold(&[A, SHORT], 1))),
        Err(GovernanceStateError::MalformedIdentifier {
            field: "signers",
            ..
        })
    ));
}

#[test]
fn genesis_rejects_a_malformed_admin() {
    assert!(matches!(
        GovernanceState::genesis(genesis(single_admin(SHORT))),
        Err(GovernanceStateError::MalformedIdentifier {
            field: "admin_did",
            ..
        })
    ));
}

#[test]
fn genesis_rejects_a_threshold_above_the_signer_count() {
    assert!(matches!(
        GovernanceState::genesis(genesis(threshold(&[C, A], 3))),
        Err(GovernanceStateError::SignerCounts(
            RoleStateError::ThresholdOutOfRange {
                threshold: 3,
                signers: 2
            }
        ))
    ));
}

#[test]
fn genesis_rejects_signers_under_a_ceiling_without_governance_vote() {
    let mut values = genesis(threshold(&[A], 1));
    values.ceiling = CapabilityCeiling::new([Capability::MessagesRead]);
    values.custom_roles = Vec::new();
    assert!(matches!(
        GovernanceState::genesis(values),
        Err(GovernanceStateError::Role(RoleError::Context(
            crate::context::ContextError::CeilingExcludesSignerCapability
        )))
    ));
}

#[test]
fn genesis_rejects_a_pseudonym_rotation_policy_with_no_trigger() {
    let mut values = genesis(majority());
    values.pseudonym_rotation = Some(PseudonymRotationPolicy {
        interval_secs: None,
        on_membership_change: false,
    });
    assert!(matches!(
        GovernanceState::genesis(values),
        Err(GovernanceStateError::PseudonymRotation(
            PseudonymRotationPolicyError::NoTrigger
        ))
    ));
}

// ---------------------------------------------------------------------------
// MemberJoined, MemberLeft, MemberReset, TtlExtended, ContextExpired
// ---------------------------------------------------------------------------

#[test]
fn member_joined_starts_the_join_point_and_floor() -> TestResult {
    let state = threshold_roster()?;
    assert_eq!(
        state.members(),
        &BTreeMap::from([
            (A.to_owned(), "admin".to_owned()),
            (B.to_owned(), "member".to_owned()),
            (C.to_owned(), "voter".to_owned()),
        ])
    );
    assert_eq!(state.member_since(B), Some(1));
    assert_eq!(state.reset_counter_floor(B), Some(0));
    assert_eq!(state.change_seq(&member_key(B)), Some(1));
    Ok(())
}

#[test]
fn member_joined_naming_a_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &joined(3, B, "member")?)?;
    assert!(matches!(err, GovernanceStateError::AlreadyAMember(member) if member == B));
    Ok(())
}

#[test]
fn a_join_under_an_undefined_role_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &joined(3, D, "owner")?)?;
    assert!(matches!(err, GovernanceStateError::UnknownRole(role) if role == "owner"));
    Ok(())
}

#[test]
fn a_join_naming_a_malformed_identifier_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &joined(3, SHORT, "member")?)?;
    assert!(matches!(
        err,
        GovernanceStateError::MalformedIdentifier {
            field: "subject_did",
            ..
        }
    ));
    Ok(())
}

#[test]
fn a_leaf_whose_payload_does_not_decode_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let garbage = leaf(
        EventType::MemberJoined,
        3,
        EventPayload { data: vec![0xc1] },
    )?;
    let err = refuse(&mut state, &garbage)?;
    assert!(matches!(
        err,
        GovernanceStateError::Payload {
            event_type: EventType::MemberJoined,
            ..
        }
    ));
    Ok(())
}

#[test]
fn member_left_drops_every_entry_and_key_of_the_member_but_member_key() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::RevokeAccess {
            did: did(B),
            access: AccessScope::Both,
        },
    )?)?;
    state.fold(&executed(
        4,
        2,
        &GovernanceAction::ChangeRole {
            did: did(B),
            new_role: "observer".to_owned(),
        },
    )?)?;
    state.fold(&executed(
        5,
        3,
        &GovernanceAction::SuspendAccess { did: did(B) },
    )?)?;
    state.fold(&executed(
        6,
        4,
        &GovernanceAction::ChangeRole {
            did: did(C),
            new_role: "admin".to_owned(),
        },
    )?)?;
    for (member, kind) in [
        (B, RecordedActionKind::ModifyCeiling),
        (B, RecordedActionKind::SetEconomicPolicy),
        (C, RecordedActionKind::ModifyCeiling),
    ] {
        state.recorded_proposals.insert(
            (member.to_owned(), kind),
            RecordedProposal {
                proposal_id: [7; 32],
                sequence: 2,
            },
        );
    }
    assert_eq!(state.change_seq(&access_key(B)), Some(5));
    assert_eq!(state.change_seq(&role_key(B)), Some(4));

    state.fold(&left(7, B, "observer")?)?;

    assert!(!state.members().contains_key(B));
    assert_eq!(state.member_since(B), None);
    assert_eq!(state.reset_counter_floor(B), None);
    assert_eq!(state.suspended(B), None);
    assert!(!state.is_blocked(B));
    assert_eq!(
        state.change_seqs(),
        &BTreeMap::from([
            (member_key(A), 0),
            (member_key(B), 7),
            (member_key(C), 2),
            (role_key(C), 6),
        ])
    );
    let remaining: Vec<_> = state.recorded_proposals.keys().cloned().collect();
    assert_eq!(
        remaining,
        vec![(C.to_owned(), RecordedActionKind::ModifyCeiling)]
    );
    Ok(())
}

#[test]
fn member_left_keeps_the_member_in_the_signer_set() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&left(3, C, "voter")?)?;
    assert_eq!(state.signers(), &[did(C), did(A)]);
    assert!(!state.holds(C, &Capability::GovernanceVote));
    Ok(())
}

#[test]
fn member_left_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &left(3, D, "member")?)?;
    assert!(matches!(err, GovernanceStateError::NotAMember(member) if member == D));
    Ok(())
}

#[test]
fn member_left_naming_another_role_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &left(3, B, "admin")?)?;
    assert!(matches!(err, GovernanceStateError::RoleMismatch { .. }));
    Ok(())
}

#[test]
fn member_reset_raises_the_floor_and_changes_nothing_else() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::ChangeRole {
            did: did(B),
            new_role: "voter".to_owned(),
        },
    )?)?;
    let before = state.clone();
    state.fold(&requested_reset(4, B, 1_700_000_000_000)?)?;
    assert_eq!(state.reset_counter_floor(B), Some(1_700_000_000_000));
    let mut expected = before;
    expected
        .reset_counter_floor
        .insert(B.to_owned(), 1_700_000_000_000);
    assert_eq!(state, expected);
    Ok(())
}

#[test]
fn member_reset_without_a_counter_changes_nothing() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&requested_reset(3, B, 12)?)?;
    let before = state.clone();
    state.fold(&reset(4, B)?)?;
    assert_eq!(state, before);
    Ok(())
}

#[test]
fn member_reset_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &reset(3, D)?)?;
    assert!(matches!(err, GovernanceStateError::NotAMember(member) if member == D));
    Ok(())
}

#[test]
fn ttl_extended_moves_the_deadline() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&ttl_extended(3, TTL, 5_000)?)?;
    assert_eq!(state.ttl_deadline(), Some(5_000));
    Ok(())
}

#[test]
fn ttl_extended_from_another_deadline_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &ttl_extended(3, TTL + 1, 5_000)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::TtlMismatch {
            held: Some(TTL),
            leaf_old: 1_001
        }
    ));
    Ok(())
}

#[test]
fn context_expired_closes_at_its_sequence() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&expired(3, TTL)?)?;
    assert_eq!(state.closed_at(), Some(3));
    let err = refuse(
        &mut state,
        &executed(4, 1, &GovernanceAction::CloseContext { reason: None })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::AlreadyClosed { closed_at: 3 }
    ));
    Ok(())
}

#[test]
fn context_expired_at_another_deadline_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &expired(3, TTL + 1)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::ExpiryMismatch {
            held: TTL,
            leaf_deadline: 1_001
        }
    ));
    Ok(())
}

#[test]
fn context_expired_with_an_empty_payload_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &leaf(EventType::ContextExpired, 3, EventPayload::default())?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Payload {
            event_type: EventType::ContextExpired,
            ..
        }
    ));
    Ok(())
}

#[test]
fn context_expired_with_trailing_bytes_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let mut payload = encode_payload(&ContextExpiredPayload { deadline_unix: TTL })?;
    payload.data.push(0x00);
    let err = refuse(&mut state, &leaf(EventType::ContextExpired, 3, payload)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::Payload {
            event_type: EventType::ContextExpired,
            ..
        }
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// GovernanceActionExecuted: the leaf
// ---------------------------------------------------------------------------

#[test]
fn an_executed_proposal_cannot_execute_twice() -> TestResult {
    let mut state = threshold_roster()?;
    let action = GovernanceAction::RotateContentKeys { reason: None };
    state.fold(&executed(3, 1, &action)?)?;
    let err = refuse(&mut state, &executed(4, 1, &action)?)?;
    assert!(matches!(err, GovernanceStateError::AlreadyExecuted(id) if id == [1; 32]));
    Ok(())
}

#[test]
fn action_bytes_that_do_not_decode_are_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed_raw(3, "", "PromoteContext", 1, b"{}".to_vec())?,
    )?;
    assert!(matches!(err, GovernanceStateError::Action(_)));
    Ok(())
}

#[test]
fn an_action_type_other_than_the_decoded_variant_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let action = GovernanceAction::PromoteContext;
    let err = refuse(
        &mut state,
        &executed_raw(
            3,
            "",
            "CloseContext",
            1,
            encode_action(&action)?.as_bytes().to_vec(),
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::ActionTypeMismatch {
            action: "PromoteContext",
            ..
        }
    ));
    Ok(())
}

#[test]
fn a_target_other_than_the_decoded_target_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let action = GovernanceAction::SuspendAccess { did: did(B) };
    let err = refuse(
        &mut state,
        &executed_raw(
            3,
            C,
            "SuspendAccess",
            1,
            encode_action(&action)?.as_bytes().to_vec(),
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::TargetMismatch { action, .. } if action == B));
    Ok(())
}

/// What one table row expects beyond the executed-proposal set.
enum Effect {
    /// The state changes only by the executed set and these keys.
    Keys(Vec<GovernanceConflictKey>),
    /// The action changes a state field; its own test checks which.
    Changes,
    /// The state refuses the action; its own test checks the error.
    Refused,
}

/// The fixture state a table row starts from.
#[derive(Clone, Copy)]
enum Fixture {
    Threshold,
    SingleAdmin,
}

fn outlet_registration() -> OutletRegistration {
    OutletRegistration {
        outlet_id: "search".to_owned(),
        kind: OutletKind::Action,
        name: "search".to_owned(),
        description: "Search outlet".to_owned(),
        schema: OutletSchema {
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: serde_json::json!({"type": "object"}),
            aggregate_schema: None,
        },
        implementation_hash: [0; 32],
        test_vectors: Vec::new(),
        message_catalog: Vec::new(),
        operator_did: did(A),
        cost: None,
        registered_at: 0,
        signature: Vec::new(),
    }
}

fn outlet_interface() -> OutletInterface {
    OutletInterface {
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
    }
}

type Row = (GovernanceAction, Fixture, Effect);

/// One row per `GovernanceAction` variant.
fn every_action() -> Vec<Row> {
    let mut rows: Vec<Row> = unkeyed_actions()
        .into_iter()
        .map(|action| (action, Fixture::Threshold, Effect::Keys(Vec::new())))
        .collect();
    rows.extend(
        keyed_actions()
            .into_iter()
            .map(|(action, keys)| (action, Fixture::Threshold, Effect::Keys(keys))),
    );
    rows.extend(
        changing_actions()
            .into_iter()
            .map(|(action, fixture)| (action, fixture, Effect::Changes)),
    );
    rows.push((
        GovernanceAction::LockEconomicPolicy,
        Fixture::Threshold,
        Effect::Refused,
    ));
    rows
}

/// The actions that change no state field and hold no conflict key.
fn unkeyed_actions() -> Vec<GovernanceAction> {
    vec![
        GovernanceAction::RegisterOutlet {
            registration: Box::new(outlet_registration()),
        },
        GovernanceAction::RemoveOutlet {
            outlet_id: "search".to_owned(),
        },
        GovernanceAction::ExtendTtl {
            additional_secs: 60,
        },
        GovernanceAction::CreateChildContext {
            params: Box::new(ContextParams::default()),
        },
        GovernanceAction::ModifyPruningPolicy {
            new_policy: PruningPolicy::default(),
        },
        GovernanceAction::EstablishOutletInterface {
            interface: outlet_interface(),
        },
        GovernanceAction::ResetMember {
            did: did(B),
            reason: "Corrupted".to_owned(),
        },
        GovernanceAction::ResolveConflict {
            proposal_a: [1; 32],
            proposal_b: [2; 32],
            resolution: ConflictResolution::InvalidateBoth,
        },
        GovernanceAction::RotateContentKeys { reason: None },
        GovernanceAction::ApproveSpend {
            spender: did(B),
            amount: Amount::new(5),
            purpose: "hosting".to_owned(),
        },
        GovernanceAction::ProposeContextMigration {
            new_context_params: Box::new(ContextParams::default()),
            reason: "move".to_owned(),
            grace_period_secs: 60,
            auto_invite: false,
        },
        GovernanceAction::CancelContextMigration,
        GovernanceAction::ModifyHardRateLimit {
            new_config: HardRateLimitConfig::default(),
        },
        GovernanceAction::ModifyCapabilityRequirements {
            requirements: CapabilityRequirements::default(),
        },
    ]
}

/// The actions that change no state field and hold the listed keys.
fn keyed_actions() -> Vec<(GovernanceAction, Vec<GovernanceConflictKey>)> {
    vec![
        (
            GovernanceAction::AddMember {
                did: did(D),
                role: "member".to_owned(),
            },
            vec![member_key(D)],
        ),
        (
            GovernanceAction::RemoveMember {
                did: did(B),
                reason: None,
            },
            vec![role_key(B), member_key(B)],
        ),
        (
            GovernanceAction::RestoreAccess {
                did: did(B),
                capabilities: vec![Capability::MessagesWrite],
            },
            vec![access_key(B)],
        ),
    ]
}

/// The actions that change a state field, each with the fixture it applies
/// to; each has its own test below.
fn changing_actions() -> Vec<(GovernanceAction, Fixture)> {
    vec![
        (
            GovernanceAction::ChangeRole {
                did: did(B),
                new_role: "voter".to_owned(),
            },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::MessagesRead, Capability::GovernanceVote],
            },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::CloseContext { reason: None },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::TransferAdmin { new_admin: did(B) },
            Fixture::SingleAdmin,
        ),
        (
            GovernanceAction::SuspendCapability {
                did: did(B),
                capabilities: vec![Capability::MessagesWrite],
            },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::SuspendAccess { did: did(B) },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::RevokeAccess {
                did: did(B),
                access: AccessScope::Write,
            },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::AddSigner { did: did(B) },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::RemoveSigner { did: did(C) },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::ModifyThreshold { new_threshold: 2 },
            Fixture::Threshold,
        ),
        (GovernanceAction::PromoteContext, Fixture::Threshold),
        (
            reconfigure(vec![GovernanceReconfigAction::RemoveInactiveSigner {
                did: did(C),
            }]),
            Fixture::Threshold,
        ),
        (
            GovernanceAction::SetEconomicPolicy { policy: policy(3) },
            Fixture::Threshold,
        ),
        (
            GovernanceAction::ModifyPseudonymRotationPolicy {
                new_policy: Some(PseudonymRotationPolicy {
                    interval_secs: None,
                    on_membership_change: true,
                }),
            },
            Fixture::Threshold,
        ),
    ]
}

/// The 32 variant names of `GovernanceAction` (`governance/mod.rs`).
const EVERY_VARIANT: [&str; 32] = [
    "AddMember",
    "RemoveMember",
    "ChangeRole",
    "RegisterOutlet",
    "RemoveOutlet",
    "ModifyCeiling",
    "CloseContext",
    "ExtendTtl",
    "TransferAdmin",
    "CreateChildContext",
    "SuspendCapability",
    "SuspendAccess",
    "RevokeAccess",
    "RestoreAccess",
    "ModifyPruningPolicy",
    "AddSigner",
    "RemoveSigner",
    "ModifyThreshold",
    "EstablishOutletInterface",
    "ResetMember",
    "ResolveConflict",
    "PromoteContext",
    "RotateContentKeys",
    "ReconfigureGovernance",
    "SetEconomicPolicy",
    "ApproveSpend",
    "LockEconomicPolicy",
    "ProposeContextMigration",
    "CancelContextMigration",
    "ModifyHardRateLimit",
    "ModifyCapabilityRequirements",
    "ModifyPseudonymRotationPolicy",
];

#[test]
fn every_action_variant_changes_what_the_table_says() -> TestResult {
    let rows = every_action();
    let named: BTreeSet<&str> = rows
        .iter()
        .map(|(action, ..)| action.variant_name())
        .collect();
    assert_eq!(named, BTreeSet::from(EVERY_VARIANT));
    assert_eq!(rows.len(), EVERY_VARIANT.len());
    for (action, fixture, effect) in rows {
        let mut state = match fixture {
            Fixture::Threshold => threshold_roster()?,
            Fixture::SingleAdmin => roster(single_admin(A))?,
        };
        if matches!(effect, Effect::Refused) {
            refuse(&mut state, &executed(3, 1, &action)?)?;
            continue;
        }
        let mut unchanged = state.clone();
        unchanged.executed.insert([1; 32]);
        state.fold(&executed(3, 1, &action)?)?;
        assert!(
            state.executed().contains(&[1; 32]),
            "{}",
            action.variant_name()
        );
        match effect {
            Effect::Keys(keys) => {
                for key in keys {
                    unchanged.change_seq.insert(key, 3);
                }
                assert_eq!(state, unchanged, "{}", action.variant_name());
            }
            Effect::Changes => assert_ne!(state, unchanged, "{}", action.variant_name()),
            Effect::Refused => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GovernanceActionExecuted: one test per action that changes a field
// ---------------------------------------------------------------------------

#[test]
fn change_role_assigns_the_role_sets_its_key_and_keeps_every_suspension() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SuspendCapability {
            did: did(B),
            capabilities: vec![Capability::MessagesWrite, Capability::MessagesRead],
        },
    )?)?;
    state.fold(&executed(
        4,
        2,
        &GovernanceAction::ChangeRole {
            did: did(B),
            new_role: "voter".to_owned(),
        },
    )?)?;
    assert_eq!(state.members().get(B).map(String::as_str), Some("voter"));
    assert_eq!(state.change_seq(&role_key(B)), Some(4));
    assert_eq!(
        state.suspended(B),
        Some(&caps(&[
            Capability::MessagesWrite,
            Capability::MessagesRead
        ]))
    );
    assert_eq!(state.voters(), vec![C, A, B]);
    Ok(())
}

#[test]
fn change_role_to_an_undefined_role_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ChangeRole {
                did: did(B),
                new_role: "owner".to_owned(),
            },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::UnknownRole(_)));
    Ok(())
}

#[test]
fn change_role_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ChangeRole {
                did: did(D),
                new_role: "member".to_owned(),
            },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::NotAMember(member) if member == D));
    Ok(())
}

#[test]
fn add_signer_adds_a_member_to_the_signer_set() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::AddSigner { did: did(B) },
    )?)?;
    assert_eq!(state.signers(), &[did(C), did(A), did(B)]);
    assert!(state.holds(B, &Capability::GovernanceVote));
    Ok(())
}

/// A, which sorts between C and B, joins the signer set between them, not at
/// its end.
#[test]
fn add_signer_inserts_the_signer_at_its_sorted_position() -> TestResult {
    let mut state = roster(threshold(&[C, B], 1))?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::AddSigner { did: did(A) },
    )?)?;
    assert_eq!(state.signers(), &[did(C), did(A), did(B)]);
    Ok(())
}

#[test]
fn add_signer_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::AddSigner { did: did(D) })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Role(RoleError::MemberNotInContext(member)) if member == D
    ));
    Ok(())
}

#[test]
fn add_signer_of_a_signer_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::AddSigner { did: did(C) })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Role(RoleError::Context(_))
    ));
    Ok(())
}

#[test]
fn add_signer_outside_threshold_is_refused() -> TestResult {
    let mut state = roster(single_admin(A))?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::AddSigner { did: did(B) })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::ModelMismatch {
            action: "AddSigner"
        }
    ));
    Ok(())
}

#[test]
fn remove_signer_removes_it_and_its_signer_capabilities() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::AddSigner { did: did(B) },
    )?)?;
    state.fold(&executed(
        4,
        2,
        &GovernanceAction::RemoveSigner { did: did(B) },
    )?)?;
    assert_eq!(state.signers(), &[did(C), did(A)]);
    assert!(!state.holds(B, &Capability::GovernanceVote));
    Ok(())
}

#[test]
fn remove_signer_below_the_threshold_is_refused() -> TestResult {
    let mut state = roster(threshold(&[C, A], 2))?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::RemoveSigner { did: did(C) })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::SignerCounts(RoleStateError::ThresholdOutOfRange {
            threshold: 2,
            signers: 1
        })
    ));
    Ok(())
}

#[test]
fn remove_signer_of_a_non_signer_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::RemoveSigner { did: did(B) })?,
    )?;
    assert!(matches!(err, GovernanceStateError::NotASigner(member) if member == B));
    Ok(())
}

#[test]
fn modify_threshold_sets_the_threshold() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::ModifyThreshold { new_threshold: 2 },
    )?)?;
    assert_eq!(state.model(), &threshold(&[C, A], 2));
    Ok(())
}

#[test]
fn modify_threshold_above_the_signer_count_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ModifyThreshold { new_threshold: 3 },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::SignerCounts(_)));
    Ok(())
}

#[test]
fn modify_threshold_outside_threshold_is_refused() -> TestResult {
    let mut state = roster(majority())?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ModifyThreshold { new_threshold: 1 },
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::ModelMismatch {
            action: "ModifyThreshold"
        }
    ));
    Ok(())
}

fn reconfigure(changes: Vec<GovernanceReconfigAction>) -> GovernanceAction {
    GovernanceAction::ReconfigureGovernance {
        changes,
        justification: DeadlockJustification {
            unavailable_dids: vec![did(C)],
            missed_windows: vec![(did(C), 5)],
            detected_at: 1_700_000_000,
        },
    }
}

#[test]
fn reconfigure_governance_applies_every_change_in_order() -> TestResult {
    let mut state = roster(threshold(&[C, A], 2))?;
    state.fold(&executed(
        3,
        1,
        &reconfigure(vec![
            GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 },
            GovernanceReconfigAction::RemoveInactiveSigner { did: did(C) },
        ]),
    )?)?;
    assert_eq!(state.model(), &threshold(&[A], 1));
    Ok(())
}

#[test]
fn reconfigure_governance_with_one_failing_change_changes_nothing() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &reconfigure(vec![
                GovernanceReconfigAction::RemoveInactiveSigner { did: did(C) },
                GovernanceReconfigAction::RemoveInactiveSigner { did: did(B) },
            ]),
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::NotASigner(member) if member == B));
    Ok(())
}

#[test]
fn transfer_admin_names_the_new_admin() -> TestResult {
    let mut state = roster(single_admin(A))?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::TransferAdmin { new_admin: did(B) },
    )?)?;
    assert_eq!(state.model(), &single_admin(B));
    Ok(())
}

#[test]
fn transfer_admin_to_a_non_member_is_refused() -> TestResult {
    let mut state = roster(single_admin(A))?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::TransferAdmin { new_admin: did(D) })?,
    )?;
    assert!(matches!(err, GovernanceStateError::NotAMember(member) if member == D));
    Ok(())
}

#[test]
fn transfer_admin_outside_single_admin_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::TransferAdmin { new_admin: did(B) })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::ModelMismatch {
            action: "TransferAdmin"
        }
    ));
    Ok(())
}

#[test]
fn modify_ceiling_replaces_the_ceiling_and_drops_every_recorded_ceiling_change() -> TestResult {
    let mut state = threshold_roster()?;
    for (member, kind) in [
        (A, RecordedActionKind::ModifyCeiling),
        (C, RecordedActionKind::ModifyCeiling),
        (C, RecordedActionKind::SetEconomicPolicy),
    ] {
        state.recorded_proposals.insert(
            (member.to_owned(), kind),
            RecordedProposal {
                proposal_id: [5; 32],
                sequence: 2,
            },
        );
    }
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::ModifyCeiling {
            new_ceiling: vec![Capability::GovernanceVote],
        },
    )?)?;
    assert_eq!(
        state.ceiling(),
        &CapabilityCeiling::new([Capability::GovernanceVote])
    );
    assert_eq!(state.change_seq(&GovernanceConflictKey::Ceiling), Some(3));
    assert!(!state.holds(A, &Capability::MessagesWrite));
    let remaining: Vec<_> = state.recorded_proposals.keys().cloned().collect();
    assert_eq!(
        remaining,
        vec![(C.to_owned(), RecordedActionKind::SetEconomicPolicy)]
    );
    Ok(())
}

#[test]
fn modify_ceiling_without_governance_vote_under_signers_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::MessagesRead],
            },
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Role(RoleError::Context(_))
    ));
    Ok(())
}

#[test]
fn suspend_capability_suspends_the_capabilities() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SuspendCapability {
            did: did(C),
            capabilities: vec![Capability::GovernanceVote],
        },
    )?)?;
    assert_eq!(
        state.suspended(C),
        Some(&caps(&[Capability::GovernanceVote]))
    );
    assert_eq!(state.voters(), vec![A]);
    assert_eq!(state.change_seq(&access_key(C)), Some(3));
    Ok(())
}

#[test]
fn suspend_capability_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::SuspendCapability {
                did: did(D),
                capabilities: vec![Capability::MessagesRead],
            },
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Role(RoleError::MemberNotInContext(_))
    ));
    Ok(())
}

#[test]
fn suspend_access_blocks_every_capability() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SuspendAccess { did: did(A) },
    )?)?;
    assert!(state.is_blocked(A));
    assert!(!state.holds(A, &Capability::MessagesRead));
    assert!(!state.holds(A, &Capability::GovernanceVote));
    assert_eq!(state.voters(), vec![C]);
    Ok(())
}

#[test]
fn suspend_access_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::SuspendAccess { did: did(D) })?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Role(RoleError::MemberNotInContext(_))
    ));
    Ok(())
}

#[test]
fn revoke_access_suspends_each_scope_and_sets_the_access_key() -> TestResult {
    for (access, revoked) in [
        (AccessScope::Read, vec![Capability::MessagesRead]),
        (AccessScope::Write, vec![Capability::MessagesWrite]),
        (
            AccessScope::Both,
            vec![Capability::MessagesRead, Capability::MessagesWrite],
        ),
    ] {
        let mut state = threshold_roster()?;
        state.fold(&executed(
            3,
            1,
            &GovernanceAction::RevokeAccess {
                did: did(B),
                access,
            },
        )?)?;
        assert_eq!(state.suspended(B), Some(&caps(&revoked)));
        assert_eq!(state.change_seq(&access_key(B)), Some(3));
    }
    Ok(())
}

#[test]
fn restore_access_lifts_a_suspension_and_a_block_for_its_capabilities() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::RevokeAccess {
            did: did(B),
            access: AccessScope::Both,
        },
    )?)?;
    state.fold(&executed(
        4,
        2,
        &GovernanceAction::SuspendAccess { did: did(B) },
    )?)?;
    state.fold(&executed(
        5,
        3,
        &GovernanceAction::RestoreAccess {
            did: did(B),
            capabilities: vec![Capability::MessagesRead],
        },
    )?)?;
    assert_eq!(
        state.suspended(B),
        Some(&caps(&[Capability::MessagesWrite]))
    );
    assert!(state.holds(B, &Capability::MessagesRead));
    assert!(!state.holds(B, &Capability::MessagesWrite));
    assert_eq!(state.change_seq(&access_key(B)), Some(5));
    Ok(())
}

#[test]
fn restore_access_of_a_non_member_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::RestoreAccess {
                did: did(D),
                capabilities: vec![Capability::MessagesRead],
            },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::NotAMember(member) if member == D));
    Ok(())
}

#[test]
fn set_economic_policy_sets_the_policy_and_drops_only_its_recorded_entry() -> TestResult {
    let mut state = threshold_roster()?;
    for (member, byte) in [(A, 1_u8), (C, 6_u8)] {
        state.recorded_proposals.insert(
            (member.to_owned(), RecordedActionKind::SetEconomicPolicy),
            RecordedProposal {
                proposal_id: [byte; 32],
                sequence: 2,
            },
        );
    }
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SetEconomicPolicy { policy: policy(3) },
    )?)?;
    assert_eq!(state.economic_policy(), Some(&policy(3)));
    let remaining: Vec<_> = state.recorded_proposals.keys().cloned().collect();
    assert_eq!(
        remaining,
        vec![(C.to_owned(), RecordedActionKind::SetEconomicPolicy)]
    );
    Ok(())
}

#[test]
fn modify_pseudonym_rotation_policy_sets_the_policy() -> TestResult {
    let mut state = threshold_roster()?;
    let rotation = PseudonymRotationPolicy {
        interval_secs: None,
        on_membership_change: true,
    };
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::ModifyPseudonymRotationPolicy {
            new_policy: Some(rotation),
        },
    )?)?;
    assert_eq!(state.pseudonym_rotation(), Some(&rotation));
    Ok(())
}

#[test]
fn modify_pseudonym_rotation_policy_with_no_trigger_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ModifyPseudonymRotationPolicy {
                new_policy: Some(PseudonymRotationPolicy {
                    interval_secs: None,
                    on_membership_change: false,
                }),
            },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::PseudonymRotation(_)));
    Ok(())
}

#[test]
fn promote_context_drops_the_ttl_and_keeps_everything() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(3, 1, &GovernanceAction::PromoteContext)?)?;
    assert_eq!(state.ttl_deadline(), None);
    assert_eq!(state.memory_scope(), MemoryScope::Full);
    Ok(())
}

#[test]
fn close_context_closes_at_its_sequence() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::CloseContext { reason: None },
    )?)?;
    assert_eq!(state.closed_at(), Some(3));
    let err = refuse(&mut state, &expired(4, TTL)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::AlreadyClosed { closed_at: 3 }
    ));
    Ok(())
}

#[test]
fn remove_member_executed_after_the_departure_leaves_no_role_key() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&left(3, B, "member")?)?;
    state.fold(&executed(
        4,
        1,
        &GovernanceAction::RemoveMember {
            did: did(B),
            reason: None,
        },
    )?)?;
    assert_eq!(state.change_seq(&role_key(B)), None);
    assert_eq!(state.change_seq(&member_key(B)), Some(4));
    Ok(())
}

// ---------------------------------------------------------------------------
// Voters
// ---------------------------------------------------------------------------

#[test]
fn voters_are_the_members_holding_governance_vote() -> TestResult {
    let state = roster(majority())?;
    assert_eq!(state.voters(), vec![C, A]);
    Ok(())
}

#[test]
fn a_threshold_signer_votes_whatever_its_role() -> TestResult {
    let state = roster(threshold(&[B], 1))?;
    assert_eq!(state.voters(), vec![C, A, B]);
    Ok(())
}

// ---------------------------------------------------------------------------
// from_leaves
// ---------------------------------------------------------------------------

/// A log that holds `KeyPositionRecorded` leaves builds the governance state
/// from the leaves the governance state owns: [`classify_leaf`] routes each
/// `KeyPositionRecorded` leaf to the key positions, so the state neither
/// refuses it nor reads its payload.
#[test]
fn from_leaves_passes_over_key_position_leaves() -> TestResult {
    let key_position = leaf(
        EventType::KeyPositionRecorded,
        1,
        EventPayload { data: vec![0xc1] },
    )?;
    let with = GovernanceState::from_leaves(
        genesis(majority()),
        &[
            joined(0, A, "admin")?,
            key_position,
            joined(2, B, "member")?,
        ],
    )?;
    let without = GovernanceState::from_leaves(
        genesis(majority()),
        &[joined(0, A, "admin")?, joined(2, B, "member")?],
    )?;
    assert_eq!(with, without);
    assert_eq!(with.member_since(B), Some(2));
    Ok(())
}

#[test]
fn from_leaves_equals_applying_each_leaf_in_turn() -> TestResult {
    let leaves = vec![
        joined(0, A, "admin")?,
        joined(1, B, "member")?,
        joined(2, C, "voter")?,
        reset(3, B)?,
        executed(
            4,
            1,
            &GovernanceAction::ChangeRole {
                did: did(B),
                new_role: "voter".to_owned(),
            },
        )?,
        ttl_extended(5, TTL, 2_000)?,
        executed(
            6,
            2,
            &GovernanceAction::SetEconomicPolicy { policy: policy(9) },
        )?,
        left(7, C, "voter")?,
        joined(8, C, "member")?,
    ];
    let mut stepped = GovernanceState::genesis(genesis(threshold(&[C, A], 1)))?;
    for leaf in &leaves {
        stepped.fold(leaf)?;
    }
    let built = GovernanceState::from_leaves(genesis(threshold(&[C, A], 1)), &leaves)?;
    assert_eq!(built, stepped);
    assert_eq!(built.member_since(C), Some(8));
    assert_eq!(built.reset_counter_floor(B), Some(0));
    assert_eq!(built.reset_counter_floor(C), Some(0));
    assert_eq!(built.ttl_deadline(), Some(2_000));
    assert_eq!(built.economic_policy(), Some(&policy(9)));
    assert_eq!(built.executed(), &BTreeSet::from([[1; 32], [2; 32]]));
    assert_eq!(
        built.change_seqs(),
        &BTreeMap::from([
            (member_key(A), 0),
            (member_key(B), 1),
            (member_key(C), 8),
            (role_key(B), 4),
        ])
    );
    Ok(())
}

#[test]
fn from_leaves_stops_at_the_first_refused_leaf() -> TestResult {
    let leaves = vec![joined(0, A, "admin")?, left(1, B, "member")?];
    assert!(matches!(
        GovernanceState::from_leaves(genesis(majority()), &leaves),
        Err(GovernanceStateError::NotAMember(member)) if member == B
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Conflicts (RCTX-062 criterion 4, SCP-361)
// ---------------------------------------------------------------------------

fn change_role(member: &str, role: &str) -> GovernanceAction {
    GovernanceAction::ChangeRole {
        did: did(member),
        new_role: role.to_owned(),
    }
}

fn add_member(member: &str) -> GovernanceAction {
    GovernanceAction::AddMember {
        did: did(member),
        role: "member".to_owned(),
    }
}

const fn changed(key: GovernanceConflictKey, change_seq: u64) -> GovernanceConflict {
    GovernanceConflict::Changed { key, change_seq }
}

#[test]
fn conflict_keys_follow_the_conflict_table() {
    for (action, keys) in [
        (change_role(B, "voter"), vec![role_key(B)]),
        (
            GovernanceAction::RemoveMember {
                did: did(B),
                reason: None,
            },
            vec![role_key(B), member_key(B)],
        ),
        (add_member(D), vec![member_key(D)]),
        (
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::GovernanceVote],
            },
            vec![GovernanceConflictKey::Ceiling],
        ),
        (
            GovernanceAction::SuspendCapability {
                did: did(B),
                capabilities: vec![Capability::GovernanceVote],
            },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::SuspendAccess { did: did(B) },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::RevokeAccess {
                did: did(B),
                access: AccessScope::Read,
            },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::RevokeAccess {
                did: did(B),
                access: AccessScope::Both,
            },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::RestoreAccess {
                did: did(B),
                capabilities: vec![Capability::MessagesWrite, Capability::MessagesRead],
            },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::RestoreAccess {
                did: did(B),
                capabilities: vec![Capability::GovernanceVote],
            },
            vec![access_key(B)],
        ),
    ] {
        assert_eq!(conflict_keys(&action), keys, "{}", action.variant_name());
    }
}

#[test]
fn every_action_outside_the_conflict_table_holds_no_key() {
    let tabled = [
        "ChangeRole",
        "RemoveMember",
        "AddMember",
        "ModifyCeiling",
        "SuspendCapability",
        "SuspendAccess",
        "RevokeAccess",
        "RestoreAccess",
    ];
    for (action, ..) in every_action() {
        if !tabled.contains(&action.variant_name()) {
            assert_eq!(
                conflict_keys(&action),
                Vec::new(),
                "{}",
                action.variant_name()
            );
        }
    }
}

/// The roster after a `ChangeRole` of B executed at sequence 3.
fn after_change_role_of_b() -> BoxResult<GovernanceState> {
    let mut state = threshold_roster()?;
    state.fold(&executed(3, 1, &change_role(B, "voter"))?)?;
    Ok(state)
}

#[test]
fn a_change_role_anchored_at_an_executed_change_role_conflicts() -> TestResult {
    let state = after_change_role_of_b()?;
    let action = change_role(B, "observer");
    assert_eq!(state.conflicts(&action, 3), Some(changed(role_key(B), 3)));
    Ok(())
}

#[test]
fn a_change_role_anchored_before_an_executed_change_role_conflicts() -> TestResult {
    let state = after_change_role_of_b()?;
    let action = change_role(B, "observer");
    assert_eq!(state.conflicts(&action, 2), Some(changed(role_key(B), 3)));
    Ok(())
}

#[test]
fn a_change_role_anchored_after_an_executed_change_role_does_not_conflict() -> TestResult {
    let state = after_change_role_of_b()?;
    let action = change_role(B, "observer");
    assert_eq!(state.conflicts(&action, 4), None);
    Ok(())
}

#[test]
fn an_action_naming_a_member_that_rejoined_at_or_after_its_anchor_conflicts() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&left(3, B, "member")?)?;
    state.fold(&joined(4, B, "member")?)?;
    let action = GovernanceAction::SuspendAccess { did: did(B) };
    assert_eq!(
        state.conflicts(&action, 4),
        Some(GovernanceConflict::Rejoined {
            member: B.to_owned(),
            member_since: 4
        })
    );
    assert_eq!(state.conflicts(&action, 5), None);
    Ok(())
}

#[test]
fn an_action_naming_a_member_anchored_before_its_reset_does_not_conflict() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&reset(3, B)?)?;
    let action = change_role(B, "observer");
    assert_eq!(state.conflicts(&action, 2), None);
    Ok(())
}

#[test]
fn a_modify_ceiling_conflicts_through_the_ceiling_key() -> TestResult {
    let mut state = threshold_roster()?;
    let ceiling_change = GovernanceAction::ModifyCeiling {
        new_ceiling: vec![Capability::GovernanceVote, Capability::MessagesRead],
    };
    state.fold(&executed(3, 1, &ceiling_change)?)?;
    assert_eq!(
        state.conflicts(&ceiling_change, 3),
        Some(changed(GovernanceConflictKey::Ceiling, 3))
    );
    let unrelated = change_role(B, "voter");
    assert_eq!(state.conflicts(&unrelated, 3), None);
    Ok(())
}

#[test]
fn a_revocation_conflicts_through_the_access_key_whatever_its_scope() -> TestResult {
    let mut state = threshold_roster()?;
    let read = GovernanceAction::RevokeAccess {
        did: did(B),
        access: AccessScope::Read,
    };
    state.fold(&executed(3, 1, &read)?)?;
    let write = GovernanceAction::RevokeAccess {
        did: did(B),
        access: AccessScope::Write,
    };
    assert_eq!(state.conflicts(&write, 3), Some(changed(access_key(B), 3)));
    assert_eq!(state.conflicts(&write, 4), None);
    Ok(())
}

#[test]
fn each_member_change_sets_member_key_and_it_survives_departure() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&joined(3, D, "member")?)?;
    assert_eq!(state.change_seq(&member_key(D)), Some(3));
    state.fold(&executed(4, 1, &add_member(D))?)?;
    assert_eq!(state.change_seq(&member_key(D)), Some(4));
    state.fold(&left(5, D, "member")?)?;
    assert_eq!(state.change_seq(&member_key(D)), Some(5));
    state.fold(&executed(
        6,
        2,
        &GovernanceAction::RemoveMember {
            did: did(D),
            reason: None,
        },
    )?)?;
    assert_eq!(state.change_seq(&member_key(D)), Some(6));
    assert!(!state.members().contains_key(D));
    Ok(())
}

/// The roster after D joined at 3 and was removed: its `MemberLeft` leaf at
/// 4 and the `RemoveMember` leaf at 5.
fn after_removal_of_d() -> BoxResult<GovernanceState> {
    let mut state = threshold_roster()?;
    state.fold(&joined(3, D, "member")?)?;
    state.fold(&left(4, D, "member")?)?;
    state.fold(&executed(
        5,
        1,
        &GovernanceAction::RemoveMember {
            did: did(D),
            reason: None,
        },
    )?)?;
    Ok(state)
}

#[test]
fn an_add_member_anchored_at_or_below_an_executed_remove_conflicts() -> TestResult {
    let state = after_removal_of_d()?;
    let action = add_member(D);
    for anchor in [4, 5] {
        assert_eq!(
            state.conflicts(&action, anchor),
            Some(changed(member_key(D), 5))
        );
    }
    Ok(())
}

#[test]
fn an_add_member_anchored_after_an_executed_remove_does_not_conflict() -> TestResult {
    let state = after_removal_of_d()?;
    assert_eq!(state.conflicts(&add_member(D), 6), None);
    Ok(())
}

/// The roster after D joined at 3 and departed by its own Remove at 4.
fn after_departure_of_d() -> BoxResult<GovernanceState> {
    let mut state = threshold_roster()?;
    state.fold(&joined(3, D, "member")?)?;
    state.fold(&left(4, D, "member")?)?;
    Ok(state)
}

#[test]
fn an_add_member_loses_to_a_departure_at_or_after_its_anchor() -> TestResult {
    let state = after_departure_of_d()?;
    let action = add_member(D);
    assert_eq!(state.conflicts(&action, 4), Some(changed(member_key(D), 4)));
    assert_eq!(state.conflicts(&action, 5), None);
    Ok(())
}

// ---------------------------------------------------------------------------
// Economic policy hash (RCTX-062 criteria 1 and 7)
// ---------------------------------------------------------------------------

/// `economic_policy_hash` of a context with no economic policy: SHA-256 of
/// `null`, the value of `25-test-vectors.md` Vector 111.
const NO_POLICY_HASH: &str = "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b";

/// The form of [`full_policy`] under `05-contexts.md` §5.12.3.5, written by
/// hand: members sorted, currencies as text, amounts and the coefficient as
/// strings, each list ascending by its elements' bytes (`[10,…]` before
/// `[9,…]`).
const FULL_POLICY_FORM: &str = concat!(
    r#"{"cost_schedule":{"currency":"USD","per_byte_stored":"400","per_join":"300","#,
    r#""per_message":"100","per_outlet_call":"200","per_period":{"amount":"500","#,
    r#""currency":"EUR","period":"Monthly"}},"locked":true,"#,
    r#""payee":"scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa","#,
    r#""payment_adapters":["lightning","x402"],"pricing_formula":{"base_cost":"10","#,
    r#""cap":"1000","floor":"1","variables":[{"Linear":{"coefficient":"1500000","#,
    r#""metric":"MemberCount"}},{"Step":{"metric":"TimeOfDay","#,
    r#""thresholds":[[10,"5"],[9,"3"]]}}]}}"#,
);

/// SHA-256 of [`FULL_POLICY_FORM`], computed outside this crate.
const FULL_POLICY_HASH: &str = "036f44a89d9cb7991983e328db4586d20de535a96233710f9327bc6db12805ff";

/// SHA-256 of the form of `policy(3)`, computed outside this crate.
const POLICY_3_HASH: &str = "a83f85e6b2662fd0753594596691999ae4b41bf2b783d4b1cb2bc3b8a344a2c7";

/// A policy in which every field holds a value no other field of its type
/// holds, so a swap of two fields changes the pinned form: `locked` is true,
/// which a genesis policy may be, and every amount differs.
fn full_policy() -> EconomicPolicy {
    use crate::economy::types::{
        Coefficient, PricingFormula, PricingMetric, PricingVariable, SubscriptionCost,
        SubscriptionPeriod,
    };
    EconomicPolicy {
        locked: true,
        cost_schedule: CostSchedule {
            currency: CurrencyCode::from("USD"),
            per_message: Some(Amount::new(100)),
            per_outlet_call: Some(Amount::new(200)),
            per_join: Some(Amount::new(300)),
            per_period: Some(SubscriptionCost {
                amount: Amount::new(500),
                period: SubscriptionPeriod::Monthly,
                currency: CurrencyCode::from("EUR"),
            }),
            per_byte_stored: Some(Amount::new(400)),
        },
        payment_adapters: vec!["lightning".to_owned(), "x402".to_owned()],
        pricing_formula: Some(PricingFormula {
            base_cost: Amount::new(10),
            variables: vec![
                PricingVariable::Linear {
                    metric: PricingMetric::MemberCount,
                    coefficient: Coefficient::new(1_500_000),
                },
                PricingVariable::Step {
                    metric: PricingMetric::TimeOfDay,
                    thresholds: vec![(10, Amount::new(5)), (9, Amount::new(3))],
                },
            ],
            cap: Some(Amount::new(1_000)),
            floor: Some(Amount::new(1)),
        }),
        payee: did(A),
    }
}

fn with_policy(policy: EconomicPolicy) -> Result<GovernanceState, GovernanceStateError> {
    let mut values = genesis(majority());
    values.economic_policy = Some(policy);
    GovernanceState::genesis(values)
}

fn form_error(policy: EconomicPolicy) -> Option<EconomicPolicyFormError> {
    match with_policy(policy) {
        Err(GovernanceStateError::EconomicPolicyForm(err)) => Some(err),
        _ => None,
    }
}

#[test]
fn the_hash_of_no_economic_policy_is_the_hash_of_null() -> TestResult {
    let state = GovernanceState::genesis(genesis(majority()))?;
    assert_eq!(hex::encode(economic_policy_hash(&state)), NO_POLICY_HASH);
    Ok(())
}

#[test]
fn the_economic_policy_form_and_hash_are_pinned() -> TestResult {
    assert_eq!(
        String::from_utf8(economic_policy_form(&full_policy())?)?,
        FULL_POLICY_FORM
    );
    let state = with_policy(full_policy())?;
    assert_eq!(state.economic_policy(), Some(&full_policy()));
    assert_eq!(hex::encode(economic_policy_hash(&state)), FULL_POLICY_HASH);
    Ok(())
}

#[test]
fn an_executed_set_economic_policy_changes_the_hash() -> TestResult {
    let mut state = threshold_roster()?;
    assert_eq!(hex::encode(economic_policy_hash(&state)), NO_POLICY_HASH);
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SetEconomicPolicy { policy: policy(3) },
    )?)?;
    assert_eq!(hex::encode(economic_policy_hash(&state)), POLICY_3_HASH);
    Ok(())
}

#[test]
fn a_currency_code_shorter_than_three_characters_has_no_form() {
    let mut policy = full_policy();
    policy.cost_schedule.currency = CurrencyCode::new(*b"US\0\0");
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::CurrencyCode(*b"US\0\0"))
    );
}

#[test]
fn a_currency_code_with_a_character_after_its_padding_has_no_form() {
    let mut policy = full_policy();
    policy.cost_schedule.currency = CurrencyCode::new(*b"USD\0");
    if let Some(cost) = policy.cost_schedule.per_period.as_mut() {
        cost.currency = CurrencyCode::new(*b"EU\0R");
    }
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::CurrencyCode(*b"EU\0R"))
    );
}

#[test]
fn payment_adapters_out_of_order_have_no_form() {
    let mut policy = full_policy();
    policy.payment_adapters.reverse();
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::ListOrder {
            field: "payment_adapters"
        })
    );
}

#[test]
fn a_repeated_payment_adapter_has_no_form() {
    let mut policy = full_policy();
    policy.payment_adapters = vec!["x402".to_owned(), "x402".to_owned()];
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::ListOrder {
            field: "payment_adapters"
        })
    );
}

#[test]
fn pricing_variables_out_of_order_have_no_form() {
    let mut policy = full_policy();
    if let Some(formula) = policy.pricing_formula.as_mut() {
        formula.variables.reverse();
    }
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::ListOrder { field: "variables" })
    );
}

#[test]
fn step_thresholds_in_numeric_order_have_no_form() {
    use crate::economy::types::{PricingMetric, PricingVariable};
    let mut policy = full_policy();
    if let Some(formula) = policy.pricing_formula.as_mut() {
        formula.variables = vec![PricingVariable::Step {
            metric: PricingMetric::TimeOfDay,
            thresholds: vec![(9, Amount::new(3)), (10, Amount::new(5))],
        }];
    }
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::ListOrder {
            field: "thresholds"
        })
    );
}

#[test]
fn a_threshold_outside_the_i_json_range_has_no_form() {
    use crate::economy::types::{PricingMetric, PricingVariable};
    let mut policy = full_policy();
    if let Some(formula) = policy.pricing_formula.as_mut() {
        formula.variables = vec![PricingVariable::Step {
            metric: PricingMetric::TimeOfDay,
            thresholds: vec![(1 << 53, Amount::new(3))],
        }];
    }
    assert!(matches!(
        form_error(policy),
        Some(EconomicPolicyFormError::NoRfc8785Form(_))
    ));
}

#[test]
fn a_payee_that_is_not_an_identifier_has_no_form() {
    let mut policy = full_policy();
    policy.payee = did(SHORT);
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::Payee(SHORT.to_owned()))
    );
}

#[test]
fn a_set_economic_policy_with_no_form_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let mut unordered = full_policy();
    unordered.locked = false;
    unordered.payment_adapters.reverse();
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::SetEconomicPolicy { policy: unordered },
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::EconomicPolicyForm(EconomicPolicyFormError::ListOrder { .. })
    ));
    Ok(())
}

// ---------------------------------------------------------------------------
// Every event type takes one outcome (RCTX-062 criterion 9)
// ---------------------------------------------------------------------------

/// Where [`classify_leaf`] routes a leaf of one event type, and what
/// `apply_leaf` does with it when the governance state owns it
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Governance state
/// every member holds identically", step 3, and "Which leaves are governance
/// leaves").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeafOutcome {
    /// The leaf changes the state.
    Applied,
    /// Refused with `GovernanceStateError::Unapplied`.
    Unapplied,
    /// Refused with `GovernanceStateError::NotDerived`.
    NotDerived,
    /// Routed to the key positions, not the governance state.
    KeyPosition,
    /// Owned by no state: the governance state is unchanged.
    Unchanged,
}

/// Builds the table of every `EventType` variant and a match over the same
/// rows. The match has no catch-all arm, so a new variant does not compile
/// until the table lists it, and the table then holds it too.
macro_rules! leaf_outcomes {
    ($($variant:ident => $outcome:ident,)*) => {
        const LEAF_OUTCOMES: &[(EventType, LeafOutcome)] =
            &[$((EventType::$variant, LeafOutcome::$outcome)),*];

        const fn expected_outcome(event_type: EventType) -> LeafOutcome {
            match event_type {
                $(EventType::$variant => LeafOutcome::$outcome,)*
            }
        }
    };
}

leaf_outcomes! {
    ContextCreated => Unchanged,
    ContextClosing => Unchanged,
    ContextClosed => Unchanged,
    ContextExpired => Applied,
    MemberJoined => Applied,
    MemberLeft => Applied,
    RoleAssigned => NotDerived,
    TokenRevoked => Unapplied,
    MessageSent => Unchanged,
    OutletRegistered => Unapplied,
    OutletUpdated => Unapplied,
    OutletInvoked => Unchanged,
    OutletVerified => Unchanged,
    OutletInterfaceEstablished => NotDerived,
    GovernanceAction => Unchanged,
    ConsistencyCheckpoint => Unchanged,
    AbsenceProofRequested => Unchanged,
    MemberBlocked => NotDerived,
    KeyEpochAdvance => Unchanged,
    MediaSessionStarted => Unchanged,
    MediaSessionEnded => Unchanged,
    PaymentReceived => Unchanged,
    EconomicPolicyChanged => NotDerived,
    EconomicPolicyApplied => NotDerived,
    SpendingUcanGranted => Unchanged,
    SpendingUcanRevoked => Unchanged,
    GovernanceProposalCreated => Unchanged,
    GovernanceVoteCast => Unchanged,
    GovernanceVoteWithdrawn => Unchanged,
    GovernanceProposalResolved => Unchanged,
    GovernanceConflictDetected => Unchanged,
    GovernanceConflictResolved => Unchanged,
    GovernanceDeadlockRecovery => NotDerived,
    GovernanceActionExecuted => Applied,
    ProvenanceAttached => Unchanged,
    ProvenanceReceived => Unchanged,
    AdminTransferred => NotDerived,
    CeilingModified => NotDerived,
    CeilingModificationPending => Unapplied,
    ThresholdModified => NotDerived,
    SignerAdded => NotDerived,
    SignerRemoved => NotDerived,
    ChildContextCreated => NotDerived,
    ContextPromoted => NotDerived,
    ContentKeysRotated => NotDerived,
    MemberReset => Applied,
    MemberSuspended => NotDerived,
    MemberSuspendedAll => NotDerived,
    MemberUnblocked => NotDerived,
    AccessRestored => NotDerived,
    GovernanceReconfigured => NotDerived,
    GovernanceFreezeExpired => Unchanged,
    HardRateLimitModified => NotDerived,
    EconomicPolicyLocked => NotDerived,
    ContextMigrationStarted => NotDerived,
    OutletRemoved => Unapplied,
    PruningPolicyModified => NotDerived,
    CommitBroadcasted => Unchanged,
    CommitBroadcastPending => Unchanged,
    ContextTombstoned => Unchanged,
    ContextMigrationCancelled => NotDerived,
    TtlExtended => Applied,
    TtlExtensionRejected => Unchanged,
    AccessRevoked => NotDerived,
    SpendApproved => NotDerived,
    PaymentCaptureFailed => Unchanged,
    ConsequenceTriggered => Unchanged,
    // Step 1.6 derives it only for a consequence rule, and creation rejects
    // every consequence rule while the open-questions entries "Consequence
    // triggers over governance state" and "Rate-triggered consequences" stand
    // (spec 07 §7.3.7, "Where consequences run").
    ConsequenceEnforced => NotDerived,
    ConsequenceEnforcementFailed => Unchanged,
    ConsequenceEscalatedToSuspendAll => NotDerived,
    CommitBroadcastSucceeded => Unchanged,
    CommitBroadcastFailed => Unchanged,
    RecoveryEpochAdvanced => Unchanged,
    AppBound => Unchanged,
    AppUnbound => Unchanged,
    CrossContextOutletInvoked => Unchanged,
    CrossContextDivergenceMarker => Unchanged,
    PseudonymRotationPolicyModified => NotDerived,
    // SCP-337 builds the checkpoint.
    Checkpoint => Unapplied,
    KeyPositionRecorded => KeyPosition,
}

/// Each leaf carries a payload no event type decodes, so every applied type
/// reaches its decoder and is refused with a payload error naming it.
#[test]
fn every_event_type_takes_the_outcome_the_table_gives() -> TestResult {
    assert_eq!(LEAF_OUTCOMES.len(), 80);
    for &(event_type, outcome) in LEAF_OUTCOMES {
        assert_eq!(expected_outcome(event_type), outcome);
        let mut state = threshold_roster()?;
        let before = state.clone();
        let leaf = leaf(event_type, 3, EventPayload { data: vec![0xc1] })?;
        match outcome {
            LeafOutcome::Applied => {
                let err = refuse(&mut state, &leaf)?;
                assert!(
                    matches!(err, GovernanceStateError::Payload { event_type: refused, .. } if refused == event_type),
                    "{event_type:?}: {err}"
                );
            }
            LeafOutcome::Unapplied => {
                let err = refuse(&mut state, &leaf)?;
                assert!(
                    matches!(err, GovernanceStateError::Unapplied(refused) if refused == event_type),
                    "{event_type:?}: {err}"
                );
            }
            LeafOutcome::NotDerived => {
                let err = refuse(&mut state, &leaf)?;
                assert!(
                    matches!(err, GovernanceStateError::NotDerived(refused) if refused == event_type),
                    "{event_type:?}: {err}"
                );
            }
            LeafOutcome::KeyPosition => {
                assert!(
                    matches!(classify_leaf(&leaf), LeafOwner::KeyPositions(_)),
                    "{event_type:?}"
                );
                state.fold(&leaf)?;
                assert_eq!(state, before, "{event_type:?}");
            }
            LeafOutcome::Unchanged => {
                assert!(
                    matches!(classify_leaf(&leaf), LeafOwner::Unfolded(_)),
                    "{event_type:?}"
                );
                state.fold(&leaf)?;
                assert_eq!(state, before, "{event_type:?}");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Refusals the state's own fields decide (RCTX-062 criteria 5, 6, 7 and 10)
// ---------------------------------------------------------------------------

/// The roster of [`roster`] in a context with no TTL deadline.
fn no_ttl_roster() -> BoxResult<GovernanceState> {
    let mut values = genesis(threshold(&[C, A], 1));
    values.ttl_deadline = None;
    Ok(GovernanceState::from_leaves(
        values,
        &[
            joined(0, A, "admin")?,
            joined(1, B, "member")?,
            joined(2, C, "voter")?,
        ],
    )?)
}

#[test]
fn every_applied_leaf_after_a_close_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::CloseContext { reason: None },
    )?)?;
    for leaf in [
        joined(4, D, "member")?,
        left(4, B, "member")?,
        reset(4, B)?,
        ttl_extended(4, TTL, 5_000)?,
        executed(4, 2, &GovernanceAction::RotateContentKeys { reason: None })?,
        expired(4, TTL)?,
    ] {
        let err = refuse(&mut state, &leaf)?;
        assert!(
            matches!(err, GovernanceStateError::AlreadyClosed { closed_at: 3 }),
            "{:?}: {err}",
            leaf.event_type()
        );
    }
    Ok(())
}

#[test]
fn context_expired_without_a_ttl_deadline_is_refused() -> TestResult {
    let mut state = no_ttl_roster()?;
    let err = refuse(&mut state, &expired(3, TTL)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::NoTtlDeadline {
            event_type: EventType::ContextExpired
        }
    ));
    Ok(())
}

#[test]
fn promote_context_without_a_ttl_deadline_is_refused() -> TestResult {
    let mut state = no_ttl_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::PromoteContext)?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::NoTtlDeadline {
            event_type: EventType::GovernanceActionExecuted
        }
    ));
    Ok(())
}

#[test]
fn a_second_promote_context_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(3, 1, &GovernanceAction::PromoteContext)?)?;
    let err = refuse(
        &mut state,
        &executed(4, 2, &GovernanceAction::PromoteContext)?,
    )?;
    assert!(matches!(err, GovernanceStateError::NoTtlDeadline { .. }));
    Ok(())
}

#[test]
fn ttl_extended_after_a_promotion_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(3, 1, &GovernanceAction::PromoteContext)?)?;
    let err = refuse(&mut state, &ttl_extended(4, TTL, 5_000)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::TtlMismatch {
            held: None,
            leaf_old: TTL
        }
    ));
    Ok(())
}

#[test]
fn a_reset_counter_at_the_floor_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&requested_reset(3, B, 12)?)?;
    let err = refuse(&mut state, &requested_reset(4, B, 12)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::ResetCounterNotAboveFloor {
            ref member,
            floor: 12,
            counter: 12
        } if member == B
    ));
    Ok(())
}

#[test]
fn a_reset_counter_below_the_floor_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&requested_reset(3, B, 12)?)?;
    let err = refuse(&mut state, &requested_reset(4, B, 11)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::ResetCounterNotAboveFloor {
            floor: 12,
            counter: 11,
            ..
        }
    ));
    Ok(())
}

#[test]
fn a_reset_counter_of_zero_at_the_join_floor_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(&mut state, &requested_reset(3, B, 0)?)?;
    assert!(matches!(
        err,
        GovernanceStateError::ResetCounterNotAboveFloor {
            floor: 0,
            counter: 0,
            ..
        }
    ));
    Ok(())
}

#[test]
fn from_leaves_refuses_a_repeated_sequence() -> TestResult {
    let leaves = vec![joined(0, A, "admin")?, joined(0, B, "member")?];
    assert!(matches!(
        GovernanceState::from_leaves(genesis(majority()), &leaves),
        Err(GovernanceStateError::SequenceNotIncreasing {
            previous: 0,
            sequence: 0
        })
    ));
    Ok(())
}

#[test]
fn from_leaves_refuses_a_sequence_that_goes_back() -> TestResult {
    let leaves = vec![joined(2, A, "admin")?, joined(1, B, "member")?];
    assert!(matches!(
        GovernanceState::from_leaves(genesis(majority()), &leaves),
        Err(GovernanceStateError::SequenceNotIncreasing {
            previous: 2,
            sequence: 1
        })
    ));
    Ok(())
}

#[test]
fn an_executed_lock_economic_policy_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(3, 1, &GovernanceAction::LockEconomicPolicy)?,
    )?;
    assert!(matches!(err, GovernanceStateError::LockEconomicPolicy));
    Ok(())
}

#[test]
fn set_economic_policy_while_the_policy_in_effect_is_locked_is_refused() -> TestResult {
    let mut values = genesis(threshold(&[C, A], 1));
    values.economic_policy = Some(full_policy());
    let mut state = GovernanceState::from_leaves(
        values,
        &[
            joined(0, A, "admin")?,
            joined(1, B, "member")?,
            joined(2, C, "voter")?,
        ],
    )?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::SetEconomicPolicy { policy: policy(3) },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::EconomicPolicyLocked));
    Ok(())
}

#[test]
fn set_economic_policy_that_sets_the_lock_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let mut locking = policy(3);
    locking.locked = true;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::SetEconomicPolicy { policy: locking },
        )?,
    )?;
    assert!(matches!(err, GovernanceStateError::NewEconomicPolicyLocked));
    Ok(())
}

// ---------------------------------------------------------------------------
// A role change writes only the assignment (RCTX-062 criterion 12)
// ---------------------------------------------------------------------------

#[test]
fn two_role_changes_keep_a_suspension() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SuspendCapability {
            did: did(B),
            capabilities: vec![Capability::MessagesWrite],
        },
    )?)?;
    state.fold(&executed(4, 2, &change_role(B, "observer"))?)?;
    state.fold(&executed(5, 3, &change_role(B, "member"))?)?;
    assert_eq!(state.members().get(B).map(String::as_str), Some("member"));
    assert_eq!(
        state.suspended(B),
        Some(&caps(&[Capability::MessagesWrite]))
    );
    assert!(!state.holds(B, &Capability::MessagesWrite));
    Ok(())
}

#[test]
fn two_role_changes_keep_a_suspension_in_the_context_role_state() -> TestResult {
    let mut roles = ContextRoleState::new(
        "ctx-red-002",
        A,
        ceiling(),
        Vec::new(),
        &scp_clock::SystemClock,
    )?;
    roles.suspend_capabilities(A, [Capability::MessagesWrite])?;
    roles.system_assign_role(A, "observer", &scp_clock::SystemClock)?;
    roles.system_assign_role(A, "member", &scp_clock::SystemClock)?;
    assert!(!roles.member_has_capability(A, &Capability::MessagesWrite));
    Ok(())
}

// ---------------------------------------------------------------------------
// Signers in order, role names once (RCTX-062 criterion 11)
// ---------------------------------------------------------------------------

fn reviewer() -> RoleDefinition {
    RoleDefinition {
        name: "reviewer".to_owned(),
        capabilities: HashSet::from([Capability::MessagesRead]),
    }
}

#[test]
fn genesis_rejects_a_repeated_custom_role_name() {
    let mut values = genesis(majority());
    values.custom_roles = vec![reviewer(), reviewer()];
    assert!(matches!(
        GovernanceState::genesis(values),
        Err(GovernanceStateError::Role(RoleError::DuplicateRoleName(name))) if name == "reviewer"
    ));
}

#[test]
fn context_role_state_rejects_a_repeated_custom_role_name() {
    assert!(matches!(
        ContextRoleState::new(
            "ctx-roles",
            A,
            ceiling(),
            vec![reviewer(), reviewer()],
            &scp_clock::SystemClock,
        ),
        Err(RoleError::DuplicateRoleName(name)) if name == "reviewer"
    ));
}

// ---------------------------------------------------------------------------
// Refusals and orders with no test before fix round 1
// ---------------------------------------------------------------------------

#[test]
fn modify_ceiling_with_a_malformed_entry_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ModifyCeiling {
                new_ceiling: vec![
                    Capability::GovernanceVote,
                    Capability::Custom("Not An Entry".to_owned()),
                ],
            },
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::Role(RoleError::InvalidCeilingCategory(_))
    ));
    Ok(())
}

#[test]
fn genesis_rejects_a_threshold_of_zero() {
    assert!(matches!(
        GovernanceState::genesis(genesis(threshold(&[C, A], 0))),
        Err(GovernanceStateError::SignerCounts(
            RoleStateError::ThresholdOutOfRange { threshold: 0, .. }
        ))
    ));
}

#[test]
fn modify_threshold_to_zero_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &GovernanceAction::ModifyThreshold { new_threshold: 0 },
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::SignerCounts(RoleStateError::ThresholdOutOfRange {
            threshold: 0,
            ..
        })
    ));
    Ok(())
}

#[test]
fn reduce_threshold_to_zero_is_refused() -> TestResult {
    let mut state = threshold_roster()?;
    let err = refuse(
        &mut state,
        &executed(
            3,
            1,
            &reconfigure(vec![GovernanceReconfigAction::ReduceThreshold {
                new_threshold: 0,
            }]),
        )?,
    )?;
    assert!(matches!(
        err,
        GovernanceStateError::SignerCounts(RoleStateError::ThresholdOutOfRange {
            threshold: 0,
            ..
        })
    ));
    Ok(())
}

#[test]
fn modify_pseudonym_rotation_policy_to_none_clears_the_policy() -> TestResult {
    let mut values = genesis(threshold(&[C, A], 1));
    values.pseudonym_rotation = Some(PseudonymRotationPolicy {
        interval_secs: None,
        on_membership_change: true,
    });
    let mut state = GovernanceState::genesis(values)?;
    state.fold(&joined(0, A, "admin")?)?;
    state.fold(&executed(
        1,
        1,
        &GovernanceAction::ModifyPseudonymRotationPolicy { new_policy: None },
    )?)?;
    assert_eq!(state.pseudonym_rotation(), None);
    Ok(())
}

#[test]
fn reconfigure_governance_applies_the_last_of_two_threshold_changes() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &reconfigure(vec![
            GovernanceReconfigAction::ReduceThreshold { new_threshold: 1 },
            GovernanceReconfigAction::ReduceThreshold { new_threshold: 2 },
        ]),
    )?)?;
    assert_eq!(state.model(), &threshold(&[C, A], 2));
    Ok(())
}

#[test]
fn a_later_access_action_raises_the_access_key() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::RevokeAccess {
            did: did(B),
            access: AccessScope::Both,
        },
    )?)?;
    state.fold(&executed(
        4,
        2,
        &GovernanceAction::RevokeAccess {
            did: did(B),
            access: AccessScope::Write,
        },
    )?)?;
    let restore = GovernanceAction::RestoreAccess {
        did: did(B),
        capabilities: vec![Capability::MessagesRead],
    };
    assert_eq!(
        state.conflicts(&restore, 3),
        Some(changed(access_key(B), 4))
    );
    Ok(())
}

#[test]
fn rule_one_reports_the_first_key_of_conflict_keys() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(3, 1, &change_role(B, "voter"))?)?;
    let remove = GovernanceAction::RemoveMember {
        did: did(B),
        reason: None,
    };
    assert_eq!(state.change_seq(&member_key(B)), Some(1));
    assert_eq!(state.conflicts(&remove, 1), Some(changed(role_key(B), 3)));
    Ok(())
}

#[test]
fn a_currency_code_with_a_control_byte_has_no_form() {
    let mut policy = full_policy();
    policy.cost_schedule.currency = CurrencyCode::new(*b"U\x01D\0");
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::CurrencyCode(*b"U\x01D\0"))
    );
}

#[test]
fn a_currency_code_with_a_space_has_no_form() {
    let mut policy = full_policy();
    policy.cost_schedule.currency = CurrencyCode::new(*b"US D");
    assert_eq!(
        form_error(policy),
        Some(EconomicPolicyFormError::CurrencyCode(*b"US D"))
    );
}

#[test]
fn suspending_a_capability_already_suspended_reports_no_change() -> TestResult {
    let state = threshold_roster()?;
    let roster = GovernanceRoster {
        members: &state.members,
        model: &state.model,
    };
    let mut suspended = HashMap::new();
    assert!(suspend_member(
        &roster,
        &mut suspended,
        B,
        [Capability::MessagesWrite]
    )?);
    assert!(!suspend_member(
        &roster,
        &mut suspended,
        B,
        [Capability::MessagesWrite]
    )?);
    Ok(())
}

// ---------------------------------------------------------------------------
// One access:X key (RCTX-062 criterion 4)
// ---------------------------------------------------------------------------

#[test]
fn a_restore_anchored_before_a_later_block_conflicts() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        10,
        1,
        &GovernanceAction::RevokeAccess {
            did: did(B),
            access: AccessScope::Write,
        },
    )?)?;
    state.fold(&executed(
        12,
        2,
        &GovernanceAction::SuspendAccess { did: did(B) },
    )?)?;
    let restore = GovernanceAction::RestoreAccess {
        did: did(B),
        capabilities: vec![Capability::MessagesRead, Capability::MessagesWrite],
    };
    assert_eq!(
        state.conflicts(&restore, 11),
        Some(changed(access_key(B), 12))
    );
    Ok(())
}

#[test]
fn a_restore_anchored_before_a_later_capability_suspension_conflicts() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        12,
        1,
        &GovernanceAction::SuspendCapability {
            did: did(B),
            capabilities: vec![Capability::GovernanceVote],
        },
    )?)?;
    let restore = GovernanceAction::RestoreAccess {
        did: did(B),
        capabilities: vec![Capability::GovernanceVote],
    };
    assert_eq!(
        state.conflicts(&restore, 11),
        Some(changed(access_key(B), 12))
    );
    Ok(())
}

/// The `change_seq` entries of [`threshold_roster`]: each member's
/// `member:X` at its join.
fn roster_keys() -> BTreeMap<GovernanceConflictKey, u64> {
    BTreeMap::from([(member_key(A), 0), (member_key(B), 1), (member_key(C), 2)])
}

#[test]
fn each_keyed_action_sets_exactly_its_keys() -> TestResult {
    for (action, keys) in [
        (change_role(B, "observer"), vec![role_key(B)]),
        (
            GovernanceAction::RemoveMember {
                did: did(B),
                reason: None,
            },
            vec![role_key(B), member_key(B)],
        ),
        (add_member(D), vec![member_key(D)]),
        (
            GovernanceAction::ModifyCeiling {
                new_ceiling: vec![Capability::MessagesRead, Capability::GovernanceVote],
            },
            vec![GovernanceConflictKey::Ceiling],
        ),
        (
            GovernanceAction::SuspendCapability {
                did: did(B),
                capabilities: vec![Capability::GovernanceVote],
            },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::SuspendAccess { did: did(B) },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::RevokeAccess {
                did: did(B),
                access: AccessScope::Read,
            },
            vec![access_key(B)],
        ),
        (
            GovernanceAction::RestoreAccess {
                did: did(B),
                capabilities: vec![Capability::GovernanceVote],
            },
            vec![access_key(B)],
        ),
    ] {
        let mut state = threshold_roster()?;
        state.fold(&executed(3, 1, &action)?)?;
        let mut expected = roster_keys();
        for key in keys {
            expected.insert(key, 3);
        }
        assert_eq!(state.change_seqs(), &expected, "{}", action.variant_name());
    }
    Ok(())
}

#[test]
fn a_departure_drops_the_role_and_access_keys_and_keeps_the_member_key() -> TestResult {
    let mut state = threshold_roster()?;
    state.fold(&executed(
        3,
        1,
        &GovernanceAction::SuspendAccess { did: did(B) },
    )?)?;
    state.fold(&executed(4, 2, &change_role(B, "observer"))?)?;
    state.fold(&left(5, B, "observer")?)?;
    let mut expected = roster_keys();
    expected.insert(member_key(B), 5);
    assert_eq!(state.change_seqs(), &expected);
    Ok(())
}
