//! Tests of the governance state (RCTX-062, SCP-361).
//!
//! Every expected value is written by hand from
//! `07-trust-validation-and-capabilities.md` §7.3.1.1 ("Governance state
//! every member holds identically" and "Conflicts") and §7.2.2: the sequences
//! are the sequences of the leaves each test builds, and the role and signer
//! outcomes follow from the fixture roles below. The fixture identifiers are
//! those of `25-test-vectors.md` §25.1.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use scp_crypto::signature_field::ScpSignature;
use scp_did::DID;
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, MemberLeafInputs};
use scp_event_log::payload::{
    ContextExpiredPayload, GovernanceActionExecutedPayload, MemberResetPayload,
    MembershipChangePayload, OutletRemovedPayload, TtlExtendedPayload, encode_payload,
};
use scp_event_log::{EventPayload, EventType};

use super::*;
use crate::context::governance::wire::encode_action;
use crate::context::governance::{ConflictResolution, DeadlockJustification, PruningPolicy};
use crate::context::outlets::interface::OutletInterface;
use crate::context::outlets::{
    ContextReadAreas, HeldGenesisOutletTerm, OutletApproval, OutletContext, OutletKind,
    OutletRegistrationPolicy, OutletRegistrationRule, OutletRegistrationTerms, OutletSchema,
    UnsignedOutletRegistration,
};
use crate::context::params::ContextParams;
use crate::economy::antispam::HardRateLimitConfig;
use crate::economy::types::{Amount, CostSchedule, CurrencyCode};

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
        mode: ContextMode::Encrypted,
        custom_roles: vec![voter_role()],
        ceiling: ceiling(),
        model,
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Ephemeral,
        ttl_deadline: Some(TTL),
        outlet_policy: no_outlet_policy(),
        node_list: None,
    }
}

/// The outlet registration policy with no rule.
fn no_outlet_policy() -> OutletRegistrationPolicy {
    match OutletRegistrationPolicy::try_new(Vec::new()) {
        Ok(policy) => policy,
        Err(err) => unreachable!("a policy with no rule is within every bound: {err}"),
    }
}

fn policy(per_message: u64) -> EconomicPolicy {
    EconomicPolicy {
        locked: false,
        cost_schedule: CostSchedule {
            currency: USD,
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
/// 07 step 1.6 "Without a proposal"), so it is built with
/// `leaf::Event::member_leaf` and names a signature field by digest; the
/// state reads no author and no signature.
fn requested_reset(sequence: u64, member: &str, reset_counter: u64) -> BoxResult<Event> {
    let mut field = vec![0u8; 4732];
    field[..3].copy_from_slice(&[0, 1, 0x5A]);
    Ok(Event::member_leaf(
        MemberLeafInputs {
            event_type: EventType::MemberReset,
            actor: A.parse()?,
            timestamp: TIMESTAMP,
            sequence,
            payload: encode_payload(&MemberResetPayload {
                subject_did: member.to_owned(),
                last_known_epoch: Some(3),
                reset_counter: Some(reset_counter),
                reason: "Corrupted".to_owned(),
            })?,
            prev_hash: [0; 32],
            key_state_head: [0x0B; 32],
        },
        &ScpSignature::decode(&field)?,
    )?)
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
    assert!(state.outlets().is_empty());
    assert_eq!(state.outlet_policy(), &no_outlet_policy());
    let names: BTreeSet<&str> = state
        .role_definitions()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        names,
        // An Encrypted context's built-in roles (§5.5.1) and the fixture's
        // custom `voter`; `author` is a built-in of a Broadcast context only.
        BTreeSet::from(["admin", "member", "moderator", "observer", "voter"])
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

const USD: CurrencyCode = match CurrencyCode::from_code("USD") {
    Ok(code) => code,
    Err(_) => unreachable!(),
};

const EUR: CurrencyCode = match CurrencyCode::from_code("EUR") {
    Ok(code) => code,
    Err(_) => unreachable!(),
};

/// A 4-character code, which no other fixture uses, so the form pins the
/// cost schedule's own currency and `CurrencyCode::as_str`'s 4-byte branch.
const USDC: CurrencyCode = match CurrencyCode::from_code("USDC") {
    Ok(code) => code,
    Err(_) => unreachable!(),
};

fn outlet_registration() -> OutletRegistrationTerms {
    OutletRegistrationTerms {
        outlet_id: "search".into(),
        kind: OutletKind::Action,
        reads_context: ContextReadAreas::NONE,
        declared_capabilities: Vec::new(),
        name: "search".to_owned(),
        description: "Search outlet".to_owned(),
        schema: OutletSchema::new(
            serde_json::json!({"type": "object"}),
            serde_json::json!({"type": "object"}),
        ),
        implementation_hash: [0; 32],
        test_vectors: Vec::new(),
        message_catalog: Vec::new(),
        operator_did: did(A),
        cost: None,
        registered_at: 0,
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
            match_hash: [0x5c; 32],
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
            new_context_params: Box::new(ContextParams::for_test()),
            reason: "move".to_owned(),
            grace_period_secs: 60,
            auto_invite: false,
        },
        GovernanceAction::CancelContextMigration,
        GovernanceAction::ModifyHardRateLimit {
            new_config: HardRateLimitConfig::default(),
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

/// The 31 variant names of `GovernanceAction` (`governance/mod.rs`).
const EVERY_VARIANT: [&str; 31] = [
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
    // `PseudonymRotationPolicy` deserializes through its validity
    // criterion, so the action decoder refuses the policy first.
    let rotation = |on_membership_change: bool| {
        executed_raw(
            3,
            "",
            "ModifyPseudonymRotationPolicy",
            1,
            format!(
                r#"{{"ModifyPseudonymRotationPolicy":{{"new_policy":{{"interval_secs":null,"on_membership_change":{on_membership_change}}}}}}}"#
            )
            .into_bytes(),
        )
    };
    let mut state = threshold_roster()?;
    state.clone().fold(&rotation(true)?)?;
    let err = refuse(&mut state, &rotation(false)?)?;
    assert!(matches!(err, GovernanceStateError::Action(_)), "{err}");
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
    r#"{"cost_schedule":{"currency":"USDC","per_byte_stored":"400","per_join":"300","#,
    r#""per_message":"100","per_outlet_call":"200","per_period":{"amount":"500","#,
    r#""currency":"EUR","period":"Monthly"}},"locked":true,"#,
    r#""payee":"scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa","#,
    r#""payment_adapters":["lightning","x402"],"pricing_formula":{"base_cost":"10","#,
    r#""cap":"1000","floor":"1","variables":[{"Linear":{"coefficient":"1500000","#,
    r#""metric":"MemberCount"}},{"Step":{"metric":"TimeOfDay","#,
    r#""thresholds":[[10,"5"],[9,"3"]]}}]}}"#,
);

/// SHA-256 of [`FULL_POLICY_FORM`], computed outside this crate.
const FULL_POLICY_HASH: &str = "883f5bfb403ba3c470b743b7c5be50943edc0836737829b0bd9894045362ab1d";

/// SHA-256 of the form of `policy(3)`, computed outside this crate.
const POLICY_3_HASH: &str = "a83f85e6b2662fd0753594596691999ae4b41bf2b783d4b1cb2bc3b8a344a2c7";

/// A policy in which every field holds a value no other field of its type
/// holds, so a swap of two fields changes the pinned form: `locked` is true,
/// which a genesis policy may be, every amount differs, and the two
/// currencies are `USDC` and `EUR`.
fn full_policy() -> EconomicPolicy {
    use crate::economy::types::{
        Coefficient, PricingFormula, PricingMetric, PricingVariable, SubscriptionCost,
        SubscriptionPeriod,
    };
    EconomicPolicy {
        locked: true,
        cost_schedule: CostSchedule {
            currency: USDC,
            per_message: Some(Amount::new(100)),
            per_outlet_call: Some(Amount::new(200)),
            per_join: Some(Amount::new(300)),
            per_period: Some(SubscriptionCost {
                amount: Amount::new(500),
                period: SubscriptionPeriod::Monthly,
                currency: EUR,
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

/// General rule 3 gives a currency code a form only as 3 or 4 printable
/// ASCII characters. `CurrencyCode` refuses every other value at
/// construction, so a policy cannot hold a code without a form.
#[test]
fn a_currency_code_without_a_form_cannot_be_built() {
    for bytes in [*b"US\0\0", *b"EU\0R", *b"U\x01D\0", *b"US D"] {
        assert!(
            CurrencyCode::from_padded(bytes).is_err(),
            "{bytes:?} builds a CurrencyCode"
        );
    }
    for code in ["US", "U\u{1}D", "US D", "USDXY"] {
        assert!(
            CurrencyCode::from_code(code).is_err(),
            "{code:?} builds a CurrencyCode"
        );
    }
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
    OutletRegistered => Applied,
    OutletUpdated => Applied,
    OutletInvoked => Unchanged,
    OutletVerified => Unchanged,
    OutletInterfaceEstablished => NotDerived,
    GovernanceAction => Unchanged,
    ConsistencyCheckpoint => Unchanged,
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
    GovernanceProposalRecorded => Unapplied,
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
    OutletRemoved => Applied,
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
/// reaches its decoder and is refused with a payload or header error naming
/// it.
#[test]
fn every_event_type_takes_the_outcome_the_table_gives() -> TestResult {
    assert_eq!(LEAF_OUTCOMES.len(), 79);
    for &(event_type, outcome) in LEAF_OUTCOMES {
        assert_eq!(expected_outcome(event_type), outcome);
        let mut state = threshold_roster()?;
        let before = state.clone();
        let leaf = leaf(event_type, 3, EventPayload { data: vec![0xc1] })?;
        match outcome {
            LeafOutcome::Applied => {
                let err = refuse(&mut state, &leaf)?;
                assert!(
                    matches!(
                        err,
                        GovernanceStateError::Payload { event_type: refused, .. }
                            | GovernanceStateError::OutletHeader { event_type: refused, .. }
                            if refused == event_type
                    ),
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
        registered(4, &header("search", 0)?)?,
        updated(4, &header("search", 1)?)?,
        removed(4, "search")?,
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
        ContextMode::Encrypted,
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
            ContextMode::Encrypted,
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

// ---------------------------------------------------------------------------
// Outlet leaves (RCTX-062 criterion 13)
// ---------------------------------------------------------------------------

/// The header of the fixture outlet terms under `outlet_id` and
/// `registered_at`, signed with a zero signature: the state verifies no
/// signature (spec 07 §7.3.1.1, "With an outlet change").
fn header(outlet_id: &str, registered_at: u64) -> BoxResult<OutletRegistrationHeader> {
    let mut terms = outlet_registration();
    terms.outlet_id = outlet_id.into();
    terms.registered_at = registered_at;
    let context = OutletContext::Genesis(HeldGenesisOutletTerm::for_testing([0; 32], [0; 32]));
    Ok(UnsignedOutletRegistration::new(terms, &context, [0; 32])?
        .with_signature([0; 64])
        .header())
}

/// An `OutletRegistered` leaf, whose payload bytes are the header's.
fn registered(sequence: u64, header: &OutletRegistrationHeader) -> BoxResult<Event> {
    leaf(
        EventType::OutletRegistered,
        sequence,
        EventPayload {
            data: header.encode(),
        },
    )
}

/// An `OutletUpdated` leaf, whose payload bytes are the header's.
fn updated(sequence: u64, header: &OutletRegistrationHeader) -> BoxResult<Event> {
    leaf(
        EventType::OutletUpdated,
        sequence,
        EventPayload {
            data: header.encode(),
        },
    )
}

/// An `OutletRemoved` leaf `[outlet_id]`.
fn removed(sequence: u64, outlet_id: &str) -> BoxResult<Event> {
    leaf(
        EventType::OutletRemoved,
        sequence,
        encode_payload(&OutletRemovedPayload {
            outlet_id: outlet_id.to_owned(),
        })?,
    )
}

/// The roster with the `search` outlet registered at 3.
fn with_search() -> BoxResult<GovernanceState> {
    let mut state = roster(majority())?;
    state.fold(&registered(3, &header("search", 0)?)?)?;
    Ok(state)
}

#[test]
fn an_outlet_registered_leaf_adds_its_header() -> TestResult {
    let mut state = roster(majority())?;
    let before = governance_state_hash(&state);
    let search = header("search", 0)?;
    state.fold(&registered(3, &search)?)?;
    assert_eq!(
        state.outlets(),
        &BTreeMap::from([("search".to_owned(), search)])
    );
    assert_ne!(governance_state_hash(&state), before);
    Ok(())
}

#[test]
fn an_outlet_updated_leaf_replaces_the_header() -> TestResult {
    let mut state = with_search()?;
    let before = governance_state_hash(&state);
    let newer = header("search", 1)?;
    state.fold(&updated(4, &newer)?)?;
    assert_eq!(
        state.outlets(),
        &BTreeMap::from([("search".to_owned(), newer)])
    );
    assert_ne!(governance_state_hash(&state), before);
    Ok(())
}

#[test]
fn an_outlet_removed_leaf_removes_the_outlet() -> TestResult {
    let genesis_hash = governance_state_hash(&roster(majority())?);
    let mut state = with_search()?;
    state.fold(&removed(4, "search")?)?;
    assert!(state.outlets().is_empty());
    assert_eq!(governance_state_hash(&state), genesis_hash);
    Ok(())
}

#[test]
fn an_outlet_registered_for_a_held_outlet_is_refused() -> TestResult {
    let mut state = with_search()?;
    let err = refuse(&mut state, &registered(4, &header("search", 1)?)?)?;
    assert!(
        matches!(&err, GovernanceStateError::OutletAlreadyRegistered),
        "{err}"
    );
    Ok(())
}

#[test]
fn an_outlet_leaf_whose_payload_is_not_a_header_is_refused() -> TestResult {
    let mut trailing = header("search", 1)?.encode();
    trailing.push(0x00);
    for event_type in [EventType::OutletRegistered, EventType::OutletUpdated] {
        for data in [vec![0xc1], trailing.clone()] {
            let mut state = with_search()?;
            let err = refuse(&mut state, &leaf(event_type, 4, EventPayload { data })?)?;
            assert!(
                matches!(err, GovernanceStateError::OutletHeader { event_type: refused, .. } if refused == event_type),
                "{event_type:?}: {err}"
            );
        }
    }
    Ok(())
}

#[test]
fn an_outlet_updated_for_an_unheld_outlet_is_refused() -> TestResult {
    let mut state = with_search()?;
    let err = refuse(&mut state, &updated(4, &header("other", 1)?)?)?;
    assert!(
        matches!(
            &err,
            GovernanceStateError::OutletNotRegistered {
                event_type: EventType::OutletUpdated,
            }
        ),
        "{err}"
    );
    Ok(())
}

#[test]
fn an_outlet_update_that_is_not_newer_is_refused() -> TestResult {
    let mut state = roster(majority())?;
    state.fold(&registered(3, &header("search", 5)?)?)?;
    for registered_at in [5, 4] {
        let err = refuse(&mut state, &updated(4, &header("search", registered_at)?)?)?;
        assert!(
            matches!(
                err,
                GovernanceStateError::OutletUpdate(OutletUpdateError::NotNewer {
                    replaced: 5,
                    replacing,
                }) if replacing == registered_at
            ),
            "{registered_at}: {err}"
        );
    }
    Ok(())
}

#[test]
fn an_outlet_removed_for_an_unheld_outlet_is_refused() -> TestResult {
    let mut state = with_search()?;
    let err = refuse(&mut state, &removed(4, "other")?)?;
    assert!(
        matches!(
            &err,
            GovernanceStateError::OutletNotRegistered {
                event_type: EventType::OutletRemoved,
            }
        ),
        "{err}"
    );
    Ok(())
}

#[test]
fn an_outlet_removed_whose_payload_does_not_decode_is_refused() -> TestResult {
    let mut trailing = encode_payload(&OutletRemovedPayload {
        outlet_id: "search".to_owned(),
    })?
    .data;
    trailing.push(0x00);
    // `[outlet_id, 1]`: fixarray(2), fixstr(6) "search", 1.
    let two = vec![0x92, 0xa6, b's', b'e', b'a', b'r', b'c', b'h', 0x01];
    for data in [vec![0xc1], two, trailing] {
        let mut state = with_search()?;
        let err = refuse(
            &mut state,
            &leaf(EventType::OutletRemoved, 4, EventPayload { data })?,
        )?;
        assert!(
            matches!(
                err,
                GovernanceStateError::Payload {
                    event_type: EventType::OutletRemoved,
                    ..
                }
            ),
            "{err}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The governance state value (RCTX-062 criteria 2 and 3)
// ---------------------------------------------------------------------------

/// Vector 111's member operator.
const V111_MEMBER: &str = "scp:cqsrn5g3cgztf3ele3c4eqlsnztjsp46i42ytpgqx77qomkdzvaa";
/// Vector 111's admin operator.
const V111_ADMIN: &str = "scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq";

/// Vector 111's genesis outlet header (`25-test-vectors.md` §25, "Vector
/// 111: the founding region").
const V111_HEADER: &str = concat!(
    "9faa6b61742d6f75746c6574000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248",
    "e5daef9b98eacd3165fd9a87d9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b",
    "77357337327568726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e95db0188",
    "f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076cea",
    "f246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4cf0bff",
    "d069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d504",
    "18c4012d6db1c44063b2a1163e0253627a3a5a40c2b0c9fbcc4ed9c4eb1aafa84135034688892a8252f13c2d841beaa5",
    "3508bcbc8d4e8ae0b99776d6767bc369ccd4002ce2231404",
);

/// Vector 111's `governance_state` (`25-test-vectors.md`), the printed lines
/// joined.
const V111_STATE: &str = concat!(
    r#"{"members":[["scp:cqsrn5g3cgztf3ele3c4eqlsnztjsp46i42ytpgqx77qomkdzvaa","member"],["scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnj"#,
    r#"tmaot5s5eoiq","admin"]],"memory_scope":"Full","node_list":null,"outlet_policy":{"rules":[]},"outlets":["9faa6b61742d6f75746c6574"#,
    r#"000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5daef9b98eacd3165fd9a87d9387363703a69716f6f636d79616935"#,
    r#"6c6a377a3267626d32697169666170706f75626b77357337327568726e6a746d616f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e"#,
    r#"95db0188f8b30b9adde7bf2ec42038a09a6a8f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076ceaf246b6003d9c2680a2b4cf0b"#,
    r#"ffd069805902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdce6553f100c4209ab5bf02a10a"#,
    r#"4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1c44063b2a1163e0253627a3a5a40c2b0c9fbcc4ed9c4eb1aafa84135034688892a8252f13c2d"#,
    r#"841beaa53508bcbc8d4e8ae0b99776d6767bc369ccd4002ce2231404"],"pseudonym_rotation":null,"roles":[],"ttl_deadline":1700003600,"ucan_"#,
    r#"revocations":[],"voters":["scp:iqoocmyai5lj7z2gbm2iqifappoubkw5s72uhrnjtmaot5s5eoiq"]}"#,
);

/// Vector 111's `governance_state_hash`.
const V111_STATE_HASH: &str = "5fc141b6d2d60148017f1c06f3fd5fa2296e24d0c67c75773bd32d49bc869a19";

/// The criterion-3 fixture's value, written from the member definitions of
/// `05-contexts.md` §5.13.3 "Governance state" by python3.12, with Vector
/// 111's header as `outlets`' one entry and [`fixture_node_list`] as
/// `node_list`: the ten-member object.
const FIXTURE_STATE: &str = concat!(
    r#"{"members":[["scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpreyqfa","admin"],["scp:ykcz3x3dycn"#,
    r#"tc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja","payer"]],"memory_scope":"Ephemeral","node_list":{"boot"#,
    r#"strap":["ws://8.8.8.8/scp/v1"],"entries":["wss://1.1.1.1/scp/v1","wss://node1.example.com/scp/v1","#,
    r#""wss://node2.example.com/scp/v1"]},"outlet_policy":{"rules":[{"capabilities_any":[],"changes":[],""#,
    r#"dynamic_price":false,"kinds":["Action"],"operator_not_in":null,"payee_differs":false,"price_above""#,
    r#":null,"reads_any":0,"requires":"Vote","updated_fields":[]},{"capabilities_any":[],"changes":[],"dy"#,
    r#"namic_price":false,"kinds":[],"operator_not_in":null,"payee_differs":false,"price_above":null,"rea"#,
    r#"ds_any":1,"requires":{"Role":["admin"]},"updated_fields":[]}]},"outlets":["9faa6b61742d6f75746c657"#,
    r#"4000190aa4b4154206f75746c6574c420b65ee975384f57bf2b393f2a06d36b9b3255a248e5daef9b98eacd3165fd9a87d"#,
    r#"9387363703a69716f6f636d796169356c6a377a3267626d32697169666170706f75626b77357337327568726e6a746d616"#,
    r#"f74357335656f6971c420eb5636a040c9238c5cbe265793ee6ef75072f37e95db0188f8b30b9adde7bf2ec42038a09a6a8"#,
    r#"f4f8ee81afb5caabc21e2767ce86e317b64b31cd91ca00259c988b8c4209e076ceaf246b6003d9c2680a2b4cf0bffd0698"#,
    r#"05902b0b5edeebf49039fe4bdc0c4209e076ceaf246b6003d9c2680a2b4cf0bffd069805902b0b5edeebf49039fe4bdce6"#,
    r#"553f100c4209ab5bf02a10a4454e75b4ae46e36190d456fb0e4bd3bb550d50418c4012d6db1c44063b2a1163e0253627a3"#,
    r#"a5a40c2b0c9fbcc4ed9c4eb1aafa84135034688892a8252f13c2d841beaa53508bcbc8d4e8ae0b99776d6767bc369ccd40"#,
    r#"02ce2231404"],"pseudonym_rotation":{"interval_secs":86400,"on_membership_change":true},"roles":[[""#,
    r#"payer",["governance:vote","payments:read"]],["voter",["governance:vote","messages:read"]]],"ttl_de"#,
    r#"adline":1000,"ucan_revocations":[],"voters":["scp:flrkfgy6ehrwj35ay57p36ldffarlcmh2mj7smr7rauyvpre"#,
    r#"yqfa","scp:ykcz3x3dycntc6lkxzbe3nixvd7w5c37riaowlh26lczdnc5vmja"]}"#,
);

/// The SHA-256 of [`FIXTURE_STATE`], computed by python3.12 hashlib.
const FIXTURE_STATE_HASH: &str = "5d8505101a54121fa90155da0c60ae22a46ebb4dcea344d4259dbd9420faf142";

/// Vector 111's ten ceiling entries.
fn v111_ceiling() -> BoxResult<CapabilityCeiling> {
    let entries = [
        "governance:propose",
        "governance:vote",
        "member:invite",
        "member:remove",
        "messages:read",
        "messages:write",
        "metadata:edit",
        "outlet:call:*",
        "outlet:query:*",
        "role:assign",
    ]
    .into_iter()
    .map(|name| Capability::new(name).ok_or(name))
    .collect::<Result<Vec<_>, _>>()?;
    Ok(CapabilityCeiling::new(entries))
}

/// Vector 111's position-2 state: genesis, then `ContextCreated`, the
/// genesis outlet's `OutletRegistered`, and the two founding `MemberJoined`
/// leaves, at sequences 0 to 3.
fn v111_state() -> BoxResult<GovernanceState> {
    let genesis = GenesisGovernance {
        mode: ContextMode::Encrypted,
        custom_roles: Vec::new(),
        ceiling: v111_ceiling()?,
        model: single_admin(V111_ADMIN),
        economic_policy: None,
        pseudonym_rotation: None,
        memory_scope: MemoryScope::Full,
        ttl_deadline: Some(1_700_003_600),
        outlet_policy: no_outlet_policy(),
        node_list: None,
    };
    Ok(GovernanceState::from_leaves(
        genesis,
        &[
            leaf(
                EventType::ContextCreated,
                0,
                EventPayload { data: Vec::new() },
            )?,
            leaf(
                EventType::OutletRegistered,
                1,
                EventPayload {
                    data: hex::decode(V111_HEADER)?,
                },
            )?,
            joined(2, V111_MEMBER, "member")?,
            joined(3, V111_ADMIN, "admin")?,
        ],
    )?)
}

/// An outlet registration rule with every condition empty but `kinds` and
/// `reads_any`.
fn rule(
    kinds: Vec<OutletKind>,
    reads_any: ContextReadAreas,
    requires: OutletApproval,
) -> OutletRegistrationRule {
    OutletRegistrationRule {
        changes: Vec::new(),
        updated_fields: Vec::new(),
        kinds,
        reads_any,
        capabilities_any: Vec::new(),
        price_above: None,
        payee_differs: false,
        dynamic_price: false,
        operator_not_in: None,
        requires,
    }
}

/// The custom role `payer`: `GovernanceVote` and the custom
/// `payments:read`, whose §5.3.1.1 colon form has one colon.
fn payer_role() -> RoleDefinition {
    RoleDefinition {
        name: "payer".to_owned(),
        capabilities: HashSet::from([
            Capability::GovernanceVote,
            Capability::Custom("payments:read".to_owned()),
        ]),
    }
}

/// The fixture's pseudonym rotation policy, with both triggers set.
const FIXTURE_ROTATION: PseudonymRotationPolicy = PseudonymRotationPolicy {
    interval_secs: Some(86_400),
    on_membership_change: true,
};

/// The fixture's node list: three entries, one a public address literal,
/// and one `ws` bootstrap URL.
fn fixture_node_list() -> BoxResult<NodeList> {
    Ok(NodeList::new(
        &[
            "wss://1.1.1.1/scp/v1".to_owned(),
            "wss://node1.example.com/scp/v1".to_owned(),
            "wss://node2.example.com/scp/v1".to_owned(),
        ],
        &["ws://8.8.8.8/scp/v1".to_owned()],
    )?)
}

/// The criterion-3 fixture, every member of its value in a form other than
/// the default but `ucan_revocations`, which no leaf fills until the
/// `TokenRevoked` step exists: genesis under `Majority` over [`ceiling`]
/// and `payments:read`, with the `voter` and `payer` custom roles, the
/// pseudonym rotation policy [`FIXTURE_ROTATION`], the node list
/// [`fixture_node_list`] and a policy of a vote rule for Action headers and
/// an `admin` rule for headers that read `MESSAGES`; then A joins as `admin`, B as `payer`, and Vector 111's
/// outlet is registered.
fn fixture_state() -> BoxResult<GovernanceState> {
    let mut values = genesis(majority());
    values.ceiling = CapabilityCeiling::new(
        ceiling()
            .iter()
            .cloned()
            .chain([Capability::Custom("payments:read".to_owned())]),
    );
    values.custom_roles.push(payer_role());
    values.pseudonym_rotation = Some(FIXTURE_ROTATION);
    values.node_list = Some(fixture_node_list()?);
    values.outlet_policy = OutletRegistrationPolicy::try_new(vec![
        rule(
            Vec::new(),
            ContextReadAreas::MESSAGES,
            OutletApproval::Role {
                roles: vec!["admin".to_owned()],
            },
        ),
        rule(
            vec![OutletKind::Action],
            ContextReadAreas::NONE,
            OutletApproval::Vote,
        ),
    ])?;
    Ok(GovernanceState::from_leaves(
        values,
        &[
            joined(0, A, "admin")?,
            joined(1, B, "payer")?,
            leaf(
                EventType::OutletRegistered,
                2,
                EventPayload {
                    data: hex::decode(V111_HEADER)?,
                },
            )?,
        ],
    )?)
}

#[test]
fn the_vector_111_governance_state_and_hash_are_pinned() -> TestResult {
    let state = v111_state()?;
    assert_eq!(
        std::str::from_utf8(state.governance_state_value())?,
        V111_STATE
    );
    assert_eq!(hex::encode(governance_state_hash(&state)), V111_STATE_HASH);
    let value = GovernanceStateValue::decode(V111_STATE.as_bytes())?;
    assert_eq!(value.as_bytes(), V111_STATE.as_bytes());
    assert_eq!(hex::encode(value.hash()), V111_STATE_HASH);
    Ok(())
}

#[test]
fn the_governance_state_value_of_the_fixture_is_pinned() -> TestResult {
    let state = fixture_state()?;
    assert_eq!(
        std::str::from_utf8(state.governance_state_value())?,
        FIXTURE_STATE
    );
    assert_eq!(
        hex::encode(governance_state_hash(&state)),
        FIXTURE_STATE_HASH
    );
    Ok(())
}

/// The fixture's value with `edit` applied to its JSON, in RFC 8785 form,
/// so only the edit differs from the fixture's bytes.
fn edited(edit: impl FnOnce(&mut serde_json::Value)) -> BoxResult<Vec<u8>> {
    let mut value: serde_json::Value = serde_json::from_str(FIXTURE_STATE)?;
    edit(&mut value);
    Ok(crate::jcs::to_vec(&value, crate::jcs::IntegerBound::Safe)?)
}

/// The array at `pointer` in `value`.
fn array<'a>(value: &'a mut serde_json::Value, pointer: &str) -> &'a mut Vec<serde_json::Value> {
    match value.pointer_mut(pointer) {
        Some(serde_json::Value::Array(list)) => list,
        other => unreachable!("{pointer} is an array in the fixture: {other:?}"),
    }
}

/// Decodes `bytes` and returns the refusal.
fn decode_error(bytes: &[u8]) -> BoxResult<GovernanceStateValueError> {
    match GovernanceStateValue::decode(bytes) {
        Ok(_) => Err("the value decoded".into()),
        Err(err) => Ok(err),
    }
}

#[test]
fn a_value_repeating_a_member_is_refused() -> TestResult {
    let bytes = edited(|value| {
        let members = array(value, "/members");
        members.insert(0, members[0].clone());
    })?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Repeated {
            list: ValueList::Members
        }
    );
    Ok(())
}

#[test]
fn a_value_with_members_out_of_order_is_refused() -> TestResult {
    let bytes = edited(|value| array(value, "/members").reverse())?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Order {
            list: ValueList::Members
        }
    );
    Ok(())
}

#[test]
fn a_value_repeating_a_voter_is_refused() -> TestResult {
    let bytes = edited(|value| array(value, "/voters").push(serde_json::json!(B)))?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Repeated {
            list: ValueList::Voters
        }
    );
    Ok(())
}

#[test]
fn a_value_with_voters_out_of_order_is_refused() -> TestResult {
    let bytes = edited(|value| array(value, "/voters").reverse())?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Order {
            list: ValueList::Voters
        }
    );
    Ok(())
}

#[test]
fn a_value_repeating_a_role_name_is_refused() -> TestResult {
    let bytes = edited(|value| {
        let roles = array(value, "/roles");
        roles.insert(1, roles[0].clone());
    })?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Repeated {
            list: ValueList::Roles
        }
    );
    Ok(())
}

#[test]
fn a_value_with_roles_out_of_order_is_refused() -> TestResult {
    let bytes = edited(|value| {
        array(value, "/roles").push(serde_json::json!(["reviewer", ["messages:read"]]));
    })?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Order {
            list: ValueList::Roles
        }
    );
    Ok(())
}

#[test]
fn a_value_repeating_a_capability_is_refused() -> TestResult {
    let bytes = edited(|value| {
        array(value, "/roles/0/1").push(serde_json::json!("payments:read"));
    })?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Repeated {
            list: ValueList::Capabilities
        }
    );
    Ok(())
}

#[test]
fn a_value_with_capabilities_out_of_order_is_refused() -> TestResult {
    let bytes = edited(|value| array(value, "/roles/0/1").reverse())?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::Order {
            list: ValueList::Capabilities
        }
    );
    Ok(())
}

#[test]
fn joining_leaving_and_a_vote_granting_role_change_each_change_the_hash() -> TestResult {
    let mut state = roster(majority())?;
    let mut hash = governance_state_hash(&state);
    state.fold(&joined(3, D, "member")?)?;
    assert_ne!(governance_state_hash(&state), hash, "MemberJoined");
    hash = governance_state_hash(&state);
    state.fold(&left(4, D, "member")?)?;
    assert_ne!(governance_state_hash(&state), hash, "MemberLeft");
    hash = governance_state_hash(&state);
    assert!(!state.voters().contains(&B));
    state.fold(&executed(5, 1, &change_role(B, "voter"))?)?;
    assert!(state.voters().contains(&B));
    assert_ne!(governance_state_hash(&state), hash, "ChangeRole");
    hash = governance_state_hash(&state);
    state.fold(&executed(
        6,
        2,
        &GovernanceAction::ModifyPseudonymRotationPolicy {
            new_policy: Some(FIXTURE_ROTATION),
        },
    )?)?;
    assert!(
        std::str::from_utf8(state.governance_state_value())?.contains(
            r#""pseudonym_rotation":{"interval_secs":86400,"on_membership_change":true}"#
        )
    );
    assert_ne!(
        governance_state_hash(&state),
        hash,
        "ModifyPseudonymRotationPolicy"
    );
    Ok(())
}

#[test]
fn a_member_reset_leaves_the_hash_unchanged() -> TestResult {
    let mut state = roster(majority())?;
    let value = state.governance_state_value().to_vec();
    let hash = governance_state_hash(&state);
    state.fold(&reset(3, B)?)?;
    state.fold(&requested_reset(4, C, 1)?)?;
    assert_eq!(state.governance_state_value(), value.as_slice());
    assert_eq!(governance_state_hash(&state), hash);
    Ok(())
}

#[test]
fn threshold_eligible_voters_are_the_signers_that_voters_names() -> TestResult {
    // D is a signer and no member, so no voter; C and A are voters and no
    // signers; the eligible set differs from both.
    let state = roster(threshold(&[D, B], 1))?;
    assert_eq!(state.voters(), vec![C, A, B]);
    assert_eq!(state.eligible_voters(), vec![B]);
    let state = roster(majority())?;
    assert_eq!(state.eligible_voters(), state.voters());
    Ok(())
}

#[test]
fn a_leaf_that_leaves_no_value_form_is_refused() -> TestResult {
    const PAST_SAFE: u64 = 1 << 53;
    let mut state = roster(majority())?;
    let err = refuse(&mut state, &ttl_extended(3, TTL, PAST_SAFE)?)?;
    assert!(
        matches!(
            err,
            GovernanceStateError::ValueForm(GovernanceStateValueError::NoRfc8785Form(_))
        ),
        "TtlExtended: {err}"
    );
    // The other integer of the value, `interval_secs`, reaches the state
    // only in `action_bytes`, whose decoder refuses an integer past 2^53 − 1
    // first, so no executed action leaves the value without a form.
    let rotation = |interval: u64| {
        executed_raw(
            3,
            "",
            "ModifyPseudonymRotationPolicy",
            1,
            format!(
                r#"{{"ModifyPseudonymRotationPolicy":{{"new_policy":{{"interval_secs":{interval},"on_membership_change":false}}}}}}"#
            )
            .into_bytes(),
        )
    };
    state.clone().fold(&rotation(PAST_SAFE - 1)?)?;
    let err = refuse(&mut state, &rotation(PAST_SAFE)?)?;
    assert!(
        matches!(err, GovernanceStateError::Action(_)),
        "ModifyPseudonymRotationPolicy: {err}"
    );
    Ok(())
}

#[test]
fn genesis_refuses_a_value_with_no_rfc_8785_form() {
    let mut values = genesis(majority());
    values.ttl_deadline = Some(1 << 53);
    assert!(matches!(
        GovernanceState::genesis(values),
        Err(GovernanceStateError::ValueForm(
            GovernanceStateValueError::NoRfc8785Form(_)
        ))
    ));
}

#[test]
fn a_value_that_is_not_the_nine_member_object_is_refused() -> TestResult {
    let typed = FIXTURE_STATE.replace(r#""ttl_deadline":1000"#, r#""ttl_deadline":"1""#);
    let tenth = edited(|value| {
        if let serde_json::Value::Object(members) = value {
            members.insert("read_bans".to_owned(), serde_json::json!([]));
        }
    })?;
    for (bytes, category) in [
        (b"not json".to_vec(), serde_json::error::Category::Syntax),
        (typed.into_bytes(), serde_json::error::Category::Data),
        (tenth, serde_json::error::Category::Data),
    ] {
        let err = decode_error(&bytes)?;
        assert!(
            matches!(err, GovernanceStateValueError::Json { category: refused, .. } if refused == category),
            "{err}"
        );
    }
    Ok(())
}

#[test]
fn a_value_missing_a_nullable_member_is_refused() -> TestResult {
    let bytes = FIXTURE_STATE.replace(r#""ttl_deadline":1000,"#, "");
    assert_ne!(bytes, FIXTURE_STATE);
    assert_eq!(
        decode_error(bytes.as_bytes())?,
        GovernanceStateValueError::NonCanonical
    );
    Ok(())
}

#[test]
fn a_non_canonical_value_is_refused() -> TestResult {
    let voters_first = {
        let at = FIXTURE_STATE
            .find(r#","voters":"#)
            .ok_or("the fixture holds voters")?;
        let voters = &FIXTURE_STATE[at + 1..FIXTURE_STATE.len() - 1];
        format!("{{{voters},{}}}", &FIXTURE_STATE[1..at])
    };
    let spaced = FIXTURE_STATE.replacen('{', "{ ", 1);
    let upper = V111_STATE.replace(V111_HEADER, &V111_HEADER.to_ascii_uppercase());
    for bytes in [voters_first, spaced, upper] {
        assert_eq!(
            decode_error(bytes.as_bytes())?,
            GovernanceStateValueError::NonCanonical,
            "{bytes}"
        );
    }
    Ok(())
}

#[test]
fn a_value_with_an_integer_past_the_i_json_range_is_refused() -> TestResult {
    let bytes = FIXTURE_STATE.replace(
        r#""ttl_deadline":1000"#,
        r#""ttl_deadline":9007199254740992"#,
    );
    let err = decode_error(bytes.as_bytes())?;
    assert!(
        matches!(err, GovernanceStateValueError::NoRfc8785Form(_)),
        "{err}"
    );
    Ok(())
}

#[test]
fn a_value_with_a_malformed_identifier_is_refused() -> TestResult {
    let member = FIXTURE_STATE.replacen(A, SHORT, 1);
    let voter = FIXTURE_STATE.replace(
        &format!(r#""voters":["{A}","{B}"]"#),
        &format!(r#""voters":["{A}","{SHORT}"]"#),
    );
    assert_ne!(voter, FIXTURE_STATE);
    for (bytes, list, index) in [
        (member, ValueList::Members, 0),
        (voter, ValueList::Voters, 1),
    ] {
        assert_eq!(
            decode_error(bytes.as_bytes())?,
            GovernanceStateValueError::Identifier { list, index }
        );
    }
    Ok(())
}

#[test]
fn a_value_with_a_non_canonical_capability_is_refused() -> TestResult {
    // `roles` is `[["payer",["governance:vote","payments:read"]],
    // ["voter",["governance:vote","messages:read"]]]`.
    for (from, to, role, index) in [
        ("governance:vote", "GovernanceVote", 0, 0),
        ("messages:read", "messages:Read", 1, 1),
        ("payments:read", "custom:payments:read", 0, 1),
    ] {
        let bytes = FIXTURE_STATE.replace(&format!(r#""{from}""#), &format!(r#""{to}""#));
        assert_ne!(bytes, FIXTURE_STATE);
        assert_eq!(
            decode_error(bytes.as_bytes())?,
            GovernanceStateValueError::Capability { role, index },
            "{to}"
        );
    }
    Ok(())
}

/// The fixture's value with `outlets` replaced by `entries`.
fn with_outlets(entries: &[String]) -> BoxResult<Vec<u8>> {
    edited(|value| {
        *array(value, "/outlets") = entries.iter().map(|e| serde_json::json!(e)).collect();
    })
}

#[test]
fn a_value_with_outlet_text_that_is_not_hex_is_refused() -> TestResult {
    for entry in ["zz", "abc"] {
        assert_eq!(
            decode_error(&with_outlets(&[entry.to_owned()])?)?,
            GovernanceStateValueError::OutletHex { index: 0 },
            "{entry}"
        );
    }
    Ok(())
}

#[test]
fn a_value_with_an_outlet_that_is_not_a_header_is_refused() -> TestResult {
    let search = hex::encode(header("search", 0)?.encode());
    let err = decode_error(&with_outlets(&[search, "00".to_owned()])?)?;
    assert!(
        matches!(
            err,
            GovernanceStateValueError::OutletHeader { index: 1, .. }
        ),
        "{err}"
    );
    Ok(())
}

#[test]
fn a_value_repeating_an_outlet_is_refused() -> TestResult {
    let first = hex::encode(header("search", 0)?.encode());
    let second = hex::encode(header("search", 1)?.encode());
    assert_eq!(
        decode_error(&with_outlets(&[first, second])?)?,
        GovernanceStateValueError::Repeated {
            list: ValueList::Outlets
        }
    );
    Ok(())
}

#[test]
fn a_value_with_outlets_out_of_order_is_refused() -> TestResult {
    let longer = hex::encode(header("search2", 0)?.encode());
    let shorter = hex::encode(header("search", 0)?.encode());
    assert_eq!(
        decode_error(&with_outlets(&[longer, shorter])?)?,
        GovernanceStateValueError::Order {
            list: ValueList::Outlets
        }
    );
    Ok(())
}

/// The text form of the UCAN `CIDv1` (DAG-CBOR, SHA-256) whose digest
/// starts with `first` and is otherwise zero.
fn cid_text(first: u8) -> String {
    let mut raw = vec![0x01, 0x71, 0x12, 0x20, first];
    raw.resize(36, 0);
    format!(
        "b{}",
        data_encoding::BASE32_NOPAD
            .encode(&raw)
            .to_ascii_lowercase()
    )
}

/// The fixture's value with `ucan_revocations` replaced by `entries`.
fn with_revocations(entries: &[String]) -> BoxResult<Vec<u8>> {
    edited(|value| {
        *array(value, "/ucan_revocations") = entries.iter().map(|e| serde_json::json!(e)).collect();
    })
}

#[test]
fn a_value_with_a_malformed_cid_is_refused() -> TestResult {
    let good = cid_text(0);
    assert_eq!(good.len(), 59);
    let base32 = |raw: &[u8]| {
        format!(
            "b{}",
            data_encoding::BASE32_NOPAD.encode(raw).to_ascii_lowercase()
        )
    };
    let mut trailing_bits = good.clone();
    // The last character carries three bits of the last byte and two
    // padding bits; `b` (1) sets a padding bit.
    trailing_bits.replace_range(58.., "b");
    let malformed = [
        good.replacen('b', "B", 1),
        format!("b{}", good[1..].to_ascii_uppercase()),
        good.replacen('a', "1", 1),
        base32(&[0; 35]),
        base32(&[0; 37]),
        // A raw-codec (`0x55`) CID, which no UCAN CID is.
        base32(&[[0x01, 0x55, 0x12, 0x20].as_slice(), &[0; 32]].concat()),
        base32(&[0; 36]),
        trailing_bits,
    ];
    for text in malformed {
        assert_eq!(
            decode_error(&with_revocations(std::slice::from_ref(&text))?)?,
            GovernanceStateValueError::UcanCid { index: 0 },
            "{text}"
        );
    }
    let accepted = with_revocations(&[good])?;
    assert_eq!(
        GovernanceStateValue::decode(&accepted)?.as_bytes(),
        accepted
    );
    Ok(())
}

#[test]
fn a_value_repeating_a_revocation_is_refused() -> TestResult {
    assert_eq!(
        decode_error(&with_revocations(&[cid_text(0), cid_text(0)])?)?,
        GovernanceStateValueError::Repeated {
            list: ValueList::UcanRevocations
        }
    );
    Ok(())
}

#[test]
fn revocations_order_by_text_not_by_raw_bytes() -> TestResult {
    // Raw `…20 00…` sorts below `…20 1a…`; their texts sort the other way.
    let (low_raw, high_raw) = (cid_text(0x00), cid_text(0x1a));
    assert!(low_raw > high_raw);
    assert_eq!(
        decode_error(&with_revocations(&[low_raw.clone(), high_raw.clone()])?)?,
        GovernanceStateValueError::Order {
            list: ValueList::UcanRevocations
        }
    );
    let by_text = with_revocations(&[high_raw, low_raw])?;
    assert_eq!(GovernanceStateValue::decode(&by_text)?.as_bytes(), by_text);
    Ok(())
}

#[test]
fn a_value_with_a_misordered_policy_is_refused() -> TestResult {
    let bytes = edited(|value| array(value, "/outlet_policy/rules").reverse())?;
    let err = decode_error(&bytes)?;
    assert!(
        matches!(
            err,
            GovernanceStateValueError::Json {
                category: serde_json::error::Category::Data,
                ..
            }
        ),
        "{err}"
    );
    Ok(())
}

#[test]
fn a_state_value_decodes_to_itself() -> TestResult {
    let mut two_outlets = roster(majority())?;
    // Header bytes order `b` before `ab`, because a header's length byte
    // precedes its `outlet_id`; the value orders `ab` first.
    let (short, long) = (header("b", 0)?, header("ab", 0)?);
    assert!(short.encode() < long.encode());
    two_outlets.fold(&registered(3, &short)?)?;
    two_outlets.fold(&registered(4, &long)?)?;
    let expected_outlets = format!(
        r#""outlets":["{}","{}"]"#,
        hex::encode(long.encode()),
        hex::encode(short.encode())
    );
    assert!(std::str::from_utf8(two_outlets.governance_state_value())?.contains(&expected_outlets));
    for state in [v111_state()?, fixture_state()?, two_outlets] {
        let bytes = state.governance_state_value();
        let value = GovernanceStateValue::decode(bytes)?;
        assert_eq!(value.as_bytes(), bytes);
        assert_eq!(value.hash(), governance_state_hash(&state));
    }
    Ok(())
}

#[test]
fn a_capability_reads_as_its_section_5_3_1_1_colon_form() {
    let payments = Capability::Custom("payments:read".to_owned());
    assert_eq!(payments.name(), "payments:read");
    assert_eq!(canonical_capability("payments:read"), Some(payments));
    assert_eq!(canonical_capability("custom:payments:read"), None);
    assert_eq!(
        canonical_capability("governance:vote"),
        Some(Capability::GovernanceVote)
    );
}

/// Genesis with the custom role `reader` holding `capabilities`, over the
/// fixture ceiling and `outlet:query:*`.
fn genesis_with_reader(
    capabilities: HashSet<Capability>,
) -> Result<GovernanceState, GovernanceStateError> {
    let mut values = genesis(majority());
    values.ceiling = CapabilityCeiling::new(
        ceiling()
            .iter()
            .cloned()
            .chain([Capability::OutletQueryAll]),
    );
    values.custom_roles.push(RoleDefinition {
        name: "reader".to_owned(),
        capabilities,
    });
    GovernanceState::genesis(values)
}

/// Asserts that genesis refuses the `reader` role for holding `refused`.
fn refused_reader(capabilities: HashSet<Capability>, refused: &[Capability]) {
    let err = genesis_with_reader(capabilities);
    assert!(
        matches!(
            &err,
            Err(GovernanceStateError::Role(RoleError::NonCanonicalCapability { role, capability }))
                if role == "reader" && refused.contains(capability)
        ),
        "{err:?}"
    );
}

#[test]
fn genesis_refuses_a_role_capability_whose_colon_form_names_no_capability() -> TestResult {
    let search = Capability::OutletQuery("Search".to_owned());
    refused_reader(HashSet::from([search.clone()]), &[search]);
    genesis_with_reader(HashSet::from([Capability::OutletQuery(
        "search".to_owned(),
    )]))?;
    Ok(())
}

#[test]
fn genesis_refuses_a_role_holding_two_capabilities_of_one_colon_form() -> TestResult {
    let star = Capability::OutletQuery("*".to_owned());
    // `OutletQuery("*")` reads back as `OutletQueryAll`, so it is the one
    // refused, alone or beside `OutletQueryAll`.
    refused_reader(HashSet::from([star.clone()]), std::slice::from_ref(&star));
    refused_reader(
        HashSet::from([star.clone(), Capability::OutletQueryAll]),
        &[star],
    );
    genesis_with_reader(HashSet::from([Capability::OutletQueryAll]))?;
    Ok(())
}

#[test]
fn a_value_with_an_invalid_pseudonym_rotation_policy_is_refused() -> TestResult {
    for policy in [
        serde_json::json!({"interval_secs": 599, "on_membership_change": true}),
        serde_json::json!({"interval_secs": null, "on_membership_change": false}),
    ] {
        let bytes = edited(|value| value["pseudonym_rotation"] = policy.clone())?;
        let err = decode_error(&bytes)?;
        assert!(
            matches!(
                err,
                GovernanceStateValueError::Json {
                    category: serde_json::error::Category::Data,
                    ..
                }
            ),
            "{policy}: {err}"
        );
    }
    let at_minimum = edited(|value| value["pseudonym_rotation"]["interval_secs"] = 600.into())?;
    GovernanceStateValue::decode(&at_minimum)?;
    Ok(())
}

#[test]
fn a_value_whose_role_name_is_no_custom_role_name_is_refused() -> TestResult {
    let long = "a".repeat(65);
    for name in ["admin", "Payer", "", long.as_str()] {
        let bytes = edited(|value| value["roles"][0][0] = name.into())?;
        assert_eq!(
            decode_error(&bytes)?,
            GovernanceStateValueError::RoleName { index: 0 },
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn a_value_whose_member_holds_an_undefined_role_is_refused() -> TestResult {
    let bytes = edited(|value| value["members"][1][1] = "auditor".into())?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::MemberRole { index: 1 }
    );
    // A built-in role needs no `roles` entry.
    let built_in = edited(|value| value["members"][1][1] = "observer".into())?;
    GovernanceStateValue::decode(&built_in)?;
    Ok(())
}

#[test]
fn a_value_whose_voter_is_no_member_is_refused() -> TestResult {
    // Identifiers ascend C, A, D, B, so D sits between the fixture's voters.
    let bytes = edited(|value| array(value, "/voters").insert(1, serde_json::json!(D)))?;
    assert_eq!(
        decode_error(&bytes)?,
        GovernanceStateValueError::VoterNotMember { index: 1 }
    );
    Ok(())
}

#[test]
fn an_error_from_a_mebibyte_of_hostile_text_holds_none_of_it() -> TestResult {
    let hostile = "Z".repeat(1 << 20);
    let refused = [
        edited(|value| {
            if let serde_json::Value::Object(members) = value {
                members.insert(format!("{hostile}\n"), serde_json::json!(0));
            }
        })?,
        edited(|value| value["members"][0][0] = hostile.as_str().into())?,
        edited(|value| value["roles"][0][0] = hostile.as_str().into())?,
        edited(|value| value["roles"][0][1][0] = hostile.as_str().into())?,
        with_revocations(std::slice::from_ref(&hostile))?,
    ];
    let mut texts = Vec::new();
    for bytes in refused {
        let err = decode_error(&bytes)?;
        texts.push(format!("{err} {err:?}"));
    }
    let mut state = with_search()?;
    let err = refuse(&mut state, &removed(4, &hostile)?)?;
    texts.push(format!("{err} {err:?}"));
    for text in texts {
        assert!(text.len() < 512, "{} bytes", text.len());
        assert!(!text.contains("ZZZZ"), "{text}");
    }
    Ok(())
}

/// `GenesisGovernance::of` takes each genesis value from its `ContextParams`
/// member, `node_list` among them, and the TTL deadline from the creation
/// time plus `ttl`; the state and its §5.13.3 value carry the node list.
#[test]
fn genesis_takes_the_node_list_from_context_params() -> BoxResult<()> {
    let list = fixture_node_list()?;
    let params = ContextParams {
        node_list: Some(list.clone()),
        ttl: Some(std::time::Duration::from_secs(3_600)),
        memory_scope: MemoryScope::Full,
        ..ContextParams::for_test()
    };
    let values = GenesisGovernance::of(&params, 1_700_000_000)?;
    assert_eq!(values.node_list.as_ref(), Some(&list));
    assert_eq!(values.ttl_deadline, Some(1_700_003_600));
    assert_eq!(values.memory_scope, MemoryScope::Full);
    assert_eq!(values.mode, params.mode);
    assert_eq!(values.model, params.governance);
    assert_eq!(values.custom_roles, params.roles);
    assert_eq!(values.outlet_policy, params.outlet_registration_policy);
    assert_eq!(values.pseudonym_rotation, params.pseudonym_rotation);
    let state = GovernanceState::genesis(values)?;
    assert_eq!(state.node_list(), Some(&list));
    let value = GovernanceStateValue::decode(state.governance_state_value())?;
    assert_eq!(value.node_list(), Some(&list));
    let text = std::str::from_utf8(value.as_bytes())?;
    assert!(text.contains(&format!(
        r#""node_list":{},"#,
        serde_json::to_string(&list)?
    )));

    let none = GovernanceState::genesis(GenesisGovernance::of(&ContextParams::for_test(), 0)?)?;
    assert_eq!(none.node_list(), None);
    let value = GovernanceStateValue::decode(none.governance_state_value())?;
    assert_eq!(value.node_list(), None);
    assert!(std::str::from_utf8(value.as_bytes())?.contains(r#""node_list":null,"#));
    Ok(())
}

/// A creation time plus `ttl` past `u64::MAX` has no TTL deadline.
#[test]
fn genesis_refuses_a_ttl_deadline_past_u64_max() {
    const CREATED: u64 = u64::MAX - 1;
    let params = ContextParams {
        ttl: Some(std::time::Duration::from_secs(2)),
        ..ContextParams::for_test()
    };
    assert!(matches!(
        GenesisGovernance::of(&params, CREATED),
        Err(GovernanceStateError::TtlDeadlineOverflow {
            creation_timestamp_secs: CREATED,
            ttl_secs: 2,
        })
    ));
}

/// A §5.13.3 value whose `node_list` breaks a rule of spec 09 §9.6.3 "The
/// record", or is not the row's form, is refused.
#[test]
fn a_value_with_a_node_list_that_breaks_a_rule_is_refused() -> TestResult {
    for bad in [
        serde_json::json!({"bootstrap": ["ws://192.0.0.8/scp/v1"], "entries": [
            "wss://1.1.1.1/scp/v1", "wss://node1.example.com/scp/v1", "wss://node2.example.com/scp/v1"]}),
        serde_json::json!({"bootstrap": ["ws://8.8.8.8/scp/v1"], "entries": ["wss://node1.example.com/scp/v1"]}),
        serde_json::json!([]),
    ] {
        let bytes = edited(|value| value["node_list"] = bad.clone())?;
        assert!(GovernanceStateValue::decode(&bytes).is_err(), "{bad}");
    }
    let bytes = edited(|value| value["node_list"] = serde_json::Value::Null)?;
    assert_eq!(GovernanceStateValue::decode(&bytes)?.node_list(), None);
    let removed = edited(|value| {
        if let Some(object) = value.as_object_mut() {
            object.remove("node_list");
        }
    })?;
    assert!(GovernanceStateValue::decode(&removed).is_err());
    Ok(())
}

/// spec 05 §5.13.3: the value's `node_list` keeps each array in ascending
/// byte order. A list whose byte order differs from general rule 7's, a URL
/// followed by one that extends it with `!` or a path holding `"`, round-
/// trips through the value, and the value with the two entries in rule 7's
/// order is refused.
#[test]
fn the_value_keeps_a_node_list_in_byte_order() -> BoxResult<()> {
    for entries in [
        [
            "wss://a.example/scp/v1",
            "wss://a.example/scp/v1!/scp/v1",
            "wss://b.example/scp/v1",
        ],
        [
            "wss://a.example/x\"/scp/v1",
            "wss://a.example/x0/scp/v1",
            "wss://b.example/scp/v1",
        ],
    ] {
        let list = NodeList::new(&entries, &["ws://8.8.8.8/scp/v1"])?;
        let params = ContextParams {
            node_list: Some(list.clone()),
            ..ContextParams::for_test()
        };
        let state = GovernanceState::genesis(GenesisGovernance::of(&params, 0)?)?;
        let bytes = state.governance_state_value();
        let value = GovernanceStateValue::decode(bytes)?;
        assert_eq!(value.node_list(), Some(&list));
        assert_eq!(value.as_bytes(), bytes);
        let text = std::str::from_utf8(bytes)?;
        let (first, second) = (
            serde_json::to_string(entries[0])?,
            serde_json::to_string(entries[1])?,
        );
        let swapped = text.replacen(
            &format!("{first},{second}"),
            &format!("{second},{first}"),
            1,
        );
        assert_ne!(swapped, text);
        assert!(GovernanceStateValue::decode(swapped.as_bytes()).is_err());
    }
    Ok(())
}
