//! The governance state every member holds identically
//! (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Governance state
//! every member holds identically") and the leaves that change it.
//!
//! The commit-ordered leaves determine the state. [`GovernanceState::genesis`]
//! builds the state a context holds before its first leaf, and
//! [`GovernanceState::apply_leaf`] applies one leaf. Neither reads a clock or
//! a timestamp a sender chose, so two members that apply the same leaves hold
//! the same state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;

use scp_did::{DID, Identifier};
use scp_event_log::leaf::Event;
use scp_event_log::payload::{
    ContextExpiredPayload, GovernanceActionExecutedPayload, MemberResetPayload,
    MembershipChangePayload, TtlExtendedPayload, decode_payload,
};
use scp_event_log::{EventLogError, EventPayload, EventType};
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::wire::{GovernanceWireError, decode_action};
use super::{
    AccessScope, GovernanceAction, GovernanceModelConfig, GovernanceReconfigAction, ProposalId,
};
use crate::context::params::{MemoryScope, PseudonymRotationPolicy, PseudonymRotationPolicyError};
use crate::context::roles::{
    Capability, CapabilityCeiling, ContextRoleState, HeldCapabilities, MemberRoster,
    RoleDefinition, RoleError, RoleStateError, block_member, check_signer_addition,
    check_threshold_counts, genesis_role_definitions, restore_member, suspend_member,
};
use crate::economy::types::{
    CostSchedule, CurrencyCode, EconomicPolicy, PricingFormula, PricingVariable, SubscriptionCost,
};
use crate::jcs;

// ---------------------------------------------------------------------------
// Conflict keys
// ---------------------------------------------------------------------------

/// A conflict key of the conflict table of
/// `07-trust-validation-and-capabilities.md` §7.3.1.1, "Conflicts".
///
/// Each member-naming key holds the identifier of the member it names, in
/// text form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GovernanceConflictKey {
    /// `role:X`, held by a `ChangeRole` for X and a `RemoveMember` for X.
    Role(String),
    /// `ceiling`, held by a `ModifyCeiling`.
    Ceiling,
    /// `access:X`, held by a `SuspendCapability`, `SuspendAccess`,
    /// `RevokeAccess` or `RestoreAccess` of X.
    Access(String),
    /// `member:X`, held by an `AddMember` for X, a `RemoveMember` for X and
    /// X's departure. The state keeps it after X leaves.
    Member(String),
}

impl GovernanceConflictKey {
    /// The member whose departure drops the key: X for `role:X` and
    /// `access:X`, and `None` for `member:X`, which outlives X's departure,
    /// and for `ceiling`.
    #[must_use]
    pub fn dropped_with(&self) -> Option<&str> {
        match self {
            Self::Role(member) | Self::Access(member) => Some(member),
            Self::Member(_) | Self::Ceiling => None,
        }
    }
}

/// The conflict keys `action` holds under the conflict table of
/// `07-trust-validation-and-capabilities.md` §7.3.1.1, "Conflicts".
///
/// A `SuspendCapability`, `SuspendAccess`, `RevokeAccess` or `RestoreAccess`
/// of X holds `access:X` whatever capability or scope it names, and a
/// `ChangeRole` for X holds only `role:X`. Every action the table does not
/// name holds none. The match names every variant and has no catch-all arm,
/// so a new variant does not compile until it takes a side.
#[must_use]
pub fn conflict_keys(action: &GovernanceAction) -> Vec<GovernanceConflictKey> {
    use GovernanceConflictKey::{Access, Ceiling, Member, Role};
    let text = |did: &DID| did.as_ref().to_owned();
    match action {
        GovernanceAction::ChangeRole { did, .. } => vec![Role(text(did))],
        GovernanceAction::RemoveMember { did, .. } => vec![Role(text(did)), Member(text(did))],
        GovernanceAction::AddMember { did, .. } => vec![Member(text(did))],
        GovernanceAction::ModifyCeiling { .. } => vec![Ceiling],
        GovernanceAction::SuspendCapability { did, .. }
        | GovernanceAction::SuspendAccess { did }
        | GovernanceAction::RevokeAccess { did, .. }
        | GovernanceAction::RestoreAccess { did, .. } => vec![Access(text(did))],
        GovernanceAction::RegisterOutlet { .. }
        | GovernanceAction::RemoveOutlet { .. }
        | GovernanceAction::CloseContext { .. }
        | GovernanceAction::ExtendTtl { .. }
        | GovernanceAction::TransferAdmin { .. }
        | GovernanceAction::CreateChildContext { .. }
        | GovernanceAction::ModifyPruningPolicy { .. }
        | GovernanceAction::AddSigner { .. }
        | GovernanceAction::RemoveSigner { .. }
        | GovernanceAction::ModifyThreshold { .. }
        | GovernanceAction::EstablishOutletInterface { .. }
        | GovernanceAction::ResetMember { .. }
        | GovernanceAction::ResolveConflict { .. }
        | GovernanceAction::PromoteContext
        | GovernanceAction::RotateContentKeys { .. }
        | GovernanceAction::ReconfigureGovernance { .. }
        | GovernanceAction::SetEconomicPolicy { .. }
        | GovernanceAction::ApproveSpend { .. }
        | GovernanceAction::LockEconomicPolicy
        | GovernanceAction::ProposeContextMigration { .. }
        | GovernanceAction::CancelContextMigration
        | GovernanceAction::ModifyHardRateLimit { .. }
        | GovernanceAction::ModifyCapabilityRequirements { .. }
        | GovernanceAction::ModifyPseudonymRotationPolicy { .. } => Vec::new(),
    }
}

/// Why a change conflicts under `07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "Conflicts".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernanceConflict {
    /// Rule 1: a leaf at or after the anchor executed a change holding a key
    /// this change holds.
    Changed {
        /// The key both changes hold.
        key: GovernanceConflictKey,
        /// `change_seq[key]`, at or after the anchor.
        change_seq: u64,
    },
    /// Rule 2: the change's subject joined or rejoined at or after the
    /// anchor.
    Rejoined {
        /// The subject.
        member: String,
        /// `member_since[member]`, at or after the anchor.
        member_since: u64,
    },
}

// ---------------------------------------------------------------------------
// Recorded proposals
// ---------------------------------------------------------------------------

/// The two recorded action kinds of `05-contexts.md` §5.9 invariant 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordedActionKind {
    /// A recorded `ModifyCeiling`.
    ModifyCeiling,
    /// A recorded `SetEconomicPolicy`.
    SetEconomicPolicy,
}

/// One entry of `recorded_proposals`: the proposal a member recorded for one
/// recorded action kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedProposal {
    /// The recorded proposal's `proposal_id`.
    pub proposal_id: ProposalId,
    /// The `sequence` of the `GovernanceProposalRecorded` leaf that recorded
    /// it.
    pub sequence: u64,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why [`GovernanceState::genesis`] or [`GovernanceState::apply_leaf`]
/// refused its input. A refused leaf changes nothing.
#[derive(Debug, thiserror::Error)]
pub enum GovernanceStateError {
    /// The leaf's payload is not the canonical positional `MessagePack` of its
    /// event type's payload struct.
    #[error("{event_type:?} leaf payload does not decode: {source}")]
    Payload {
        /// The leaf's event type.
        event_type: EventType,
        /// The decoder's reason.
        #[source]
        source: EventLogError,
    },
    /// A field that names a member holds text that is not an identifier in
    /// its 56-byte text form (`03-identity.md` §3.1).
    #[error("{field} is not an identifier in text form: {text:?}")]
    MalformedIdentifier {
        /// The field that holds the text.
        field: &'static str,
        /// The text.
        text: String,
    },
    /// The leaf or action names a member the state does not hold.
    #[error("not a member: {0}")]
    NotAMember(String),
    /// A `MemberJoined` leaf names a member; spec 07 §7.3.1.1 step 1.6
    /// derives `MemberJoined` only for a non-member.
    #[error("already a member: {0}")]
    AlreadyAMember(String),
    /// The leaf or action names a role no role definition holds.
    #[error("no role definition named {0:?}")]
    UnknownRole(String),
    /// A `MemberLeft` leaf names a role other than the one the member holds.
    #[error("leaf names role {leaf:?} for {member}, which holds role {held:?}")]
    RoleMismatch {
        /// The member.
        member: String,
        /// The role the state holds for it.
        held: String,
        /// The role the leaf names.
        leaf: String,
    },
    /// A `TtlExtended` leaf's `old_deadline_unix` is not the TTL deadline the
    /// state holds.
    #[error("TtlExtended leaf extends deadline {leaf_old}, but the state holds {held:?}")]
    TtlMismatch {
        /// The TTL deadline the state holds.
        held: Option<u64>,
        /// The leaf's `old_deadline_unix`.
        leaf_old: u64,
    },
    /// A `ContextExpired` leaf's `deadline_unix` is not the TTL deadline the
    /// state holds (`07-trust-validation-and-capabilities.md` §7.3.1.1 step
    /// 1.6, "With a TTL close": the leaf is `ContextExpired [ttl_deadline]`).
    #[error("ContextExpired leaf closes at deadline {leaf_deadline}, but the state holds {held}")]
    ExpiryMismatch {
        /// The TTL deadline the state holds.
        held: u64,
        /// The leaf's `deadline_unix`.
        leaf_deadline: u64,
    },
    /// The `GovernanceActionExecuted` leaf's `proposal_id` is already in the
    /// executed-proposal set (`05-contexts.md` §5.9 invariant 2).
    #[error("proposal already executed: {}", hex::encode(.0))]
    AlreadyExecuted(ProposalId),
    /// The `GovernanceActionExecuted` leaf's `action_bytes` do not decode as
    /// a governance action.
    #[error("action_bytes do not decode: {0}")]
    Action(#[from] GovernanceWireError),
    /// The leaf's `action_type` is not the variant name of its decoded
    /// action.
    #[error("leaf action_type {leaf:?} differs from the decoded action {action}")]
    ActionTypeMismatch {
        /// The leaf's `action_type`.
        leaf: String,
        /// The decoded action's variant name.
        action: &'static str,
    },
    /// The leaf's `target_did` is not the text form of the decoded action's
    /// target, or the empty string for an action with none.
    #[error("leaf target_did {leaf:?} differs from the decoded action's target {action:?}")]
    TargetMismatch {
        /// The leaf's `target_did`.
        leaf: String,
        /// The decoded action's target, empty when it has none.
        action: String,
    },
    /// The action changes a field of a governance model the context does not
    /// run, such as an `AddSigner` outside `Threshold`.
    #[error("{action} does not apply under the context's governance model")]
    ModelMismatch {
        /// The action's variant name.
        action: &'static str,
    },
    /// A signer action names an identifier outside the signer set.
    #[error("not a signer: {0}")]
    NotASigner(String),
    /// The genesis `Threshold` model lists a signer at or below the one
    /// before it in ascending order of the text forms' UTF-8 bytes, so the
    /// list repeats a signer or is out of order (`05-contexts.md` §5.13.3,
    /// "Governance policy").
    #[error("genesis signer {0} is not above the signer before it")]
    SignerOrder(String),
    /// A leaf that changes the state arrives after the leaf that closed the
    /// context (`05-contexts.md` §5.10, "After a close").
    #[error("context already closed at sequence {closed_at}")]
    AlreadyClosed {
        /// The `sequence` of the leaf that closed it.
        closed_at: u64,
    },
    /// A `ContextExpired` leaf, or the `GovernanceActionExecuted` leaf of a
    /// `PromoteContext`, in a state that holds no TTL deadline.
    #[error("{event_type:?} leaf in a context with no TTL deadline")]
    NoTtlDeadline {
        /// The leaf's event type.
        event_type: EventType,
    },
    /// A `MemberReset` leaf carries a `reset_counter` at or below the
    /// member's `reset_counter_floor`.
    #[error("reset_counter {counter} of {member} is not above its floor {floor}")]
    ResetCounterNotAboveFloor {
        /// The member the leaf resets.
        member: String,
        /// The member's `reset_counter_floor`.
        floor: u64,
        /// The leaf's `reset_counter`.
        counter: u64,
    },
    /// A leaf passed to [`GovernanceState::from_leaves`] has a `sequence` at
    /// or below that of the leaf before it.
    #[error("leaf sequence {sequence} is not above the previous leaf's {previous}")]
    SequenceNotIncreasing {
        /// The previous leaf's `sequence`.
        previous: u64,
        /// This leaf's `sequence`.
        sequence: u64,
    },
    /// A `SetEconomicPolicy` executes while the economic policy in effect is
    /// locked (`19-economic-governance.md` §19.3).
    #[error("the economic policy in effect is locked")]
    EconomicPolicyLocked,
    /// A `SetEconomicPolicy` executes a policy that sets `locked`; only the
    /// creator sets the lock, at creation (`19-economic-governance.md`
    /// §19.3).
    #[error("a SetEconomicPolicy may not set the lock")]
    NewEconomicPolicyLocked,
    /// A `LockEconomicPolicy` executes; no governance action sets the lock
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1 step 1.3).
    #[error("no governance action sets the economic policy lock")]
    LockEconomicPolicy,
    /// A leaf whose effect on a state member spec 07 §7.3.1.1 defines and
    /// this state does not apply yet.
    #[error("{0:?} leaves are not applied to the governance state yet")]
    Unapplied(EventType),
    /// A leaf of ADR-011 that records one governance action's execution and
    /// that no step of `07-trust-validation-and-capabilities.md` §7.3.1.1
    /// derives: a Commit carries exactly the leaves step 1.6 computes, and the
    /// `GovernanceActionExecuted` leaf records every action, so no verified
    /// log holds it ("Which leaves are governance leaves"). Step 1.6 derives a
    /// `ConsequenceEnforced` leaf only for a consequence rule, and context
    /// creation rejects every consequence rule while the open-questions
    /// entries "Consequence triggers over governance state" and
    /// "Rate-triggered consequences" stand (§7.3.7, "Where consequences
    /// run"), so no verified log holds that leaf either.
    #[error("{0:?} leaves are never derived by a Commit")]
    NotDerived(EventType),
    /// A `KeyPositionRecorded` leaf records one identity's key position,
    /// which the key positions of `09-security-model.md` §9.7.1 hold beside
    /// this state with their own `key_positions_hash` (`05-contexts.md`
    /// §5.13.3 rule 17), so this state never applies it.
    #[error("a KeyPositionRecorded leaf applies to the key positions, not the governance state")]
    KeyPositionLeaf,
    /// A role, ceiling or signer rule refused the change.
    #[error(transparent)]
    Role(#[from] RoleError),
    /// The signer count or threshold leaves the `Threshold` bounds.
    #[error(transparent)]
    SignerCounts(#[from] RoleStateError),
    /// The pseudonym rotation policy fails `09-security-model.md` §9.10.4.1.
    #[error(transparent)]
    PseudonymRotation(#[from] PseudonymRotationPolicyError),
    /// The economic policy has no form under the general rules of
    /// `05-contexts.md` §5.12.3.5, so no `economic_policy_hash` exists for
    /// it.
    #[error("economic policy has no canonical form: {0}")]
    EconomicPolicyForm(#[from] EconomicPolicyFormError),
}

/// Why an [`EconomicPolicy`] has no form under the general rules of
/// `05-contexts.md` §5.12.3.5.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EconomicPolicyFormError {
    /// A `CurrencyCode` is not 3 or 4 ASCII characters followed only by NUL
    /// padding (general rule 3).
    #[error("currency code {0:?} is not 3 or 4 ASCII characters with NUL padding")]
    CurrencyCode([u8; 4]),
    /// A list is not in ascending order of its elements' RFC 8785 forms, or
    /// repeats one (general rule 7).
    #[error("{field} is not in ascending order of RFC 8785 forms with no repeat")]
    ListOrder {
        /// The list.
        field: &'static str,
    },
    /// The payee is not an identifier in its 56-byte text form (general rule
    /// 1).
    #[error("payee is not an identifier in text form: {0:?}")]
    Payee(String),
    /// The value has no RFC 8785 form, such as an integer outside the I-JSON
    /// range (general rule 3).
    #[error("{0}")]
    NoRfc8785Form(String),
}

// ---------------------------------------------------------------------------
// Economic policy
// ---------------------------------------------------------------------------

/// An economic policy with its form under the general rules of
/// `05-contexts.md` §5.12.3.5. The state holds a policy only with its form,
/// so every policy it holds has a hash.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PolicyInEffect {
    policy: EconomicPolicy,
    form: Vec<u8>,
}

impl PolicyInEffect {
    fn new(policy: EconomicPolicy) -> Result<Self, EconomicPolicyFormError> {
        let form = economic_policy_form(&policy)?;
        Ok(Self { policy, form })
    }
}

/// The `economic_policy_hash` of `state` (`05-contexts.md` §5.13.3).
///
/// It is the SHA-256 of the RFC 8785 form of the state's `economic_policy`
/// under the general rules of §5.12.3.5, or of the 4 bytes `null` when there
/// is none.
#[must_use]
pub fn economic_policy_hash(state: &GovernanceState) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let form: &[u8] = state
        .economic_policy
        .as_ref()
        .map_or(b"null", |held| held.form.as_slice());
    Sha256::digest(form).into()
}

/// The RFC 8785 bytes of `policy` under the general rules of
/// `05-contexts.md` §5.12.3.5: a `CurrencyCode` is its 3 or 4 characters, an
/// `Amount` or a `Coefficient` its ADR-060 string, the payee an identifier,
/// and every list in ascending order of its elements' RFC 8785 forms with no
/// repeat. Each struct is destructured whole, so a new field does not
/// compile until it takes a place in the form.
fn economic_policy_form(policy: &EconomicPolicy) -> Result<Vec<u8>, EconomicPolicyFormError> {
    let EconomicPolicy {
        locked,
        cost_schedule,
        payment_adapters,
        pricing_formula,
        payee,
    } = policy;
    if Identifier::from_str(payee.as_ref()).is_err() {
        return Err(EconomicPolicyFormError::Payee(payee.as_ref().to_owned()));
    }
    let value = serde_json::json!({
        "locked": locked,
        "cost_schedule": cost_schedule_form(cost_schedule)?,
        "payment_adapters": ascending_list(
            "payment_adapters",
            payment_adapters.iter().map(|adapter| serde_json::json!(adapter)),
        )?,
        "pricing_formula": pricing_formula.as_ref().map(pricing_formula_form).transpose()?,
        "payee": payee.as_ref(),
    });
    canonical(&value)
}

fn cost_schedule_form(
    schedule: &CostSchedule,
) -> Result<serde_json::Value, EconomicPolicyFormError> {
    let CostSchedule {
        currency,
        per_message,
        per_outlet_call,
        per_join,
        per_period,
        per_byte_stored,
    } = schedule;
    Ok(serde_json::json!({
        "currency": currency_form(*currency)?,
        "per_message": per_message,
        "per_outlet_call": per_outlet_call,
        "per_join": per_join,
        "per_period": per_period.as_ref().map(subscription_form).transpose()?,
        "per_byte_stored": per_byte_stored,
    }))
}

fn subscription_form(
    cost: &SubscriptionCost,
) -> Result<serde_json::Value, EconomicPolicyFormError> {
    let SubscriptionCost {
        amount,
        period,
        currency,
    } = cost;
    Ok(serde_json::json!({
        "amount": amount,
        "period": period,
        "currency": currency_form(*currency)?,
    }))
}

fn pricing_formula_form(
    formula: &PricingFormula,
) -> Result<serde_json::Value, EconomicPolicyFormError> {
    let PricingFormula {
        base_cost,
        variables,
        cap,
        floor,
    } = formula;
    let variables = variables
        .iter()
        .map(|variable| match variable {
            PricingVariable::Linear {
                metric,
                coefficient,
            } => Ok(serde_json::json!({
                "Linear": { "metric": metric, "coefficient": coefficient },
            })),
            PricingVariable::Step { metric, thresholds } => Ok(serde_json::json!({
                "Step": {
                    "metric": metric,
                    "thresholds": ascending_list(
                        "thresholds",
                        thresholds
                            .iter()
                            .map(|(at, amount)| serde_json::json!([at, amount])),
                    )?,
                },
            })),
        })
        .collect::<Result<Vec<_>, EconomicPolicyFormError>>()?;
    Ok(serde_json::json!({
        "base_cost": base_cost,
        "variables": ascending_list("variables", variables)?,
        "cap": cap,
        "floor": floor,
    }))
}

/// A `CurrencyCode` as its 3 or 4 ASCII characters (general rule 3). The
/// characters run up to the first NUL, so a character after a NUL leaves
/// fewer than 3 and is refused.
fn currency_form(code: CurrencyCode) -> Result<String, EconomicPolicyFormError> {
    let bytes = code.0;
    let len = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    let text = &bytes[..len];
    if !(3..=4).contains(&len) || !text.iter().all(u8::is_ascii_graphic) {
        return Err(EconomicPolicyFormError::CurrencyCode(bytes));
    }
    Ok(text.iter().map(|&byte| char::from(byte)).collect())
}

/// `elements` as a JSON array, when their RFC 8785 forms are strictly
/// ascending (general rule 7).
fn ascending_list(
    field: &'static str,
    elements: impl IntoIterator<Item = serde_json::Value>,
) -> Result<serde_json::Value, EconomicPolicyFormError> {
    let mut previous: Option<Vec<u8>> = None;
    let mut list = Vec::new();
    for element in elements {
        let form = canonical(&element)?;
        if previous.as_ref().is_some_and(|before| *before >= form) {
            return Err(EconomicPolicyFormError::ListOrder { field });
        }
        previous = Some(form);
        list.push(element);
    }
    Ok(serde_json::Value::Array(list))
}

/// The RFC 8785 bytes of `value`, whose integers lie in the range
/// −(2^53 − 1) to 2^53 − 1 of general rule 3.
fn canonical(value: &serde_json::Value) -> Result<Vec<u8>, EconomicPolicyFormError> {
    jcs::to_vec(value, jcs::IntegerBound::Safe).map_err(EconomicPolicyFormError::NoRfc8785Form)
}

// ---------------------------------------------------------------------------
// Genesis
// ---------------------------------------------------------------------------

/// The genesis values a context's governance state starts from, each read
/// from the genesis `ContextParams` that the genesis record's `params_hash`
/// authenticates (`05-contexts.md` §5.16.6).
///
/// It names no member: the founding Commit adds each genesis operator by a
/// `MemberJoined` leaf (`07-trust-validation-and-capabilities.md` §7.3.1.1
/// step 1.6, "With the founding Adds"), which sets the operator's
/// `member_since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisGovernance {
    /// The custom role definitions; the built-in roles are added to them.
    pub custom_roles: Vec<RoleDefinition>,
    /// The genesis capability ceiling.
    pub ceiling: CapabilityCeiling,
    /// The genesis governance configuration. Under `Threshold` its `signers`
    /// start the signer set.
    pub model: GovernanceModelConfig,
    /// The genesis economic policy, or `None` for a context without one.
    pub economic_policy: Option<EconomicPolicy>,
    /// The genesis pseudonym rotation policy, or `None` for a context without
    /// one.
    pub pseudonym_rotation: Option<PseudonymRotationPolicy>,
    /// The genesis memory scope.
    pub memory_scope: MemoryScope,
    /// `creation_timestamp_secs` plus `ttl`, or `None` for a context with no
    /// TTL (`05-contexts.md` §5.13.3 rules 9 and 10).
    pub ttl_deadline: Option<u64>,
}

// ---------------------------------------------------------------------------
// Roster
// ---------------------------------------------------------------------------

/// The membership inputs [`HeldCapabilities`] reads from a governance state:
/// its map of members to role names, and the signer set of its `Threshold`
/// configuration. Any other model has no signer set.
#[derive(Clone, Copy)]
struct GovernanceRoster<'a> {
    members: &'a BTreeMap<String, String>,
    model: &'a GovernanceModelConfig,
}

impl MemberRoster for GovernanceRoster<'_> {
    fn is_member(&self, member_did: &str) -> bool {
        self.members.contains_key(member_did)
    }

    fn role_of(&self, member_did: &str) -> Option<&str> {
        self.members.get(member_did).map(String::as_str)
    }

    fn is_signer(&self, did: &str) -> bool {
        signers_of(self.model)
            .iter()
            .any(|signer| signer.as_ref() == did)
    }
}

/// The signer set of `model`: the `Threshold` configuration's `signers`, and
/// none under any other model.
fn signers_of(model: &GovernanceModelConfig) -> &[DID] {
    match model {
        GovernanceModelConfig::Threshold { signers, .. } => signers,
        GovernanceModelConfig::SingleAdmin { .. }
        | GovernanceModelConfig::Majority { .. }
        | GovernanceModelConfig::Unanimity { .. } => &[],
    }
}

// ---------------------------------------------------------------------------
// GovernanceState
// ---------------------------------------------------------------------------

/// The step [`GovernanceState::apply_leaf`] runs for a leaf type that
/// changes the state.
#[derive(Debug, Clone, Copy)]
enum LeafStep {
    MemberJoined,
    MemberLeft,
    MemberReset,
    TtlExtended,
    ActionExecuted,
    ContextExpired,
}

impl LeafStep {
    /// The step for a leaf of `event_type`: `Some` for the six types that
    /// change the state, `None` for a type that changes no state member, and
    /// an error for a type the state refuses. The match names every variant
    /// and has no catch-all arm, so a new event type does not compile until
    /// it takes a side.
    const fn of(event_type: EventType) -> Result<Option<Self>, GovernanceStateError> {
        let step = match event_type {
            EventType::MemberJoined => Self::MemberJoined,
            EventType::MemberLeft => Self::MemberLeft,
            EventType::MemberReset => Self::MemberReset,
            EventType::TtlExtended => Self::TtlExtended,
            EventType::GovernanceActionExecuted => Self::ActionExecuted,
            EventType::ContextExpired => Self::ContextExpired,
            // Stub — see RCTX-062
            EventType::OutletRegistered
            | EventType::OutletUpdated
            | EventType::OutletRemoved
            // Stub — see SCP-335
            | EventType::TokenRevoked
            | EventType::CeilingModificationPending
            // Stub — see SCP-337
            | EventType::Checkpoint => {
                return Err(GovernanceStateError::Unapplied(event_type));
            }
            EventType::KeyPositionRecorded => {
                return Err(GovernanceStateError::KeyPositionLeaf);
            }
            // Each records one governance action's execution, which the
            // `GovernanceActionExecuted` leaf records, and no step of §7.3.1.1
            // derives it ("Which leaves are governance leaves").
            EventType::RoleAssigned
            | EventType::AdminTransferred
            | EventType::CeilingModified
            | EventType::MemberSuspended
            | EventType::MemberSuspendedAll
            | EventType::MemberUnblocked
            | EventType::AccessRestored
            | EventType::AccessRevoked
            | EventType::SignerAdded
            | EventType::SignerRemoved
            | EventType::ThresholdModified
            | EventType::GovernanceReconfigured
            | EventType::ContextPromoted
            | EventType::EconomicPolicyLocked
            | EventType::EconomicPolicyChanged
            | EventType::EconomicPolicyApplied
            | EventType::PseudonymRotationPolicyModified
            | EventType::MemberBlocked
            | EventType::ChildContextCreated
            | EventType::GovernanceDeadlockRecovery
            | EventType::PruningPolicyModified
            | EventType::HardRateLimitModified
            | EventType::ContentKeysRotated
            | EventType::ContextMigrationStarted
            | EventType::ContextMigrationCancelled
            | EventType::SpendApproved
            | EventType::OutletInterfaceEstablished
            | EventType::ConsequenceEscalatedToSuspendAll
            // Step 1.6 derives it only for a consequence rule, and creation
            // rejects every consequence rule while the open-questions entries
            // "Consequence triggers over governance state" and "Rate-triggered
            // consequences" stand (§7.3.7, "Where consequences run").
            | EventType::ConsequenceEnforced => {
                return Err(GovernanceStateError::NotDerived(event_type));
            }
            EventType::ContextCreated
            | EventType::ContextClosing
            | EventType::ContextClosed
            | EventType::MessageSent
            | EventType::OutletInvoked
            | EventType::OutletVerified
            | EventType::GovernanceAction
            | EventType::ConsistencyCheckpoint
            | EventType::AbsenceProofRequested
            | EventType::KeyEpochAdvance
            | EventType::MediaSessionStarted
            | EventType::MediaSessionEnded
            | EventType::PaymentReceived
            | EventType::SpendingUcanGranted
            | EventType::SpendingUcanRevoked
            | EventType::GovernanceProposalCreated
            | EventType::GovernanceVoteCast
            | EventType::GovernanceVoteWithdrawn
            | EventType::GovernanceProposalResolved
            | EventType::GovernanceConflictDetected
            | EventType::GovernanceConflictResolved
            | EventType::ProvenanceAttached
            | EventType::ProvenanceReceived
            | EventType::GovernanceFreezeExpired
            | EventType::CommitBroadcasted
            | EventType::CommitBroadcastPending
            | EventType::ContextTombstoned
            | EventType::TtlExtensionRejected
            | EventType::PaymentCaptureFailed
            | EventType::ConsequenceTriggered
            | EventType::ConsequenceEnforcementFailed
            | EventType::CommitBroadcastSucceeded
            | EventType::CommitBroadcastFailed
            | EventType::RecoveryEpochAdvanced
            | EventType::AppBound
            | EventType::AppUnbound
            | EventType::CrossContextOutletInvoked
            | EventType::CrossContextDivergenceMarker => return Ok(None),
        };
        Ok(Some(step))
    }
}

/// The governance state of `07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "Governance state every member holds identically".
///
/// Every identifier is held in its 56-byte text form, checked when a leaf
/// names it.
///
/// Members of spec 07's list this type does not hold or fill yet, each with
/// the story that adds it: `outlets` and `outlet_policy` (RCTX-062);
/// `recorded_proposals`, which the `GovernanceProposalRecorded` leaf fills,
/// and `ucan_revocations`, which the `TokenRevoked` leaf fills (SCP-335); and
/// `read_bans` (SCP-349). The two fields this type already holds for the
/// second pair start empty, as they do at creation, and stay private until a
/// leaf fills them; [`Self::apply_leaf`] refuses the leaves that would.
///
/// Spec 07's `key_positions` is not a field of this type: SCP-401 holds the
/// key positions in a separate type beside this state, committed by their own
/// `key_positions_hash` and not by `governance_state_hash` (`05-contexts.md`
/// §5.13.3 rule 17), and [`Self::apply_leaf`] refuses the
/// `KeyPositionRecorded` leaf that moves one with
/// [`GovernanceStateError::KeyPositionLeaf`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceState {
    /// Each member's identifier and the name of its role.
    members: BTreeMap<String, String>,
    /// The governance configuration in effect; under `Threshold` its
    /// `signers` are the signer set.
    model: GovernanceModelConfig,
    /// The capability ceiling in effect.
    ceiling: CapabilityCeiling,
    /// The genesis role definitions, built-in and custom, keyed by name.
    role_definitions: HashMap<String, RoleDefinition>,
    /// Suspended capabilities per member (§7.2.2).
    suspended: HashMap<String, HashSet<Capability>>,
    /// Full blocks per member, each holding the capabilities restored since
    /// the block (§7.2.2).
    blocked: HashMap<String, HashSet<Capability>>,
    /// Each member's join point.
    member_since: BTreeMap<String, u64>,
    /// The `sequence` of the latest leaf that executed a change holding each
    /// key.
    change_seq: BTreeMap<GovernanceConflictKey, u64>,
    /// Each member's reset counter floor.
    reset_counter_floor: BTreeMap<String, u64>,
    /// The TTL deadline in Unix seconds, or `None` for no TTL.
    ttl_deadline: Option<u64>,
    /// The `sequence` of the leaf that closed the context, if one has.
    closed_at: Option<u64>,
    /// The executed-proposal set (`05-contexts.md` §5.9 invariant 2).
    executed: BTreeSet<ProposalId>,
    /// The economic policy in effect, with its RFC 8785 form.
    economic_policy: Option<PolicyInEffect>,
    /// The recorded proposals, keyed by proposer and recorded action kind.
    recorded_proposals: BTreeMap<(String, RecordedActionKind), RecordedProposal>,
    /// The pseudonym rotation policy in effect.
    pseudonym_rotation: Option<PseudonymRotationPolicy>,
    /// The memory scope in effect.
    memory_scope: MemoryScope,
    /// The revoked UCAN token CIDs, each the raw `CIDv1` bytes.
    ucan_revocations: BTreeSet<Vec<u8>>,
}

impl GovernanceState {
    /// The state a context holds before its first leaf.
    ///
    /// # Errors
    ///
    /// [`GovernanceStateError::Role`] when a ceiling entry or a custom role
    /// breaks the role rules `ContextRoleState` applies at creation, or when
    /// a `Threshold` ceiling lacks `GovernanceVote`;
    /// [`GovernanceStateError::MalformedIdentifier`] for a signer or an admin
    /// that is not an identifier; [`GovernanceStateError::SignerOrder`] for
    /// signers out of ascending order or repeated;
    /// [`GovernanceStateError::SignerCounts`] for a signer count or threshold
    /// out of bounds; [`GovernanceStateError::PseudonymRotation`] for an
    /// invalid pseudonym rotation policy;
    /// [`GovernanceStateError::EconomicPolicyForm`] for an economic policy
    /// with no canonical form.
    pub fn genesis(genesis: GenesisGovernance) -> Result<Self, GovernanceStateError> {
        let GenesisGovernance {
            custom_roles,
            ceiling,
            model,
            economic_policy,
            pseudonym_rotation,
            memory_scope,
            ttl_deadline,
        } = genesis;
        let role_definitions = genesis_role_definitions(&ceiling, custom_roles)?;
        check_genesis_model(&model, &ceiling)?;
        if let Some(policy) = &pseudonym_rotation {
            policy.validate()?;
        }
        let economic_policy = economic_policy.map(PolicyInEffect::new).transpose()?;
        Ok(Self {
            members: BTreeMap::new(),
            model,
            ceiling,
            role_definitions,
            suspended: HashMap::new(),
            blocked: HashMap::new(),
            member_since: BTreeMap::new(),
            change_seq: BTreeMap::new(),
            reset_counter_floor: BTreeMap::new(),
            ttl_deadline,
            closed_at: None,
            executed: BTreeSet::new(),
            economic_policy,
            recorded_proposals: BTreeMap::new(),
            pseudonym_rotation,
            memory_scope,
            ucan_revocations: BTreeSet::new(),
        })
    }

    /// The state the genesis values and `leaves`, applied in order, give.
    ///
    /// # Errors
    ///
    /// An error of [`Self::genesis`];
    /// [`GovernanceStateError::SequenceNotIncreasing`] for a leaf whose
    /// `sequence` is not above the previous leaf's; or the error of the
    /// first leaf [`Self::apply_leaf`] refuses.
    pub fn from_leaves<'a>(
        genesis: GenesisGovernance,
        leaves: impl IntoIterator<Item = &'a Event>,
    ) -> Result<Self, GovernanceStateError> {
        let mut state = Self::genesis(genesis)?;
        let mut previous: Option<u64> = None;
        for leaf in leaves {
            let sequence = leaf.sequence();
            if let Some(previous) = previous.filter(|&previous| sequence <= previous) {
                return Err(GovernanceStateError::SequenceNotIncreasing { previous, sequence });
            }
            previous = Some(sequence);
            state.apply_leaf(leaf)?;
        }
        Ok(state)
    }

    /// Applies one commit-ordered leaf.
    ///
    /// The caller passes only a leaf it built for its own log, or one a
    /// verification that consumed the received leaf returned
    /// (`09-security-model.md` §9.5.2). [`Event::context_leaf`] builds any
    /// leaf, so a caller that re-mints received bytes through it skips that
    /// verification, and this function cannot tell.
    ///
    /// `MemberJoined`, `MemberLeft`, `MemberReset`, `TtlExtended`,
    /// `GovernanceActionExecuted` and `ContextExpired` leaves change the
    /// state. A leaf whose effect spec 07 §7.3.1.1 defines and this state does
    /// not apply yet is refused with [`GovernanceStateError::Unapplied`], a
    /// per-action leaf of ADR-011 that no Commit derives with
    /// [`GovernanceStateError::NotDerived`], a `KeyPositionRecorded` leaf with
    /// [`GovernanceStateError::KeyPositionLeaf`], and every other leaf leaves
    /// the state unchanged. The state reads the leaf's `event_type`, `sequence`
    /// and `payload`, and no other field.
    ///
    /// The rules this function checks are those the state's own fields
    /// decide. It leaves to the receiver's Commit check `anchor_seq ≤ N`,
    /// the sequence and every other field the leaf derivation of step 1.6
    /// computes, and every rule that reads the Commit, the tree or a
    /// signature (`07-trust-validation-and-capabilities.md` §7.3.1.1).
    ///
    /// # Errors
    ///
    /// A [`GovernanceStateError`] naming the rule the leaf breaks. The state
    /// is then unchanged: the leaf is applied to a copy that replaces the
    /// state only when every step succeeds.
    pub fn apply_leaf(&mut self, leaf: &Event) -> Result<(), GovernanceStateError> {
        let Some(step) = LeafStep::of(leaf.event_type())? else {
            return Ok(());
        };
        if let Some(closed_at) = self.closed_at {
            return Err(GovernanceStateError::AlreadyClosed { closed_at });
        }
        let sequence = leaf.sequence();
        let payload = leaf.payload();
        let mut next = self.clone();
        match step {
            LeafStep::MemberJoined => next.member_joined(sequence, payload)?,
            LeafStep::MemberLeft => next.member_left(sequence, payload)?,
            LeafStep::MemberReset => next.member_reset(payload)?,
            LeafStep::TtlExtended => next.ttl_extended(payload)?,
            LeafStep::ActionExecuted => next.action_executed(sequence, payload)?,
            LeafStep::ContextExpired => next.expire(sequence, payload)?,
        }
        *self = next;
        Ok(())
    }

    /// The members that hold `GovernanceVote` under §7.2.2, in ascending
    /// byte order of identifiers.
    #[must_use]
    pub fn voters(&self) -> Vec<&str> {
        let held = self.held();
        self.members
            .keys()
            .filter(|member| held.holds(member, &Capability::GovernanceVote))
            .map(String::as_str)
            .collect()
    }

    /// Whether `action`, proposed at `anchor_seq`, conflicts under
    /// `07-trust-validation-and-capabilities.md` §7.3.1.1, "Conflicts": rule
    /// 1 when a key [`conflict_keys`] gives it has
    /// `change_seq[k] ≥ anchor_seq`, checked in the order that function
    /// returns the keys, then rule 2 when its target X has
    /// `member_since[X] ≥ anchor_seq`. `None` when neither holds.
    #[must_use]
    pub fn conflicts(
        &self,
        action: &GovernanceAction,
        anchor_seq: u64,
    ) -> Option<GovernanceConflict> {
        let changed = conflict_keys(action).into_iter().find_map(|key| {
            let change_seq = *self.change_seq.get(&key)?;
            (change_seq >= anchor_seq).then_some(GovernanceConflict::Changed { key, change_seq })
        });
        changed.or_else(|| {
            let member: &str = action.target_did()?.as_ref();
            let member_since = self.member_since(member)?;
            (member_since >= anchor_seq).then(|| GovernanceConflict::Rejoined {
                member: member.to_owned(),
                member_since,
            })
        })
    }

    /// Whether `member_did` holds `capability` under §7.2.2.
    #[must_use]
    pub fn holds(&self, member_did: &str, capability: &Capability) -> bool {
        self.held().holds(member_did, capability)
    }

    /// Each member's identifier and role name, in ascending byte order of
    /// identifiers.
    #[must_use]
    pub const fn members(&self) -> &BTreeMap<String, String> {
        &self.members
    }

    /// The governance configuration in effect.
    #[must_use]
    pub const fn model(&self) -> &GovernanceModelConfig {
        &self.model
    }

    /// The signer set: the `Threshold` configuration's `signers`, or none.
    #[must_use]
    pub fn signers(&self) -> &[DID] {
        signers_of(&self.model)
    }

    /// The capability ceiling in effect.
    #[must_use]
    pub const fn ceiling(&self) -> &CapabilityCeiling {
        &self.ceiling
    }

    /// The genesis role definitions, keyed by name.
    #[must_use]
    pub const fn role_definitions(&self) -> &HashMap<String, RoleDefinition> {
        &self.role_definitions
    }

    /// `member_did`'s suspended capabilities, if any.
    #[must_use]
    pub fn suspended(&self, member_did: &str) -> Option<&HashSet<Capability>> {
        self.suspended.get(member_did)
    }

    /// Whether `member_did` is blocked.
    #[must_use]
    pub fn is_blocked(&self, member_did: &str) -> bool {
        self.blocked.contains_key(member_did)
    }

    /// `member_since[member_did]`, or `None` when it is not a member.
    #[must_use]
    pub fn member_since(&self, member_did: &str) -> Option<u64> {
        self.member_since.get(member_did).copied()
    }

    /// `change_seq[key]`, or `None` when no leaf has executed a change
    /// holding `key` that the state keeps.
    #[must_use]
    pub fn change_seq(&self, key: &GovernanceConflictKey) -> Option<u64> {
        self.change_seq.get(key).copied()
    }

    /// Every `change_seq` entry.
    #[must_use]
    pub const fn change_seqs(&self) -> &BTreeMap<GovernanceConflictKey, u64> {
        &self.change_seq
    }

    /// `reset_counter_floor[member_did]`, or `None` when it is not a member.
    #[must_use]
    pub fn reset_counter_floor(&self, member_did: &str) -> Option<u64> {
        self.reset_counter_floor.get(member_did).copied()
    }

    /// The TTL deadline in Unix seconds, or `None` for no TTL.
    #[must_use]
    pub const fn ttl_deadline(&self) -> Option<u64> {
        self.ttl_deadline
    }

    /// The `sequence` of the leaf that closed the context, if one has.
    #[must_use]
    pub const fn closed_at(&self) -> Option<u64> {
        self.closed_at
    }

    /// The executed-proposal set.
    #[must_use]
    pub const fn executed(&self) -> &BTreeSet<ProposalId> {
        &self.executed
    }

    /// The economic policy in effect.
    #[must_use]
    pub fn economic_policy(&self) -> Option<&EconomicPolicy> {
        self.economic_policy.as_ref().map(|held| &held.policy)
    }

    /// The pseudonym rotation policy in effect.
    #[must_use]
    pub const fn pseudonym_rotation(&self) -> Option<&PseudonymRotationPolicy> {
        self.pseudonym_rotation.as_ref()
    }

    /// The memory scope in effect.
    #[must_use]
    pub const fn memory_scope(&self) -> MemoryScope {
        self.memory_scope
    }

    const fn held(&self) -> HeldCapabilities<'_, GovernanceRoster<'_>> {
        HeldCapabilities {
            ceiling: &self.ceiling,
            role_definitions: &self.role_definitions,
            roster: GovernanceRoster {
                members: &self.members,
                model: &self.model,
            },
            suspended: &self.suspended,
            blocked: &self.blocked,
        }
    }

    /// The identifier `did` names, in text form, when it names a member.
    fn member(&self, field: &'static str, did: &str) -> Result<String, GovernanceStateError> {
        let member = identifier_text(field, did)?;
        if !self.members.contains_key(&member) {
            return Err(GovernanceStateError::NotAMember(member));
        }
        Ok(member)
    }

    /// `role_name` when a role definition holds it.
    fn defined_role(&self, role_name: &str) -> Result<(), GovernanceStateError> {
        if self.role_definitions.contains_key(role_name) {
            Ok(())
        } else {
            Err(GovernanceStateError::UnknownRole(role_name.to_owned()))
        }
    }

    // -- Leaves -------------------------------------------------------------

    /// A `MemberJoined` leaf: a non-member X joins with the leaf's role,
    /// `member_since[X]` and `reset_counter_floor[X]` start, and
    /// `change_seq[member:X]` is set. Spec 07 §7.3.1.1 step 1.6 derives
    /// `MemberJoined` only for "X, a non-member", and an own-device Commit
    /// derives no leaf, so a `MemberJoined` naming a member is refused.
    fn member_joined(
        &mut self,
        sequence: u64,
        payload_data: &EventPayload,
    ) -> Result<(), GovernanceStateError> {
        let payload: MembershipChangePayload = payload(EventType::MemberJoined, payload_data)?;
        let member = identifier_text("subject_did", &payload.subject_did)?;
        self.defined_role(&payload.role_name)?;
        if self.members.contains_key(&member) {
            return Err(GovernanceStateError::AlreadyAMember(member));
        }
        self.members.insert(member.clone(), payload.role_name);
        self.member_since.insert(member.clone(), sequence);
        self.reset_counter_floor.insert(member.clone(), 0);
        self.change_seq
            .insert(GovernanceConflictKey::Member(member), sequence);
        Ok(())
    }

    /// A `MemberLeft` leaf: X leaves with every per-member entry, every key
    /// naming X except `member:X`, which the leaf sets, and both of X's
    /// recorded proposals. The signer set keeps X; a non-member holds no
    /// signer capability.
    fn member_left(
        &mut self,
        sequence: u64,
        payload_data: &EventPayload,
    ) -> Result<(), GovernanceStateError> {
        let payload: MembershipChangePayload = payload(EventType::MemberLeft, payload_data)?;
        let member = identifier_text("subject_did", &payload.subject_did)?;
        let Some(held) = self.members.get(&member) else {
            return Err(GovernanceStateError::NotAMember(member));
        };
        if *held != payload.role_name {
            return Err(GovernanceStateError::RoleMismatch {
                member,
                held: held.clone(),
                leaf: payload.role_name,
            });
        }
        self.members.remove(&member);
        self.suspended.remove(&member);
        self.blocked.remove(&member);
        self.member_since.remove(&member);
        self.reset_counter_floor.remove(&member);
        self.change_seq
            .retain(|key, _| key.dropped_with() != Some(member.as_str()));
        self.recorded_proposals
            .retain(|(proposer, _), _| *proposer != member);
        self.change_seq
            .insert(GovernanceConflictKey::Member(member), sequence);
        Ok(())
    }

    /// A `MemberReset` leaf: a reset that records a request raises X's floor
    /// to the request's `reset_counter`, which must be above the floor;
    /// nothing else changes.
    fn member_reset(&mut self, payload_data: &EventPayload) -> Result<(), GovernanceStateError> {
        let payload: MemberResetPayload = payload(EventType::MemberReset, payload_data)?;
        let member = self.member("subject_did", &payload.subject_did)?;
        let Some(counter) = payload.reset_counter else {
            return Ok(());
        };
        let floor = self.reset_counter_floor.get(&member).copied().unwrap_or(0);
        if counter <= floor {
            return Err(GovernanceStateError::ResetCounterNotAboveFloor {
                member,
                floor,
                counter,
            });
        }
        self.reset_counter_floor.insert(member, counter);
        Ok(())
    }

    /// A `TtlExtended` leaf: the deadline it extends must be the one the
    /// state holds, and becomes `new_deadline_unix`.
    fn ttl_extended(&mut self, payload_data: &EventPayload) -> Result<(), GovernanceStateError> {
        let payload: TtlExtendedPayload = payload(EventType::TtlExtended, payload_data)?;
        if self.ttl_deadline != Some(payload.old_deadline_unix) {
            return Err(GovernanceStateError::TtlMismatch {
                held: self.ttl_deadline,
                leaf_old: payload.old_deadline_unix,
            });
        }
        self.ttl_deadline = Some(payload.new_deadline_unix);
        Ok(())
    }

    /// A `ContextExpired` leaf: the context closes at its TTL deadline, so
    /// a state with none refuses it, and so does a leaf whose payload is not
    /// `[deadline_unix]` with that deadline.
    fn expire(
        &mut self,
        sequence: u64,
        payload_data: &EventPayload,
    ) -> Result<(), GovernanceStateError> {
        let payload: ContextExpiredPayload = payload(EventType::ContextExpired, payload_data)?;
        let Some(held) = self.ttl_deadline else {
            return Err(GovernanceStateError::NoTtlDeadline {
                event_type: EventType::ContextExpired,
            });
        };
        if payload.deadline_unix != held {
            return Err(GovernanceStateError::ExpiryMismatch {
                held,
                leaf_deadline: payload.deadline_unix,
            });
        }
        self.closed_at = Some(sequence);
        Ok(())
    }

    /// A `GovernanceActionExecuted` leaf: its `proposal_id` joins the
    /// executed-proposal set, its action applies, and every conflict key the
    /// action holds takes the leaf's `sequence`. A key naming a member is set
    /// only while that member is a member, except `member:X`, so a
    /// `RemoveMember` whose `MemberLeft` leaf came first leaves no `role:X`.
    fn action_executed(
        &mut self,
        sequence: u64,
        payload_data: &EventPayload,
    ) -> Result<(), GovernanceStateError> {
        let payload: GovernanceActionExecutedPayload =
            payload(EventType::GovernanceActionExecuted, payload_data)?;
        if self.executed.contains(&payload.proposal_id) {
            return Err(GovernanceStateError::AlreadyExecuted(payload.proposal_id));
        }
        let action = decode_action(&payload.action_bytes)?.into_action();
        if payload.action_type != action.variant_name() {
            return Err(GovernanceStateError::ActionTypeMismatch {
                leaf: payload.action_type,
                action: action.variant_name(),
            });
        }
        let target = action.target_did().map_or("", AsRef::as_ref);
        if payload.target_did != target {
            return Err(GovernanceStateError::TargetMismatch {
                leaf: payload.target_did,
                action: target.to_owned(),
            });
        }
        self.apply_action(&action, &payload.proposal_id, sequence)?;
        for key in conflict_keys(&action) {
            let kept = key
                .dropped_with()
                .is_none_or(|member| self.members.contains_key(member));
            if kept {
                self.change_seq.insert(key, sequence);
            }
        }
        self.executed.insert(payload.proposal_id);
        Ok(())
    }

    /// Applies the state change of one executed action. The match names
    /// every variant, so a new variant does not compile until it takes a
    /// side.
    fn apply_action(
        &mut self,
        action: &GovernanceAction,
        proposal_id: &ProposalId,
        sequence: u64,
    ) -> Result<(), GovernanceStateError> {
        match action {
            GovernanceAction::ChangeRole { did, new_role } => self.change_role(did, new_role),
            GovernanceAction::AddSigner { did } => self.add_signer(did),
            GovernanceAction::RemoveSigner { did } => {
                self.reconfigure_signers(action, |signers, threshold| {
                    remove_signer(signers, did)?;
                    Ok(*threshold)
                })
            }
            GovernanceAction::ModifyThreshold { new_threshold } => {
                self.reconfigure_signers(action, |_, _| Ok(*new_threshold))
            }
            GovernanceAction::ReconfigureGovernance { changes, .. } => {
                self.reconfigure_signers(action, |signers, threshold| {
                    let mut next = *threshold;
                    for change in changes {
                        match change {
                            GovernanceReconfigAction::RemoveInactiveSigner { did } => {
                                remove_signer(signers, did)?;
                            }
                            GovernanceReconfigAction::ReduceThreshold { new_threshold } => {
                                next = *new_threshold;
                            }
                        }
                    }
                    Ok(next)
                })
            }
            GovernanceAction::TransferAdmin { new_admin } => self.transfer_admin(new_admin),
            GovernanceAction::ModifyCeiling { new_ceiling } => self.modify_ceiling(new_ceiling),
            GovernanceAction::SuspendCapability { did, capabilities } => {
                self.suspend(did, capabilities.iter().cloned())
            }
            GovernanceAction::SuspendAccess { did } => self.block(did),
            GovernanceAction::RevokeAccess { did, access } => {
                let revoked: &[Capability] = match access {
                    AccessScope::Read => &[Capability::MessagesRead],
                    AccessScope::Write => &[Capability::MessagesWrite],
                    AccessScope::Both => &[Capability::MessagesRead, Capability::MessagesWrite],
                };
                self.suspend(did, revoked.iter().cloned())
            }
            GovernanceAction::RestoreAccess { did, capabilities } => {
                let member = self.member("did", did.as_ref())?;
                restore_member(
                    &mut self.suspended,
                    &mut self.blocked,
                    &member,
                    capabilities,
                );
                Ok(())
            }
            GovernanceAction::SetEconomicPolicy { policy } => {
                self.set_economic_policy(policy, proposal_id)
            }
            GovernanceAction::ModifyPseudonymRotationPolicy { new_policy } => {
                if let Some(policy) = new_policy {
                    policy.validate()?;
                }
                self.pseudonym_rotation = *new_policy;
                Ok(())
            }
            GovernanceAction::PromoteContext => self.promote(),
            GovernanceAction::CloseContext { .. } => {
                self.closed_at = Some(sequence);
                Ok(())
            }
            GovernanceAction::LockEconomicPolicy => Err(GovernanceStateError::LockEconomicPolicy),
            GovernanceAction::AddMember { .. }
            | GovernanceAction::RemoveMember { .. }
            | GovernanceAction::RegisterOutlet { .. }
            | GovernanceAction::RemoveOutlet { .. }
            | GovernanceAction::ExtendTtl { .. }
            | GovernanceAction::CreateChildContext { .. }
            | GovernanceAction::ModifyPruningPolicy { .. }
            | GovernanceAction::EstablishOutletInterface { .. }
            | GovernanceAction::ResetMember { .. }
            | GovernanceAction::ResolveConflict { .. }
            | GovernanceAction::RotateContentKeys { .. }
            | GovernanceAction::ApproveSpend { .. }
            | GovernanceAction::ProposeContextMigration { .. }
            | GovernanceAction::CancelContextMigration
            | GovernanceAction::ModifyHardRateLimit { .. }
            | GovernanceAction::ModifyCapabilityRequirements { .. } => Ok(()),
        }
    }

    /// `ChangeRole`: X takes the role. Every suspension and block of X stays
    /// (`07-trust-validation-and-capabilities.md` §7.2.2).
    fn change_role(&mut self, did: &DID, new_role: &str) -> Result<(), GovernanceStateError> {
        let member = self.member("did", did.as_ref())?;
        self.defined_role(new_role)?;
        self.members.insert(member, new_role.to_owned());
        Ok(())
    }

    /// `AddSigner`, under `Threshold` only, by the rule
    /// `ContextRoleState::add_signer` applies. The signer takes its place in
    /// ascending order of the text forms' UTF-8 bytes (`05-contexts.md`
    /// §5.13.3, "Governance policy").
    fn add_signer(&mut self, did: &DID) -> Result<(), GovernanceStateError> {
        if !matches!(self.model, GovernanceModelConfig::Threshold { .. }) {
            return Err(GovernanceStateError::ModelMismatch {
                action: "AddSigner",
            });
        }
        let member = identifier_text("did", did.as_ref())?;
        let roster = GovernanceRoster {
            members: &self.members,
            model: &self.model,
        };
        check_signer_addition(&roster, self.signers().len(), &member, &self.ceiling)?;
        if let GovernanceModelConfig::Threshold { signers, .. } = &mut self.model {
            let position = signers.partition_point(|signer| signer.as_ref() < member.as_str());
            signers.insert(position, did.clone());
        }
        Ok(())
    }

    /// Runs `change` over a copy of the `Threshold` signer set and threshold,
    /// and stores both when the result passes the `Threshold` counts.
    fn reconfigure_signers(
        &mut self,
        action: &GovernanceAction,
        change: impl FnOnce(&mut Vec<DID>, &u32) -> Result<u32, GovernanceStateError>,
    ) -> Result<(), GovernanceStateError> {
        let GovernanceModelConfig::Threshold {
            signers, threshold, ..
        } = &mut self.model
        else {
            return Err(GovernanceStateError::ModelMismatch {
                action: action.variant_name(),
            });
        };
        let mut next_signers = signers.clone();
        let next_threshold = change(&mut next_signers, threshold)?;
        check_threshold_counts(next_signers.len(), next_threshold)?;
        *signers = next_signers;
        *threshold = next_threshold;
        Ok(())
    }

    /// `TransferAdmin`, under `SingleAdmin` only: the new admin is a member.
    fn transfer_admin(&mut self, new_admin: &DID) -> Result<(), GovernanceStateError> {
        self.member("new_admin", new_admin.as_ref())?;
        let GovernanceModelConfig::SingleAdmin { admin_did } = &mut self.model else {
            return Err(GovernanceStateError::ModelMismatch {
                action: "TransferAdmin",
            });
        };
        admin_did.clone_from(new_admin);
        Ok(())
    }

    /// `ModifyCeiling`: the new ceiling passes the entry grammar and, with a
    /// signer set, holds `GovernanceVote`. Every recorded `ModifyCeiling`
    /// drops, because the `ceiling` key now makes each unexecutable.
    fn modify_ceiling(&mut self, new_ceiling: &[Capability]) -> Result<(), GovernanceStateError> {
        let ceiling = CapabilityCeiling::new(new_ceiling.iter().cloned());
        ceiling.validate_entries().map_err(RoleError::from)?;
        ContextRoleState::check_signer_ceiling(!self.signers().is_empty(), &ceiling)
            .map_err(RoleError::from)?;
        self.ceiling = ceiling;
        self.recorded_proposals
            .retain(|(_, kind), _| *kind != RecordedActionKind::ModifyCeiling);
        Ok(())
    }

    /// `SuspendAccess`: X is blocked.
    fn block(&mut self, did: &DID) -> Result<(), GovernanceStateError> {
        let member = identifier_text("did", did.as_ref())?;
        let roster = GovernanceRoster {
            members: &self.members,
            model: &self.model,
        };
        Ok(block_member(&roster, &mut self.blocked, &member)?)
    }

    /// `SetEconomicPolicy`: refused while the policy in effect is locked and
    /// for a policy that sets the lock, because only the creator sets it, at
    /// creation (`19-economic-governance.md` §19.3). The proposal's recorded
    /// entry drops.
    fn set_economic_policy(
        &mut self,
        policy: &EconomicPolicy,
        proposal_id: &ProposalId,
    ) -> Result<(), GovernanceStateError> {
        if self
            .economic_policy
            .as_ref()
            .is_some_and(|held| held.policy.locked)
        {
            return Err(GovernanceStateError::EconomicPolicyLocked);
        }
        if policy.locked {
            return Err(GovernanceStateError::NewEconomicPolicyLocked);
        }
        self.economic_policy = Some(PolicyInEffect::new(policy.clone())?);
        self.recorded_proposals
            .retain(|_, entry| entry.proposal_id != *proposal_id);
        Ok(())
    }

    /// `PromoteContext`: the TTL deadline goes and the memory scope becomes
    /// `Full`. A state with no TTL deadline refuses it.
    const fn promote(&mut self) -> Result<(), GovernanceStateError> {
        if self.ttl_deadline.is_none() {
            return Err(GovernanceStateError::NoTtlDeadline {
                event_type: EventType::GovernanceActionExecuted,
            });
        }
        self.ttl_deadline = None;
        self.memory_scope = MemoryScope::Full;
        Ok(())
    }

    /// `SuspendCapability`, and the suspensions a `RevokeAccess` writes.
    fn suspend(
        &mut self,
        did: &DID,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Result<(), GovernanceStateError> {
        let member = identifier_text("did", did.as_ref())?;
        let roster = GovernanceRoster {
            members: &self.members,
            model: &self.model,
        };
        suspend_member(&roster, &mut self.suspended, &member, capabilities)?;
        Ok(())
    }
}

/// The genesis governance configuration's rules: an admin or each signer is
/// an identifier, the signers are in strictly ascending order of the text
/// forms' UTF-8 bytes, so none repeats, the signer count and threshold are in
/// bounds, and a signer set comes with a ceiling holding `GovernanceVote`.
fn check_genesis_model(
    model: &GovernanceModelConfig,
    ceiling: &CapabilityCeiling,
) -> Result<(), GovernanceStateError> {
    match model {
        GovernanceModelConfig::SingleAdmin { admin_did } => {
            identifier_text("admin_did", admin_did.as_ref())?;
        }
        GovernanceModelConfig::Threshold {
            signers, threshold, ..
        } => {
            let mut previous: Option<&str> = None;
            for signer in signers {
                let text = identifier_text("signers", signer.as_ref())?;
                if previous.is_some_and(|before| before >= text.as_str()) {
                    return Err(GovernanceStateError::SignerOrder(text));
                }
                previous = Some(signer.as_ref());
            }
            check_threshold_counts(signers.len(), *threshold)?;
            ContextRoleState::check_signer_ceiling(!signers.is_empty(), ceiling)
                .map_err(RoleError::from)?;
        }
        GovernanceModelConfig::Majority { .. } | GovernanceModelConfig::Unanimity { .. } => {}
    }
    Ok(())
}

/// Removes `did` from `signers`, keeping the order of the rest.
fn remove_signer(signers: &mut Vec<DID>, did: &DID) -> Result<(), GovernanceStateError> {
    let text = identifier_text("did", did.as_ref())?;
    let Some(position) = signers.iter().position(|signer| signer.as_ref() == text) else {
        return Err(GovernanceStateError::NotASigner(text));
    };
    signers.remove(position);
    Ok(())
}

/// `text` when it is an identifier in its 56-byte text form.
fn identifier_text(field: &'static str, text: &str) -> Result<String, GovernanceStateError> {
    Identifier::from_str(text)
        .map(|_| text.to_owned())
        .map_err(|_| GovernanceStateError::MalformedIdentifier {
            field,
            text: text.to_owned(),
        })
}

/// The payload of a leaf of `event_type`, decoded by the canonical
/// positional `MessagePack` check every leaf payload passes.
fn payload<T: Serialize + DeserializeOwned>(
    event_type: EventType,
    payload: &EventPayload,
) -> Result<T, GovernanceStateError> {
    decode_payload(payload).map_err(|source| GovernanceStateError::Payload { event_type, source })
}

#[cfg(test)]
#[path = "tests/state.rs"]
mod tests;
