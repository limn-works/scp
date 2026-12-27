//! The baseline fields a context's founding region fixes at position 2.
//!
//! `05-contexts.md` §5.16.6, "Founding region": the genesis record,
//! its `ContextParams`, the start record and each genesis operator's
//! key-event log up to its genesis `key_state_head` determine them.
//!
//! [`founding_region_fields`] derives the nine fields. Founding evidence's
//! first condition (`09-security-model.md` §9.9.3 step 1) compares a
//! baseline's field hashes with them, and a genesis operator's check 9
//! compares a position-2 baseline's fields with them.

use scp_did::Identifier;
use scp_event_log::leaf::{Actor, ContextLeafInputs, Event, LeafError};
use scp_event_log::payload::{HeadPair, MembershipChangePayload, encode_payload};
use scp_event_log::{EventLogError, EventPayload, EventType};

use super::acceptance::OperatorStates;
use super::baseline::BaselineFields;
use super::genesis::GenesisRecord;
use super::governance::state::{
    GenesisGovernance, GovernanceState, GovernanceStateError, GovernanceStateValue,
    GovernanceStateValueError,
};
use super::host_assignment::AssignmentList;
use super::key_positions::{FoundingPosition, IntegerField, RecoveredAt, founding_positions_form};
use super::roles::CapabilityCeiling;
use crate::jcs::{self, IntegerBound};

/// What [`founding_region_fields`] reads.
#[derive(Debug, Clone, Copy)]
pub struct FoundingRegionInput<'a> {
    /// The genesis record, with its `ContextParams`.
    pub genesis: &'a GenesisRecord,
    /// The start record's assignments, one per genesis operator.
    pub start: &'a AssignmentList,
    /// Each genesis operator's adopted key state, holding its genesis
    /// `key_state_head`.
    pub operator_states: &'a OperatorStates,
}

/// Why the founding region's fields could not be derived.
#[derive(Debug, thiserror::Error)]
pub enum FoundingRegionError {
    /// No key state is held for a genesis operator.
    #[error("no key state is held for genesis operator {operator}")]
    MissingState {
        /// The operator.
        operator: Identifier,
    },
    /// A genesis operator's `key_state_head` is not on its adopted log.
    #[error("genesis operator {operator}'s key_state_head is not on its log")]
    HeadNotOnLog {
        /// The operator.
        operator: Identifier,
    },
    /// `created_at_secs` plus `ttl` exceeds 2^64 − 1.
    #[error("the TTL deadline exceeds 2^64 - 1")]
    TtlDeadline,
    /// A founding leaf could not be built.
    #[error("a founding leaf could not be built: {0}")]
    Leaf(#[from] LeafError),
    /// A founding leaf's payload could not be encoded.
    #[error("a founding leaf's payload could not be encoded: {0}")]
    Payload(#[from] EventLogError),
    /// The genesis values or a founding leaf give no governance state.
    #[error("the founding region gives no governance state: {0}")]
    Governance(#[from] GovernanceStateError),
    /// The founding governance state's value does not read back.
    #[error("the founding governance state's value does not read back: {0}")]
    StateValue(#[from] GovernanceStateValueError),
    /// The governance policy or capability ceiling has no RFC 8785 form.
    #[error("a genesis policy has no RFC 8785 form")]
    NoRfc8785Form,
    /// A key position integer is above 2^53 − 1.
    #[error("key position field {field:?} holds {value}, above 2^53 - 1")]
    UnsafeInteger {
        /// The field.
        field: IntegerField,
        /// Its value.
        value: u64,
    },
}

/// The nine baseline fields in force at position 2 (`05-contexts.md`
/// §5.16.6, "Founding region", the baseline-fields bullet).
///
/// `governance_state` is the state the genesis values give after the F
/// founding leaves: `ContextCreated [genesis_hash]`, one `OutletRegistered`
/// per genesis outlet in ascending `outlet_id` order, and one `MemberJoined
/// [O, role]` per genesis operator in ascending order. `key_positions`
/// holds, for each genesis operator, the event at its genesis
/// `key_state_head` and the latest `RootRecovery` at or below it. The other
/// fields are the genesis values, the start record's assignments and the
/// genesis operator set.
///
/// # Errors
///
/// [`FoundingRegionError::MissingState`] and
/// [`FoundingRegionError::HeadNotOnLog`] for a genesis operator whose key
/// state does not hold its genesis head; and the errors of deriving the
/// fields.
pub fn founding_region_fields(
    input: FoundingRegionInput<'_>,
) -> Result<BaselineFields, FoundingRegionError> {
    let positions = founding_positions(input.genesis, input.operator_states)?;
    region_fields(input.genesis, input.start, &positions)
}

/// Each genesis operator's founding key position, read from its adopted
/// key state at its genesis `key_state_head`.
fn founding_positions(
    genesis: &GenesisRecord,
    operator_states: &OperatorStates,
) -> Result<Vec<FoundingPosition>, FoundingRegionError> {
    genesis
        .operator_set()
        .operators()
        .iter()
        .zip(genesis.operators())
        .map(|(operator, entry)| {
            let state = operator_states
                .get(operator)
                .ok_or(FoundingRegionError::MissingState {
                    operator: *operator,
                })?;
            let seq = state.sequence_of(&entry.key_state_head).map_err(|_| {
                FoundingRegionError::HeadNotOnLog {
                    operator: *operator,
                }
            })?;
            let recovered_at = state
                .root_recovery_at_or_below(seq)
                .map(|recovery| RecoveredAt::new(1, recovery.sequence, recovery.digest))
                .transpose()
                .map_err(|_| FoundingRegionError::UnsafeInteger {
                    field: IntegerField::RecoveredAtSeq,
                    value: seq,
                })?;
            Ok(FoundingPosition {
                identifier: *operator,
                head: HeadPair {
                    seq,
                    event_digest: entry.key_state_head,
                },
                recovered_at,
            })
        })
        .collect()
}

/// The nine fields from the genesis record, the start record's
/// assignments and the founding key positions.
pub(crate) fn region_fields(
    genesis: &GenesisRecord,
    start: &AssignmentList,
    positions: &[FoundingPosition],
) -> Result<BaselineFields, FoundingRegionError> {
    let params = genesis.params().params();
    let ttl_deadline = params
        .ttl
        .map(|ttl| {
            genesis
                .created_at_secs()
                .checked_add(ttl.as_secs())
                .ok_or(FoundingRegionError::TtlDeadline)
        })
        .transpose()?;
    let ceiling = CapabilityCeiling::new(params.ceiling.iter().cloned());
    let state = GovernanceState::from_leaves(
        GenesisGovernance {
            mode: params.mode,
            custom_roles: params.roles.clone(),
            ceiling: ceiling.clone(),
            model: params.governance.clone(),
            economic_policy: params.economic_policy.clone(),
            pseudonym_rotation: params.pseudonym_rotation,
            memory_scope: params.memory_scope,
            ttl_deadline,
            outlet_policy: params.outlet_registration_policy.clone(),
        },
        &founding_leaves(genesis)?,
    )?;
    Ok(BaselineFields {
        genesis_record: genesis.encode().to_vec(),
        governance_state: GovernanceStateValue::decode(state.governance_state_value())?,
        governance_policy: canonical(&params.governance)?,
        capability_ceiling: ceiling
            .rfc8785_form()
            .map_err(|_| FoundingRegionError::NoRfc8785Form)?,
        economic_policy: state.economic_policy_value().to_vec(),
        key_positions: founding_positions_form(positions)
            .map_err(|(field, value)| FoundingRegionError::UnsafeInteger { field, value })?,
        open_proposals: b"[]".to_vec(),
        host_assignments: start.clone(),
        operator_set: *genesis.operator_set(),
    })
}

/// The F founding leaves, each at `created_at_secs` with its predecessor's
/// leaf hash, or 32 zero bytes at sequence 0.
fn founding_leaves(genesis: &GenesisRecord) -> Result<Vec<Event>, FoundingRegionError> {
    let params = genesis.params().params();
    let creator = Actor::Identity(genesis.creator());
    let genesis_hash = genesis.genesis_hash();
    let mut leaves: Vec<Event> = Vec::new();
    let mut sequence = 0u64;
    let mut append = |event_type, actor_did, payload| -> Result<(), FoundingRegionError> {
        let prev_hash = leaves.last().map_or([0; 32], Event::leaf_hash);
        leaves.push(Event::context_leaf(ContextLeafInputs {
            event_type,
            actor_did,
            timestamp: genesis.created_at_secs(),
            sequence,
            payload,
            prev_hash,
        })?);
        sequence += 1;
        Ok(())
    };
    append(
        EventType::ContextCreated,
        creator,
        encode_payload(&(serde_bytes::Bytes::new(&genesis_hash),))?,
    )?;
    let mut outlets: Vec<_> = params.outlets.iter().collect();
    outlets.sort_by(|a, b| a.outlet_id().cmp(b.outlet_id()));
    for header in outlets {
        append(
            EventType::OutletRegistered,
            creator,
            EventPayload {
                data: header.encode(),
            },
        )?;
    }
    for (operator, entry) in genesis
        .operator_set()
        .operators()
        .iter()
        .zip(genesis.operators())
    {
        append(
            EventType::MemberJoined,
            Actor::Identity(*operator),
            encode_payload(&MembershipChangePayload {
                subject_did: operator.to_string(),
                role_name: entry.role.clone(),
            })?,
        )?;
    }
    Ok(leaves)
}

/// The RFC 8785 bytes of `value`.
fn canonical(value: &impl serde::Serialize) -> Result<Vec<u8>, FoundingRegionError> {
    jcs::to_vec(value, IntegerBound::Safe).map_err(|_| FoundingRegionError::NoRfc8785Form)
}

#[cfg(test)]
mod tests;
