//! Acceptance of a record's record signatures, live or as log-anchored
//! evidence.
//!
//! Source: `05-contexts.md` §5.16.5 "Acceptance". A member accepts a live
//! record only when at least `operator_threshold` distinct operators of the
//! operator set in force sign it, and each counted signature meets three
//! conditions:
//!
//! 1. it verifies under its named host key, which the member takes from
//!    the operator's key state by its `host_key_id`;
//! 2. that host key is the one its operator's signer assignment names, and
//!    it is `Current` in a host role at the latest state the member adopted
//!    for that operator;
//! 3. its key-state head lies on that operator's log at or after the
//!    key-state head of the last record the member accepted from that
//!    operator.
//!
//! A record at a position is checked against the assignments in force
//! there; a record that sits at no position, an address record or a
//! node-list record, against the operator set at the member's verified head
//! and the assignments it carries, each its operator's current assignment.
//! A signature that fails a condition is not counted.
//!
//! Every other record, checked as log-anchored evidence, counts a signature
//! that verifies under a host key `Current` in a host role at its
//! `key_state_head` and named by its operator's assignment in force at the
//! record's position, from at least `operator_threshold` distinct operators
//! of the operator set in force there. A host key its operator's log marks
//! `Compromised` counts only inside the member's first-seen record
//! (§5.16.5 "Attribution"; `09-security-model.md` §9.7.1). [`accept_record`]
//! takes either check through the required [`Acceptance`] choice.
//!
//! Every read of a host key's condition takes the signing operator's own
//! key state, found by its identifier in [`OperatorStates`], so another
//! identity's log that lists the same key bytes bears on nothing.

use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::{ChainView, ResolvedState};

use super::chain::{
    HostKeyStanding, ReceivedRecordSig, SignedRecord, SignerRule, signer_digest,
    verify_record_signature,
};
use super::first_seen::{FirstSeenMark, FirstSeenSet};
use super::genesis::OperatorSet;
use super::host_assignment::{AssignmentInForce, CurrentAssignment};
use super::submission::{FirstSeen, HeldGenesis};
use crate::crypto::anchored_key::{FreshState, current_host};

/// Why a record's signature set is not accepted as live, or why the
/// inputs of the check are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AcceptanceError {
    /// Two key states of one identity.
    #[error("two key states of one operator")]
    DuplicateOperatorState,
    /// Two signer assignments of one operator.
    #[error("two signer assignments of one operator")]
    DuplicateSignerAssignment,
    /// Two last accepted heads of one operator.
    #[error("two last accepted heads of one operator")]
    DuplicateLastHead,
    /// Assignments in force for a record that carries its signers'
    /// assignments, or current assignments for a record at a position.
    #[error("the signer assignments are not of the kind the record's signer rule takes")]
    RuleMismatch,
    /// An assignment in force at another position than the record's.
    #[error("a signer assignment is in force at another position than the record's")]
    PositionMismatch,
    /// A current assignment the record does not carry.
    #[error("the record does not carry a signer assignment")]
    NotCarried,
    /// The record, or a signer assignment, is of another context than the
    /// held genesis.
    #[error("the record or a signer assignment is of another context")]
    ContextMismatch,
    /// Fewer than the threshold of distinct operators counted.
    #[error("{counted} counted operators, below the threshold {threshold}")]
    BelowThreshold {
        /// The distinct operators counted.
        counted: u32,
        /// The operator set's `operator_threshold`.
        threshold: u32,
    },
}

/// The key states a member adopted for the operators it checks, each keyed
/// by its own identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorStates {
    /// Sorted by `identifier()`, one per identity.
    states: Vec<ResolvedState>,
}

impl OperatorStates {
    /// Keys each state by its own `identifier()`; no caller supplies a key,
    /// so no state stands for another identity.
    ///
    /// # Errors
    ///
    /// [`AcceptanceError::DuplicateOperatorState`] for two states of one
    /// identity.
    pub fn new(mut states: Vec<ResolvedState>) -> Result<Self, AcceptanceError> {
        states.sort_by(|a, b| a.identifier().as_bytes().cmp(b.identifier().as_bytes()));
        if states
            .windows(2)
            .any(|pair| pair[0].identifier() == pair[1].identifier())
        {
            return Err(AcceptanceError::DuplicateOperatorState);
        }
        Ok(Self { states })
    }

    /// The state of `operator`, when one is held.
    #[must_use]
    pub fn get(&self, operator: &Identifier) -> Option<&ResolvedState> {
        self.states
            .binary_search_by(|state| state.identifier().as_bytes().cmp(operator.as_bytes()))
            .ok()
            .and_then(|at| self.states.get(at))
    }
}

/// The assignment each signer of a record signs under, of the kind the
/// record's [`SignerRule`] takes, one per operator.
#[derive(Debug, Clone, Copy)]
pub enum SignerAssignments<'a> {
    /// Assignments in force at the record's position.
    InForce(&'a [AssignmentInForce]),
    /// Current assignments the record carries.
    Current(&'a [CurrentAssignment]),
}

/// The key-state head of the last record a member accepted from an
/// operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LastAcceptedHead {
    /// The operator.
    pub operator: Identifier,
    /// The `key_state_head` that operator's counted signature named.
    pub key_state_head: [u8; 32],
}

/// The inputs of [`accept_live`].
#[derive(Debug, Clone, Copy)]
pub struct LiveAcceptanceInput<'a> {
    /// The member's held genesis.
    pub genesis: &'a HeldGenesis,
    /// The operator set in force at the record's position, or at the
    /// member's verified head for a record that sits at no position.
    pub operator_set: &'a OperatorSet,
    /// Each signing operator's assignment, one per operator.
    pub signers: SignerAssignments<'a>,
    /// The member's latest adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The verifier's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1, attestation class): a state
    /// that is not lists no key `Current` for this check, so its operator's
    /// signature counts for nothing and mints no first-seen mark.
    pub now: SystemTime,
    /// The key-state head of the last record the member accepted from each
    /// operator, at most one per operator.
    pub last_accepted_heads: &'a [LastAcceptedHead],
}

/// A record whose signature set passed live acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedRecord {
    record_digest: [u8; 32],
    genesis_hash: [u8; 32],
    counted: Vec<Identifier>,
    signers: Vec<(Identifier, [u8; 32])>,
    marks: Vec<FirstSeenMark>,
}

impl AcceptedRecord {
    /// The `record_digest` the counted signatures verified over.
    #[must_use]
    pub const fn record_digest(&self) -> &[u8; 32] {
        &self.record_digest
    }

    /// The `genesis_hash` of the record's context.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The counted operators, in ascending byte order.
    #[must_use]
    pub fn counted(&self) -> &[Identifier] {
        &self.counted
    }

    /// The (`operator`, `host_key_id`) signers of the counted signatures,
    /// in ascending byte order of operators.
    #[must_use]
    pub fn counted_signers(&self) -> &[(Identifier, [u8; 32])] {
        &self.signers
    }

    /// The first-seen mark of each counted signature that verified under a
    /// host key its operator's log does not list `Compromised`
    /// (`09-security-model.md` §9.7.1), which a member that accepts the
    /// record at first sight records in its [`FirstSeenSet`].
    #[must_use]
    pub fn first_seen_marks(&self) -> &[FirstSeenMark] {
        &self.marks
    }
}

/// One signer assignment as the check reads it.
struct Signer {
    operator: Identifier,
    host_key_id: [u8; 32],
}

/// Checks the pairing of `signers` with `rule`, the context of each, and
/// one signer per operator, and returns each signer's (operator,
/// `host_key_id`).
fn signers_of(
    signers: SignerAssignments<'_>,
    rule: SignerRule<'_>,
    genesis_hash: &[u8; 32],
) -> Result<Vec<Signer>, AcceptanceError> {
    let other_context = match signers {
        SignerAssignments::InForce(list) => list
            .iter()
            .any(|in_force| in_force.genesis_hash() != genesis_hash),
        SignerAssignments::Current(list) => list
            .iter()
            .any(|current| current.genesis_hash() != genesis_hash),
    };
    if other_context {
        return Err(AcceptanceError::ContextMismatch);
    }
    let signers: Vec<Signer> = match (signers, rule) {
        (SignerAssignments::InForce(list), SignerRule::InForceAt(position)) => list
            .iter()
            .map(|in_force| {
                if in_force.position() == position {
                    Ok(Signer {
                        operator: *in_force.operator(),
                        host_key_id: *in_force.host_key_id(),
                    })
                } else {
                    Err(AcceptanceError::PositionMismatch)
                }
            })
            .collect::<Result<_, _>>()?,
        (SignerAssignments::Current(list), SignerRule::Carried(carried)) => list
            .iter()
            .map(|current| {
                if carried.iter().any(|assignment| {
                    assignment.is_same_assignment(current.assignment(), genesis_hash)
                }) {
                    Ok(Signer {
                        operator: *current.operator(),
                        host_key_id: *current.host_key_id(),
                    })
                } else {
                    Err(AcceptanceError::NotCarried)
                }
            })
            .collect::<Result<_, _>>()?,
        (SignerAssignments::InForce(_), SignerRule::Carried(_))
        | (SignerAssignments::Current(_), SignerRule::InForceAt(_)) => {
            return Err(AcceptanceError::RuleMismatch);
        }
    };
    for (at, signer) in signers.iter().enumerate() {
        if signers[..at]
            .iter()
            .any(|held| held.operator == signer.operator)
        {
            return Err(AcceptanceError::DuplicateSignerAssignment);
        }
    }
    Ok(signers)
}

/// Whether `sig` meets §5.16.5's three conditions for its operator, read
/// from that operator's own key state only: `host_key_id` is the `key_id` of
/// the host key the operator's signer assignment names, and `last_head` the
/// key-state head of the last record accepted from that operator, where
/// condition 3 binds. The key the signature verifies under is the one the
/// operator's state installs in the `Host` role for that `key_id`, and a key
/// whose `key_id` differs is refused.
///
/// Live acceptance and `09-security-model.md` §9.6.3 step 2, over a chain a
/// party resolved or a chain a node retains, all count here, each over a
/// state the freshness check passed.
pub(crate) fn counts<S: ChainView + ?Sized>(
    sig: &ReceivedRecordSig,
    record_digest: &[u8; 32],
    host_key_id: &[u8; 32],
    fresh: &FreshState<'_, S>,
    last_head: Option<&[u8; 32]>,
) -> bool {
    let state = fresh.state();
    // Condition 2: the signer assignment names the host key, and the
    // operator's own state lists it `Current` in a host role.
    if sig.host_key_id != *host_key_id {
        return false;
    }
    let Ok(entry) = current_host(fresh, &sig.operator, &sig.host_key_id) else {
        return false;
    };
    // Condition 3: the head is on the operator's log, at or after the last
    // accepted head.
    let Ok(at) = state.sequence_of(&sig.key_state_head) else {
        return false;
    };
    if let Some(last) = last_head {
        match state.sequence_of(last) {
            Ok(floor) if at >= floor => {}
            _ => return false,
        }
    }
    // Condition 1: the signature verifies under the host key, whose
    // `key_id` is the one the signature names.
    verify_record_signature(
        &entry.key,
        record_digest,
        &sig.operator,
        &sig.host_key_id,
        &sig.key_state_head,
        &sig.signature,
    )
    .is_ok()
}

/// §5.16.5 "Acceptance" for a live record.
///
/// The record's signature set passes when at least `operator_threshold`
/// distinct operators of `input.operator_set` each have a signature that
/// meets the three conditions.
///
/// The inputs are checked first, in this order: the record and every
/// signer assignment are of `input.genesis`'s context; the signer
/// assignments are of the kind the record's signer rule takes, in force at
/// its position or carried by it; and no operator has two signer
/// assignments or two last heads. A signature by an operator outside the
/// set, with no signer assignment or no key state, or that fails a
/// condition is not counted; a signature passed twice counts once.
///
/// RCTX-011 criterion 1 has every live check call it, and RCTX-031 criterion 6 every receipt and refusal a member client accepts.
///
/// # Errors
///
/// [`AcceptanceError::ContextMismatch`], [`AcceptanceError::RuleMismatch`],
/// [`AcceptanceError::PositionMismatch`], [`AcceptanceError::NotCarried`],
/// [`AcceptanceError::DuplicateSignerAssignment`],
/// [`AcceptanceError::DuplicateLastHead`], and
/// [`AcceptanceError::BelowThreshold`] naming the count.
pub fn accept_live(
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    input: LiveAcceptanceInput<'_>,
) -> Result<AcceptedRecord, AcceptanceError> {
    let genesis_hash = input.genesis.genesis_hash();
    if record.genesis_hash() != genesis_hash {
        return Err(AcceptanceError::ContextMismatch);
    }
    let signers = signers_of(input.signers, record.signer_rule(), genesis_hash)?;
    for (at, head) in input.last_accepted_heads.iter().enumerate() {
        if input.last_accepted_heads[..at]
            .iter()
            .any(|held| held.operator == head.operator)
        {
            return Err(AcceptanceError::DuplicateLastHead);
        }
    }
    let record_digest = record.record_digest();
    let mut counted: Vec<(Identifier, [u8; 32])> = Vec::new();
    let mut marks: Vec<FirstSeenMark> = Vec::new();
    for sig in sigs {
        if counted
            .iter()
            .any(|(operator, _)| *operator == sig.operator)
            || !input.operator_set.operators().contains(&sig.operator)
        {
            continue;
        }
        let Some(signer) = signers
            .iter()
            .find(|signer| signer.operator == sig.operator)
        else {
            continue;
        };
        // A state that is not fresh lists no key `Current` here (§9.7.1).
        let Some(fresh) = input
            .operator_states
            .get(&sig.operator)
            .and_then(|state| FreshState::check(state, input.now).ok())
        else {
            continue;
        };
        let last_head = input
            .last_accepted_heads
            .iter()
            .find(|head| head.operator == sig.operator);
        if counts(
            sig,
            &record_digest,
            &signer.host_key_id,
            &fresh,
            last_head.map(|head| &head.key_state_head),
        ) {
            counted.push((sig.operator, sig.host_key_id));
            // `counts` verified the signature under a host key the
            // operator's fresh state lists `Current`.
            marks.push(FirstSeenMark::verified(signer_digest(
                &record_digest,
                &sig.operator,
                &sig.host_key_id,
                &sig.key_state_head,
            )));
        }
    }
    counted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let count = u32::try_from(counted.len()).unwrap_or(u32::MAX);
    let threshold = input.operator_set.operator_threshold();
    if count < threshold {
        return Err(AcceptanceError::BelowThreshold {
            counted: count,
            threshold,
        });
    }
    Ok(AcceptedRecord {
        record_digest,
        genesis_hash: *genesis_hash,
        counted: counted.iter().map(|(operator, _)| *operator).collect(),
        signers: counted,
        marks,
    })
}

/// The inputs of the log-anchored check of [`accept_record`].
#[derive(Debug, Clone, Copy)]
pub struct AnchoredAcceptanceInput<'a> {
    /// The member's held genesis.
    pub genesis: &'a HeldGenesis,
    /// The operator set in force at the record's position.
    pub operator_set: &'a OperatorSet,
    /// Each operator's assignment in force at the record's position, from
    /// [`assignments_in_force_at`](super::host_assignment::assignments_in_force_at).
    pub in_force: &'a [AssignmentInForce],
    /// The member's adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The verifier's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1, log-anchored class).
    pub now: SystemTime,
    /// The member's first-seen records (`09-security-model.md` §9.7.1),
    /// read for each signature by its own mark. A record of the signature
    /// alone admits it under a host key its operator's log marks
    /// `Compromised`.
    pub first_seen: &'a FirstSeenSet,
}

/// How a member checks a record, a choice its caller states.
#[derive(Debug, Clone, Copy)]
pub enum Acceptance<'a> {
    /// The record is live for the member (§5.16.5 "Acceptance"); the check
    /// is [`accept_live`].
    Live(LiveAcceptanceInput<'a>),
    /// Every other record: log-anchored evidence at each signature's
    /// `key_state_head`, under the assignments in force at its position.
    LogAnchored(AnchoredAcceptanceInput<'a>),
}

/// §5.16.5 "Acceptance" for a record, live or as log-anchored evidence, as
/// `acceptance` states.
///
/// The [`Acceptance::Live`] arm is [`accept_live`]. The
/// [`Acceptance::LogAnchored`] arm takes a record at a position only, and
/// checks its inputs in this order: the record's signer rule names a
/// position; the record and every assignment in force are of the held
/// genesis's context; every assignment in force is for that position; no
/// operator has two. A signature then counts only when its operator is in
/// the set, an assignment in force names its host key, a key state is held
/// for it, it verifies as log-anchored evidence
/// ([`ReceivedRecordSig::verify_log_anchored`]), and its host key is not
/// marked `Compromised` unless the member holds its first-seen record. Each
/// operator counts once.
///
/// # Errors
///
/// For the live arm, the errors of [`accept_live`]. For the log-anchored
/// arm, [`AcceptanceError::RuleMismatch`] for a record that carries its
/// signers' assignments, [`AcceptanceError::ContextMismatch`],
/// [`AcceptanceError::PositionMismatch`],
/// [`AcceptanceError::DuplicateSignerAssignment`] and
/// [`AcceptanceError::BelowThreshold`].
pub fn accept_record(
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    acceptance: Acceptance<'_>,
) -> Result<AcceptedRecord, AcceptanceError> {
    match acceptance {
        Acceptance::Live(input) => accept_live(record, sigs, input),
        Acceptance::LogAnchored(input) => accept_anchored(record, sigs, input),
    }
}

/// The log-anchored arm of [`accept_record`].
fn accept_anchored(
    record: &dyn SignedRecord,
    sigs: &[ReceivedRecordSig],
    input: AnchoredAcceptanceInput<'_>,
) -> Result<AcceptedRecord, AcceptanceError> {
    let SignerRule::InForceAt(position) = record.signer_rule() else {
        return Err(AcceptanceError::RuleMismatch);
    };
    let genesis_hash = input.genesis.genesis_hash();
    if record.genesis_hash() != genesis_hash
        || input
            .in_force
            .iter()
            .any(|in_force| in_force.genesis_hash() != genesis_hash)
    {
        return Err(AcceptanceError::ContextMismatch);
    }
    if input
        .in_force
        .iter()
        .any(|in_force| in_force.position() != position)
    {
        return Err(AcceptanceError::PositionMismatch);
    }
    for (at, in_force) in input.in_force.iter().enumerate() {
        if input.in_force[..at]
            .iter()
            .any(|held| held.operator() == in_force.operator())
        {
            return Err(AcceptanceError::DuplicateSignerAssignment);
        }
    }
    let record_digest = record.record_digest();
    let mut counted: Vec<(Identifier, [u8; 32])> = Vec::new();
    let mut marks: Vec<FirstSeenMark> = Vec::new();
    for sig in sigs {
        if counted
            .iter()
            .any(|(operator, _)| *operator == sig.operator)
            || !input.operator_set.operators().contains(&sig.operator)
            || !input.in_force.iter().any(|in_force| {
                *in_force.operator() == sig.operator && *in_force.host_key_id() == sig.host_key_id
            })
        {
            continue;
        }
        let Some(state) = input.operator_states.get(&sig.operator) else {
            continue;
        };
        let Ok(verified) = sig.verify_log_anchored(record, state, input.now) else {
            continue;
        };
        if matches!(verified.standing(), HostKeyStanding::Compromised { .. })
            && input.first_seen.standing(&verified.first_seen_key()) == FirstSeen::Unrecorded
        {
            continue;
        }
        counted.push((sig.operator, sig.host_key_id));
        marks.extend(verified.first_seen_mark());
    }
    counted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let count = u32::try_from(counted.len()).unwrap_or(u32::MAX);
    let threshold = input.operator_set.operator_threshold();
    if count < threshold {
        return Err(AcceptanceError::BelowThreshold {
            counted: count,
            threshold,
        });
    }
    Ok(AcceptedRecord {
        record_digest,
        genesis_hash: *genesis_hash,
        counted: counted.iter().map(|(operator, _)| *operator).collect(),
        signers: counted,
        marks,
    })
}

#[cfg(test)]
mod tests;
