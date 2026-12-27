//! Evidence verification (`09-security-model.md` §9.9.3, "Two proofs" and
//! step 1; `05-contexts.md` §5.16.5, "Attribution"): what a member checks
//! from evidence's bytes and its signers' key-event logs before it raises an
//! alert or re-founds.

use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::{
    DropEvidence, Equivocation, Evidence, EvidenceError, EvidenceTag, FoundingCondition,
    FoundingEvidence, OPERATOR_SET_CONDITION_INDICES, read_baseline_hash, read_chain_entry,
    read_receipt,
};
use crate::context::acceptance::OperatorStates;
use crate::context::baseline::BaselineHashForm;
use crate::context::chain::{
    ChainItem, ENTRY0_PREVIOUS, HostKeyStanding, ReceivedRecordSig, SignedRecord, entry_digest,
    item_hash,
};
use crate::context::context_record::ContextRecord;
use crate::context::first_seen::{FirstSeenMark, FirstSeenSet};
use crate::context::founding_region::{
    FoundingRegionError, FoundingRegionInput, founding_region_fields,
};
use crate::context::genesis::{
    GenesisCheck, GenesisRecord, GenesisRecordError, OperatorSet, PairCheck,
};
use crate::context::governance::state::GovernanceStateValue;
use crate::context::host_assignment::{AssignmentList, HostAssignment};
use crate::context::params::GenesisParams;
use crate::context::submission::{AdKind, FirstSeen, HeldGenesis, ItemBytes, ItemKind, Submission};

/// What [`Evidence::verify`] reads besides the evidence.
#[derive(Debug, Clone, Copy)]
pub struct EvidenceCheck<'a> {
    /// The member's held genesis: every record of the evidence, and every
    /// assignment it carries, is of this context.
    pub genesis: &'a HeldGenesis,
    /// The operator set in force at the proof's position, from the member's
    /// own chain; a signature of an operator outside it does not count.
    /// Founding evidence reads the genesis operator set from `g` instead.
    pub operator_set: &'a OperatorSet,
    /// The member's adopted key state of each signer.
    pub operator_states: &'a OperatorStates,
    /// The verifier's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1, log-anchored class).
    pub now: SystemTime,
    /// The member's first-seen records, one per signature
    /// (`09-security-model.md` §9.7.1, §9.9.3): each record signature of
    /// the evidence, and each signature of `g`, is read under the member's
    /// record of that signature alone, never of the record carrying it.
    pub first_seen: &'a FirstSeenSet,
    /// The standing pair founding evidence's `g` is checked against
    /// (`05-contexts.md` §5.16.6 check 4); proofs do not read it.
    pub pair: PairCheck<'a>,
}

/// Domain separator of `act_id`.
const ACT_SEPARATOR: &[u8] = b"SCP-CONTEXT-ACT-V1:";

/// The identity of the act evidence proves (`09-security-model.md` §9.9.3
/// step 1, "The act").
///
/// It is `SHA-256("SCP-CONTEXT-ACT-V1:" ‖ act)` over the
/// act's position and record digests, with no record signature and no
/// assignment, so evidence of one act that carries other signatures has
/// one `ActId`. Only the evidence verifier builds one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActId([u8; 32]);

impl ActId {
    /// `act_id`'s 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `act_id` over `act`'s parts in order.
    fn over(parts: &[&[u8]]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(ACT_SEPARATOR);
        for part in parts {
            hasher.update(part);
        }
        Self(hasher.finalize().into())
    }
}

/// Evidence that verified, with the operators it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEvidence {
    tag: EvidenceTag,
    act_id: ActId,
    evidence_hash: [u8; 32],
    genesis_hash: [u8; 32],
    named: Vec<Identifier>,
    marks: Vec<FirstSeenMark>,
}

impl VerifiedEvidence {
    /// The evidence's tag.
    #[must_use]
    pub const fn tag(&self) -> EvidenceTag {
        self.tag
    }

    /// The identity of the act the evidence proves, the same for every
    /// signature set its records carry.
    #[must_use]
    pub const fn act_id(&self) -> &ActId {
        &self.act_id
    }

    /// `evidence_hash`, over `evidence_core`.
    #[must_use]
    pub const fn evidence_hash(&self) -> &[u8; 32] {
        &self.evidence_hash
    }

    /// The `genesis_hash` of the context the evidence is about.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The operators the evidence names, ascending: those whose counted
    /// signatures attribute misconduct ("Who the evidence names"). Empty
    /// when every such signature is under a host key its operator's log
    /// marks `Compromised` outside first-seen; the evidence still counts
    /// toward re-founding.
    #[must_use]
    pub fn named(&self) -> &[Identifier] {
        &self.named
    }

    /// The first-seen mark of each signature the verification counted
    /// under a key its signer's log does not list `Compromised`: each
    /// counted record signature, and under founding evidence each
    /// signature of `g` (`09-security-model.md` §9.7.1). A member that
    /// verifies the evidence at first sight records these in its
    /// [`FirstSeenSet`].
    #[must_use]
    pub fn first_seen_marks(&self) -> &[FirstSeenMark] {
        &self.marks
    }
}

/// What a verification returns before [`VerifiedEvidence`] wraps it: the
/// named operators and the first-seen marks of the signatures it counted.
type Outcome = (Vec<Identifier>, Vec<FirstSeenMark>);

/// Which signed record of the evidence a count is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceRecord {
    /// An equivocation's `e1`.
    E1,
    /// An equivocation's `e2`.
    E2,
    /// A drop's receipt `r`.
    Receipt,
    /// A drop's chain entry `e`.
    Entry,
    /// Founding evidence's start entry `se`.
    StartEntry,
    /// Founding evidence's baseline `bh`.
    Baseline,
}

/// Why evidence does not verify. No variant carries bytes from the input.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceVerifyError {
    /// The evidence is refused by its codec.
    #[error("the evidence is refused by its codec: {0}")]
    Malformed(#[from] EvidenceError),
    /// A record of the evidence, or `g`, is of another context than the
    /// member's held genesis.
    #[error("a record of the evidence is of another context")]
    ContextMismatch,
    /// An equivocation's two entries name two positions.
    #[error("an equivocation's entries name two positions")]
    PositionsDiffer,
    /// A drop's receipt and entry name two positions.
    #[error("a drop's receipt and entry name two positions")]
    PositionMismatch,
    /// A drop's entry orders the item its receipt names.
    #[error("a drop's entry orders the item its receipt names")]
    ItemMatchesReceipt,
    /// SHA-256 of a drop's `s` is not its receipt's `submission_hash`.
    #[error("a drop's submission is not the one its receipt names")]
    SubmissionHashMismatch,
    /// A drop's `s` is no submission.
    #[error("a drop's submission does not decode")]
    MalformedSubmission,
    /// A drop's `s` is of a kind other than 0x01, 0x02 or 0x03.
    #[error("a drop's submission is not of kind 0x01, 0x02 or 0x03")]
    SubmissionKind,
    /// An assignment the evidence carries names an identity outside the
    /// operator set, or does not verify as log-anchored evidence under its
    /// operator's `#active` key at its `key_state_head` over the held
    /// `genesis_hash`.
    #[error("the evidence carries an assignment of {operator} that does not verify")]
    AssignmentNotVerified {
        /// The assignment's operator.
        operator: Identifier,
    },
    /// A proof carries an assignment for a pair none of whose record
    /// signatures it counts.
    #[error("the proof carries an assignment of {operator} no counted signature uses")]
    UnusedAssignment {
        /// The assignment's operator.
        operator: Identifier,
    },
    /// A record carries fewer than the threshold of counted signatures.
    #[error("{record:?} carries {counted} counted signatures, below the threshold {threshold}")]
    BelowThreshold {
        /// The record.
        record: EvidenceRecord,
        /// The signatures counted.
        counted: u32,
        /// The operator threshold.
        threshold: u32,
    },
    /// An observation proves nothing to a verifier of another member's
    /// evidence.
    #[error("an observation is not verifiable by another member")]
    ObservationNotVerifiable,
    /// Founding evidence's `c` is refused as `ContextParams`.
    #[error("founding evidence's c is refused as ContextParams")]
    Params,
    /// SHA-256 of `c` is not `g`'s `params_hash`.
    #[error("SHA-256 of c is not g's params_hash")]
    ParamsHash,
    /// `g` fails §5.16.6 check 3 or 4.
    #[error("g fails a genesis check: {0}")]
    Genesis(GenesisRecordError),
    /// No key state is held for a genesis operator.
    #[error("no key state is held for genesis operator {operator}")]
    MissingState {
        /// The operator.
        operator: Identifier,
    },
    /// `bh`'s hash at index 0 is not SHA-256 of `g`.
    #[error("bh's field 0 hash is not SHA-256 of g")]
    GenesisFieldHash,
    /// SHA-256 of a `v` field is not the hash `bh` holds at its index.
    #[error("SHA-256 of v field {0} is not bh's hash at that index")]
    FieldHashMismatch(u32),
    /// A `v` field that passed its hash check does not decode in its
    /// §5.16.6 form.
    #[error("v field {0} does not decode in its baseline form")]
    MalformedField(u32),
    /// `se` does not name `g`'s context, position 1, `si`'s item hash and
    /// position 0's `entry_digest`.
    #[error("se does not name the start record at position 1")]
    StartEntry,
    /// `si` is no start record holding one assignment per genesis operator.
    #[error("si is no start record of the genesis operators")]
    StartItem,
    /// An assignment of `si` does not verify under its operator's `#active`.
    #[error("the start assignment of {operator} does not verify")]
    StartAssignment {
        /// The operator.
        operator: Identifier,
    },
    /// The founding region's fields could not be derived.
    #[error("the founding region's fields could not be derived: {0}")]
    Region(#[from] FoundingRegionError),
    /// The founding evidence's condition does not hold, so it proves no
    /// misconduct.
    #[error("the founding evidence proves no contradiction")]
    NoContradiction,
}

impl Evidence {
    /// Verifies the evidence from its bytes and its signers' key-event logs
    /// (`09-security-model.md` §9.9.3).
    ///
    /// For an equivocation and a drop, a record signature counts only when
    /// its operator is in `check.operator_set`, the proof carries the
    /// assignment for its (operator, host key) pair and that assignment
    /// verifies as log-anchored evidence under the held genesis, whatever
    /// later mark its `#active` key carries, and the signature verifies as
    /// log-anchored evidence. A signature under a host key its operator's
    /// log marks `Compromised` counts toward the threshold and names no
    /// operator outside first-seen. The proof is refused when it carries an
    /// assignment no counted signature uses, then when a record has fewer
    /// than `operator_threshold` counted signatures. An observation is
    /// refused. Founding evidence runs step 1's checks in the order its
    /// errors list.
    ///
    /// # Errors
    ///
    /// An [`EvidenceVerifyError`] naming the first check that fails.
    pub fn verify(
        &self,
        check: EvidenceCheck<'_>,
    ) -> Result<VerifiedEvidence, EvidenceVerifyError> {
        let (named, marks) = match self {
            Self::Equivocation(equivocation) => verify_equivocation(equivocation, &check)?,
            Self::Drop(drop) => verify_drop(drop, &check)?,
            Self::Observation(_) => return Err(EvidenceVerifyError::ObservationNotVerifiable),
            Self::Founding(founding) => verify_founding(founding, &check)?,
        };
        Ok(VerifiedEvidence {
            tag: self.tag(),
            act_id: self.act_id(check.genesis.genesis_hash())?,
            evidence_hash: self.hash()?,
            genesis_hash: *check.genesis.genesis_hash(),
            named,
            marks,
        })
    }
}

impl Evidence {
    /// `act_id` (`09-security-model.md` §9.9.3 step 1, "The act"). The
    /// records are read again through their decoders, which the verifier
    /// already ran on them.
    fn act_id(&self, genesis_hash: &[u8; 32]) -> Result<ActId, EvidenceError> {
        let tag = [self.tag() as u8];
        Ok(match self {
            Self::Equivocation(equivocation) => {
                let (e1, e2) = (
                    read_chain_entry(equivocation.e1())?,
                    read_chain_entry(equivocation.e2())?,
                );
                ActId::over(&[
                    &tag,
                    &e1.fields().position.to_be_bytes(),
                    &e1.entry_digest(),
                    &e2.entry_digest(),
                ])
            }
            Self::Drop(drop) => {
                let entry = read_chain_entry(drop.e())?;
                let receipt = read_receipt(entry.fields().genesis_hash, drop.r())?;
                ActId::over(&[
                    &tag,
                    &receipt.fields().position.to_be_bytes(),
                    &receipt.fields().submission_hash,
                    &entry.entry_digest(),
                ])
            }
            Self::Observation(observation) => {
                let entry = read_chain_entry(observation.e())?;
                ActId::over(&[
                    &tag,
                    &entry.fields().position.to_be_bytes(),
                    &entry.entry_digest(),
                ])
            }
            Self::Founding(founding) => ActId::over(&[
                &tag,
                genesis_hash,
                &read_baseline_hash(founding.bh())?.baseline_digest(genesis_hash),
            ]),
        })
    }
}

/// One record's counted signers: each operator, and whether its signature
/// attributes misconduct.
type Counted = Vec<(Identifier, bool)>;

/// The signers of one record that count under `assignments`.
///
/// `valid[i]` is whether `assignments[i]` verified; a signature whose pair's
/// assignment verified and that counts marks `used[i]`.
struct Counter<'c> {
    check: &'c EvidenceCheck<'c>,
    operators: &'c [Identifier],
    assignments: &'c [HostAssignment],
    valid: Vec<bool>,
    used: Vec<bool>,
    marks: Vec<FirstSeenMark>,
}

impl<'c> Counter<'c> {
    fn new(
        check: &'c EvidenceCheck<'c>,
        operators: &'c [Identifier],
        assignments: &'c [HostAssignment],
    ) -> Self {
        let valid = assignments
            .iter()
            .map(|assignment| {
                operators.contains(&assignment.operator)
                    && check
                        .operator_states
                        .get(&assignment.operator)
                        .is_some_and(|state| {
                            assignment
                                .verify_anchored(check.genesis, state, check.now)
                                .is_ok()
                        })
            })
            .collect();
        Self {
            check,
            operators,
            assignments,
            valid,
            used: vec![false; assignments.len()],
            marks: Vec::new(),
        }
    }

    fn count(&mut self, record: &dyn SignedRecord, sigs: &[ReceivedRecordSig]) -> Counted {
        let mut counted = Vec::new();
        for sig in sigs {
            if !self.operators.contains(&sig.operator) {
                continue;
            }
            let Some(at) = self.assignments.iter().position(|assignment| {
                assignment.operator == sig.operator
                    && *assignment.host_key.as_bytes() == sig.host_key
            }) else {
                continue;
            };
            if !self.valid[at] {
                continue;
            }
            let Some(state) = self.check.operator_states.get(&sig.operator) else {
                continue;
            };
            let Ok(verified) = sig.verify_log_anchored(record, state, self.check.now) else {
                continue;
            };
            self.used[at] = true;
            self.marks.extend(verified.first_seen_mark());
            let attributes = verified.standing() == HostKeyStanding::Uncompromised
                || self.check.first_seen.standing(&verified.first_seen_key())
                    == FirstSeen::Recorded;
            counted.push((sig.operator, attributes));
        }
        counted
    }

    /// Refuses, in the assignments' order, one that does not verify and one
    /// no counted signature used.
    fn check_used(&self) -> Result<(), EvidenceVerifyError> {
        for ((assignment, valid), used) in self.assignments.iter().zip(&self.valid).zip(&self.used)
        {
            let operator = assignment.operator;
            if !valid {
                return Err(EvidenceVerifyError::AssignmentNotVerified { operator });
            }
            if !used {
                return Err(EvidenceVerifyError::UnusedAssignment { operator });
            }
        }
        Ok(())
    }
}

/// Refuses `counted` below `threshold`.
fn check_threshold(
    record: EvidenceRecord,
    counted: &Counted,
    threshold: u32,
) -> Result<(), EvidenceVerifyError> {
    let count = u32::try_from(counted.len()).unwrap_or(u32::MAX);
    if count < threshold {
        return Err(EvidenceVerifyError::BelowThreshold {
            record,
            counted: count,
            threshold,
        });
    }
    Ok(())
}

/// The operators whose signatures on both records attribute misconduct,
/// ascending.
fn named_on_both(a: &Counted, b: &Counted) -> Vec<Identifier> {
    let mut named: Vec<Identifier> = a
        .iter()
        .filter(|(operator, attributes)| {
            *attributes
                && b.iter()
                    .any(|(other, attributes)| other == operator && *attributes)
        })
        .map(|(operator, _)| *operator)
        .collect();
    named.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    named
}

/// The two-record count of a proof: both records counted, then each
/// record's threshold, then the assignment checks, in order.
fn count_proof(
    check: &EvidenceCheck<'_>,
    assignments: &[HostAssignment],
    records: [(EvidenceRecord, &dyn SignedRecord, &[ReceivedRecordSig]); 2],
) -> Result<Outcome, EvidenceVerifyError> {
    let mut signers = Counter::new(check, check.operator_set.operators(), assignments);
    let counts = records.map(|(which, record, sigs)| (which, signers.count(record, sigs)));
    let threshold = check.operator_set.operator_threshold();
    for (which, counted) in &counts {
        check_threshold(*which, counted, threshold)?;
    }
    signers.check_used()?;
    Ok((named_on_both(&counts[0].1, &counts[1].1), signers.marks))
}

fn verify_equivocation(
    equivocation: &Equivocation,
    check: &EvidenceCheck<'_>,
) -> Result<Outcome, EvidenceVerifyError> {
    let (e1, e2) = (
        read_chain_entry(&equivocation.e1)?,
        read_chain_entry(&equivocation.e2)?,
    );
    let held = check.genesis.genesis_hash();
    if e1.fields().genesis_hash != *held || e2.fields().genesis_hash != *held {
        return Err(EvidenceVerifyError::ContextMismatch);
    }
    if e1.fields().position != e2.fields().position {
        return Err(EvidenceVerifyError::PositionsDiffer);
    }
    count_proof(
        check,
        equivocation.assignments.as_slice(),
        [
            (EvidenceRecord::E1, &e1, e1.signatures()),
            (EvidenceRecord::E2, &e2, e2.signatures()),
        ],
    )
}

fn verify_drop(
    drop: &DropEvidence,
    check: &EvidenceCheck<'_>,
) -> Result<Outcome, EvidenceVerifyError> {
    let entry = read_chain_entry(&drop.e)?;
    if entry.fields().genesis_hash != *check.genesis.genesis_hash() {
        return Err(EvidenceVerifyError::ContextMismatch);
    }
    let receipt = read_receipt(entry.fields().genesis_hash, &drop.r)?;
    if receipt.fields().position != entry.fields().position {
        return Err(EvidenceVerifyError::PositionMismatch);
    }
    if entry.fields().item_hash == receipt.fields().submission_hash {
        return Err(EvidenceVerifyError::ItemMatchesReceipt);
    }
    let submission_hash: [u8; 32] = Sha256::digest(&drop.s).into();
    if submission_hash != receipt.fields().submission_hash {
        return Err(EvidenceVerifyError::SubmissionHashMismatch);
    }
    let item = ItemBytes::new(&drop.s).map_err(|_| EvidenceVerifyError::MalformedSubmission)?;
    let submission =
        Submission::decode(item).map_err(|_| EvidenceVerifyError::MalformedSubmission)?;
    AdKind::try_from(submission.kind).map_err(|_| EvidenceVerifyError::SubmissionKind)?;
    count_proof(
        check,
        drop.assignments.as_slice(),
        [
            (EvidenceRecord::Receipt, &receipt, receipt.signatures()),
            (EvidenceRecord::Entry, &entry, entry.signatures()),
        ],
    )
}

/// The member's state of each genesis operator, in `operators`' order.
fn genesis_states(
    operators: &[Identifier],
    check: &EvidenceCheck<'_>,
) -> Result<Vec<ResolvedState>, EvidenceVerifyError> {
    operators
        .iter()
        .map(|operator| {
            check
                .operator_states
                .get(operator)
                .cloned()
                .ok_or(EvidenceVerifyError::MissingState {
                    operator: *operator,
                })
        })
        .collect()
}

/// Founding evidence's checks (`09-security-model.md` §9.9.3 step 1, the
/// founding bullet), in this order: `c` reads as `ContextParams` and hashes
/// to `g`'s `params_hash`; `g` passes check 3 and is of the held context;
/// `g` passes check 4; `bh`'s field 0 is SHA-256 of `g`; under the second
/// condition each `v` field hashes to `bh`'s hash at its index and then
/// decodes; the start record, when `si` or `se` is present (always under the
/// first condition), and a threshold of genesis operators on `se`; a
/// threshold of genesis operators on `bh`, under the start record's
/// assignments or, under the second condition, `v`'s; then the condition.
fn verify_founding(
    founding: &FoundingEvidence,
    check: &EvidenceCheck<'_>,
) -> Result<Outcome, EvidenceVerifyError> {
    let params =
        GenesisParams::from_wire(founding.c.clone()).map_err(|_| EvidenceVerifyError::Params)?;
    let genesis = GenesisRecord::decode(&founding.g, params).map_err(|error| match error {
        GenesisRecordError::ParamsHashMismatch => EvidenceVerifyError::ParamsHash,
        other => EvidenceVerifyError::Genesis(other),
    })?;
    let genesis_hash = genesis.genesis_hash();
    if genesis_hash != *check.genesis.genesis_hash() {
        return Err(EvidenceVerifyError::ContextMismatch);
    }
    let operators = genesis.operator_set().operators();
    let states = genesis_states(operators, check)?;
    let mut marks = genesis
        .clone()
        .verify(GenesisCheck {
            operator_states: &states,
            first_seen: check.first_seen,
            now: check.now,
            pair: check.pair,
        })
        .map_err(EvidenceVerifyError::Genesis)?
        .first_seen_marks()
        .to_vec();
    let bh = read_baseline_hash(&founding.bh)?;
    let g_hash: [u8; 32] = Sha256::digest(&founding.g).into();
    if bh.field_hashes()[0] != g_hash {
        return Err(EvidenceVerifyError::GenesisFieldHash);
    }
    let v = match &founding.condition {
        FoundingCondition::FoundingRegion => None,
        FoundingCondition::OperatorSet {
            governance_state,
            host_assignments,
            operator_set,
        } => Some(read_v(
            [governance_state, host_assignments, operator_set],
            &bh,
        )?),
    };
    let start = if founding.si.is_empty() && founding.se.is_empty() {
        None
    } else {
        let (start, start_marks) = verify_start(founding, &genesis, check)?;
        marks.extend(start_marks);
        Some(start)
    };
    let bh_assignments = match (&v, &start) {
        (Some(fields), _) => fields.host_assignments.as_slice(),
        (None, Some(start)) => start.as_slice(),
        // The decoder refuses an empty `si` or `se` under the first
        // condition, so the start record is present there.
        (None, None) => return Err(EvidenceVerifyError::StartItem),
    };
    let genesis_check = EvidenceCheck {
        operator_set: genesis.operator_set(),
        ..*check
    };
    let mut signers = Counter::new(&genesis_check, operators, bh_assignments);
    let counted = signers.count(&bh.record(genesis_hash), bh.signatures());
    check_threshold(
        EvidenceRecord::Baseline,
        &counted,
        genesis.operator_set().operator_threshold(),
    )?;
    let contradiction = match (&v, &start) {
        (Some(fields), _) => fields
            .operator_set
            .operators()
            .iter()
            .any(|operator| !fields.governance_state.is_member(operator)),
        (None, Some(start)) => {
            bh.p_add() == 2
                && founding_region_fields(FoundingRegionInput {
                    genesis: &genesis,
                    start,
                    operator_states: check.operator_states,
                })?
                .field_hashes()
                    != *bh.field_hashes()
        }
        (None, None) => false,
    };
    if !contradiction {
        return Err(EvidenceVerifyError::NoContradiction);
    }
    let mut named: Vec<Identifier> = counted
        .into_iter()
        .filter(|(_, attributes)| *attributes)
        .map(|(operator, _)| operator)
        .collect();
    named.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    marks.extend(signers.marks);
    Ok((named, marks))
}

/// The second condition's fields, decoded after their hash checks.
struct VFields {
    governance_state: GovernanceStateValue,
    host_assignments: AssignmentList,
    operator_set: OperatorSet,
}

/// Checks each `v` field's SHA-256, over the bytes received, against `bh`'s
/// hash at its index, then decodes fields 1, 7 and 8 in their §5.16.6 form.
fn read_v(fields: [&[u8]; 3], bh: &BaselineHashForm) -> Result<VFields, EvidenceVerifyError> {
    for (index, field) in OPERATOR_SET_CONDITION_INDICES.into_iter().zip(fields) {
        let hash: [u8; 32] = Sha256::digest(field).into();
        let held = usize::try_from(index)
            .ok()
            .and_then(|at| bh.field_hashes().get(at));
        if held != Some(&hash) {
            return Err(EvidenceVerifyError::FieldHashMismatch(index));
        }
    }
    let [governance_state, host_assignments, operator_set] = fields;
    Ok(VFields {
        governance_state: GovernanceStateValue::decode(governance_state)
            .map_err(|_| EvidenceVerifyError::MalformedField(1))?,
        host_assignments: AssignmentList::decode_exact(host_assignments)
            .map_err(|_| EvidenceVerifyError::MalformedField(7))?,
        operator_set: OperatorSet::decode_exact(operator_set)
            .map_err(|_| EvidenceVerifyError::MalformedField(8))?,
    })
}

/// Checks `se` and `si` and returns `si`'s assignments: `se` names the
/// held context, position 1, `si`'s item hash and position 0's
/// `entry_digest`; `si` is a start record of one assignment per genesis
/// operator, each verifying under its operator's `#active` as log-anchored
/// evidence whatever later mark that key carries; and a threshold of
/// genesis operators signed `se` under those assignments.
fn verify_start(
    founding: &FoundingEvidence,
    genesis: &GenesisRecord,
    check: &EvidenceCheck<'_>,
) -> Result<(AssignmentList, Vec<FirstSeenMark>), EvidenceVerifyError> {
    let genesis_hash = genesis.genesis_hash();
    let se = read_chain_entry(&founding.se)?;
    let si = ItemBytes::new(&founding.si).map_err(|_| EvidenceVerifyError::StartItem)?;
    let si_hash = item_hash(
        &genesis_hash,
        ChainItem::Context {
            kind: ItemKind::ContextRecord,
            item: si,
        },
    )
    .map_err(|_| EvidenceVerifyError::StartEntry)?;
    let entry_0 = entry_digest(&genesis_hash, 0, &genesis_hash, &ENTRY0_PREVIOUS);
    let fields = se.fields();
    if fields.genesis_hash != genesis_hash
        || fields.position != 1
        || fields.item_hash != si_hash
        || fields.previous_hash != entry_0
    {
        return Err(EvidenceVerifyError::StartEntry);
    }
    let Ok(ContextRecord::Start(start)) = ContextRecord::decode(si) else {
        return Err(EvidenceVerifyError::StartItem);
    };
    let operators = genesis.operator_set().operators();
    if start.as_slice().len() != operators.len()
        || start
            .as_slice()
            .iter()
            .zip(operators)
            .any(|(assignment, operator)| assignment.operator != *operator)
    {
        return Err(EvidenceVerifyError::StartItem);
    }
    for assignment in start.as_slice() {
        let verified = check
            .operator_states
            .get(&assignment.operator)
            .is_some_and(|state| {
                assignment
                    .verify_anchored(check.genesis, state, check.now)
                    .is_ok()
            });
        if !verified {
            return Err(EvidenceVerifyError::StartAssignment {
                operator: assignment.operator,
            });
        }
    }
    let genesis_check = EvidenceCheck {
        operator_set: genesis.operator_set(),
        ..*check
    };
    let mut signers = Counter::new(&genesis_check, operators, start.as_slice());
    let counted = signers.count(&se, se.signatures());
    check_threshold(
        EvidenceRecord::StartEntry,
        &counted,
        genesis.operator_set().operator_threshold(),
    )?;
    let marks = signers.marks;
    Ok((start, marks))
}

#[cfg(test)]
mod tests;
