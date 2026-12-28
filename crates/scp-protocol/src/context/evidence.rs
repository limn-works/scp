//! Context misconduct evidence: the byte codec of `09-security-model.md`
//! §9.9.3 step 1.
//!
//! ```text
//! evidence = 0x01 ‖ BE32(len(e1)) ‖ e1 ‖ BE32(len(e2)) ‖ e2 ‖ BE32(m) ‖ m × assignment     // equivocation
//!          | 0x02 ‖ BE32(len(r))  ‖ r  ‖ BE32(len(e))  ‖ e ‖ BE32(len(s)) ‖ s
//!                 ‖ BE32(m) ‖ m × assignment                                       // drop
//!          | 0x03 ‖ BE32(len(e))  ‖ e  ‖ BE32(len(i))  ‖ i                        // observation
//!          | 0x04 ‖ BE32(len(g))  ‖ g  ‖ BE32(len(c))  ‖ c ‖ BE32(len(si)) ‖ si
//!                 ‖ BE32(len(se)) ‖ se ‖ BE32(len(bh)) ‖ bh ‖ BE32(len(v)) ‖ v     // founding contradiction
//! evidence_core = evidence without its trailing BE32(m) ‖ m × assignment, for tags 0x01 and
//!                 0x02; evidence itself, for tags 0x03 and 0x04
//! evidence_hash = SHA-256("SCP-CONTEXT-EVIDENCE-V1:" ‖ evidence_core)
//! v             = BE32(r) ‖ r × (BE32(i) ‖ BE32(len(f)) ‖ f)
//! ```
//!
//! This module applies the reader rules that need no signature and no key
//! state: a known tag, every length within the bytes present, no byte after
//! the last field, `e1`, `e2`, a drop's `e`, an observation's `e` and a
//! non-empty founding `se` each a chain entry that
//! [`ReceivedChainEntry::decode`] accepts, a drop's `r` a Receipt frame body
//! [`ReceivedReceipt::decode_body`] accepts under `e`'s `genesis_hash`, a
//! founding `bh` a [`BaselineHashForm`], no chain entry, receipt or `bh`
//! with more than `MAX_OPERATORS` record signatures, a drop's `s` and an
//! observation's `i` within `MAX_ITEM_BYTES`, `e1` before `e2` in ascending
//! byte order of `entry_digest`, an assignment tail of at most 2 ×
//! `MAX_OPERATORS` assignments in strictly ascending order of operator and
//! then `host_key_id`, a `v` whose indices are none or exactly 1, 7 and 8,
//! ascending, and, under the first founding condition (`v` holds no field),
//! a non-empty `si` and `se`.
//!
//! Every evidence kind is a type with private fields, built only by its
//! checked constructor or by [`Evidence::decode`], and both run the same
//! checks, so this crate builds no evidence its own decoder refuses.
//! Signature counts and key-event-log checks belong to the verifier,
//! [`Evidence::verify`].

use sha2::{Digest, Sha256};

use super::answer::{AnswerError, ReceivedReceipt};
use super::baseline::{BaselineError, BaselineHashForm};
use super::chain::{ChainError, ReceivedChainEntry};
use super::genesis::MAX_OPERATORS;
use super::host_assignment::{HOST_ASSIGNMENT_LEN, HostAssignment};
use super::submission::check_item_len;
use crate::bytes::{Reader, be32_len, put_var};

/// The most assignments an equivocation's or a drop's tail carries: one per
/// (operator, `host_key_id`) pair of two records of at most `MAX_OPERATORS`
/// signatures each.
pub const MAX_PROOF_ASSIGNMENTS: usize = 2 * MAX_OPERATORS;

/// Domain separator of `evidence_hash`.
const EVIDENCE_HASH_SEPARATOR: &[u8] = b"SCP-CONTEXT-EVIDENCE-V1:";

/// The baseline field indices founding evidence's second condition reads:
/// `governance_state`, `host_assignments` and `operator_set`.
const OPERATOR_SET_CONDITION_INDICES: [u32; 3] = [1, 7, 8];

/// `evidence_hash = SHA-256("SCP-CONTEXT-EVIDENCE-V1:" ‖ evidence_core)`;
/// [`Evidence::hash`] is its one public caller, so only evidence that
/// encodes is ever hashed.
fn evidence_hash(evidence_core: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_HASH_SEPARATOR);
    hasher.update(evidence_core);
    hasher.finalize().into()
}

/// Why bytes are not evidence.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// The bytes hold no tag.
    #[error("evidence holds no tag")]
    Empty,
    /// The tag is not 0x01, 0x02, 0x03 or 0x04.
    #[error("evidence tag {0:#04x} is not 0x01 to 0x04")]
    UnknownTag(u8),
    /// A length prefix or a field runs past the end of the bytes.
    #[error("evidence bytes end early")]
    Truncated,
    /// Bytes follow the last field.
    #[error("evidence carries {0} bytes after its last field")]
    TrailingBytes(usize),
    /// A chain entry the evidence carries (`e1`, `e2`, a drop's `e`, an
    /// observation's `e`, or a non-empty founding `se`) is one
    /// [`ReceivedChainEntry::decode`] refuses.
    #[error("evidence carries a chain entry the chain-entry decoder refuses")]
    MalformedChainEntry,
    /// `e1`'s `entry_digest` does not sort strictly before `e2`'s.
    #[error("equivocation entries are not in ascending order of entry_digest")]
    EquivocationOutOfOrder,
    /// Founding evidence under the first condition (`v` holds no field)
    /// carries an empty `si`; only the second condition allows one
    /// (`09-security-model.md` §9.9.3 step 1).
    #[error("founding evidence under the first condition carries an empty si")]
    EmptyStartItem,
    /// `v` holds a set of field indices other than none or exactly 1, 7 and
    /// 8 in ascending order.
    #[error("founding evidence v holds a field index set other than none or 1, 7, 8")]
    BaselineFieldSet,
    /// A field is longer than a `BE32` length prefix can state.
    #[error("evidence field is longer than 2^32 - 1 bytes")]
    FieldTooLong,
    /// The tail states more than [`MAX_PROOF_ASSIGNMENTS`] assignments.
    #[error("the proof carries more than 2 x MAX_OPERATORS assignments")]
    TooManyAssignments,
    /// An assignment sorts below the one before it by operator and then
    /// `host_key_id`.
    #[error("proof assignments are not in ascending order of operator and host_key_id")]
    AssignmentsOutOfOrder,
    /// Two assignments name one (operator, `host_key_id`) pair.
    #[error("two proof assignments name one operator and host key")]
    RepeatedAssignment,
    /// An assignment's 202 bytes do not decode as a host assignment.
    #[error("a proof assignment does not decode")]
    Assignment,
    /// A drop's `r` is no Receipt frame body under `e`'s `genesis_hash`.
    #[error("drop evidence carries a receipt body the receipt decoder refuses")]
    MalformedReceipt,
    /// A drop's `s` or an observation's `i` is longer than `MAX_ITEM_BYTES`.
    #[error("drop s or observation i is longer than MAX_ITEM_BYTES")]
    ItemTooLong,
    /// A founding `bh` is no baseline hash form.
    #[error("founding evidence carries a bh that is no baseline hash form")]
    MalformedBaselineHash,
    /// A chain entry, receipt or `bh` carries more than `MAX_OPERATORS`
    /// record signatures.
    #[error("a record of the evidence carries more than MAX_OPERATORS record signatures")]
    TooManySignatures,
}

/// An equivocation's or a drop's assignment tail, `BE32(m) ‖ m × assignment`.
///
/// It holds one assignment per (operator, `host_key_id`) pair whose record
/// signature the proof counts, in strictly ascending order of operator and
/// then `host_key_id` (`09-security-model.md` §9.9.3 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofAssignments(Vec<HostAssignment>);

impl ProofAssignments {
    /// The tail of `assignments` in any order, sorted.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::TooManyAssignments`] past
    /// [`MAX_PROOF_ASSIGNMENTS`], and [`EvidenceError::RepeatedAssignment`]
    /// when two name one pair.
    pub fn new(mut assignments: Vec<HostAssignment>) -> Result<Self, EvidenceError> {
        if assignments.len() > MAX_PROOF_ASSIGNMENTS {
            return Err(EvidenceError::TooManyAssignments);
        }
        assignments.sort_by_key(pair_of);
        check_pairs(&assignments)?;
        Ok(Self(assignments))
    }

    /// The assignments, in ascending order of operator and `host_key_id`.
    #[must_use]
    pub fn as_slice(&self) -> &[HostAssignment] {
        &self.0
    }

    /// Reads the tail; `m` is checked against [`MAX_PROOF_ASSIGNMENTS`]
    /// before any assignment byte is read.
    fn read(reader: &mut Reader<'_>) -> Result<Self, EvidenceError> {
        let m = reader.be32().ok_or(EvidenceError::Truncated)?;
        let m = usize::try_from(m)
            .ok()
            .filter(|m| *m <= MAX_PROOF_ASSIGNMENTS)
            .ok_or(EvidenceError::TooManyAssignments)?;
        let mut assignments = Vec::with_capacity(m);
        for _ in 0..m {
            let bytes = reader
                .take(HOST_ASSIGNMENT_LEN)
                .ok_or(EvidenceError::Truncated)?;
            assignments.push(HostAssignment::decode(bytes).map_err(|_| EvidenceError::Assignment)?);
        }
        check_pairs(&assignments)?;
        Ok(Self(assignments))
    }

    /// Appends `BE32(m) ‖ m × assignment`.
    fn write(&self, out: &mut Vec<u8>) -> Result<(), EvidenceError> {
        out.extend_from_slice(&be32(self.0.len())?);
        for assignment in &self.0 {
            out.extend_from_slice(&assignment.encode());
        }
        Ok(())
    }
}

/// An assignment's (operator, `host_key_id`) pair, the tail's sort key.
const fn pair_of(assignment: &HostAssignment) -> ([u8; 32], [u8; 32]) {
    (*assignment.operator.as_bytes(), assignment.host_key_id)
}

/// Strictly ascending pairs.
fn check_pairs(assignments: &[HostAssignment]) -> Result<(), EvidenceError> {
    for pair in assignments.windows(2) {
        match pair_of(&pair[0]).cmp(&pair_of(&pair[1])) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => return Err(EvidenceError::RepeatedAssignment),
            std::cmp::Ordering::Greater => return Err(EvidenceError::AssignmentsOutOfOrder),
        }
    }
    Ok(())
}

/// Which of founding evidence's two conditions (`09-security-model.md`
/// §9.9.3 step 1) the evidence proves, with the baseline fields `v` carries
/// for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundingCondition {
    /// First condition: `bh`'s `p_add` is 2 and a field hash `bh` holds
    /// differs from the founding region's value. `v` holds no field.
    FoundingRegion,
    /// Second condition: `operator_set` lists an identity `governance_state`
    /// lists as no member. `v` holds the baseline fields at indices 1, 7 and
    /// 8.
    OperatorSet {
        /// Baseline field 1, `governance_state`.
        governance_state: Vec<u8>,
        /// Baseline field 7, `host_assignments`.
        host_assignments: Vec<u8>,
        /// Baseline field 8, `operator_set`.
        operator_set: Vec<u8>,
    },
}

impl FoundingCondition {
    /// The fields `v` carries, in ascending order of index.
    fn v_fields(&self) -> Vec<(u32, &[u8])> {
        match self {
            Self::FoundingRegion => Vec::new(),
            Self::OperatorSet {
                governance_state,
                host_assignments,
                operator_set,
            } => OPERATOR_SET_CONDITION_INDICES
                .into_iter()
                .zip([
                    governance_state.as_slice(),
                    host_assignments.as_slice(),
                    operator_set.as_slice(),
                ])
                .collect(),
        }
    }
}

/// The fields founding evidence is built from (`09-security-model.md`
/// §9.9.3 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundingEvidenceFields {
    /// The genesis record `g`.
    pub g: Vec<u8>,
    /// The RFC 8785 bytes `c` of the genesis `ContextParams`.
    pub c: Vec<u8>,
    /// The start record item `si`; empty is allowed for the second
    /// condition only.
    pub si: Vec<u8>,
    /// The start record's chain entry `se` at position 1; empty is allowed
    /// for the second condition only.
    pub se: Vec<u8>,
    /// The hash form `bh` of a baseline.
    pub bh: Vec<u8>,
    /// The condition the evidence proves, with the baseline fields it reads.
    pub condition: FoundingCondition,
}

/// Founding evidence's tag, the first byte of its encoding and the first
/// field of its `A` in the record carrier (`09-security-model.md` §9.9.3
/// step 1; `05-contexts.md` §5.16.7, "Records larger than one blob").
pub(crate) const FOUNDING_TAG: u8 = 0x04;

/// The tag of drop evidence, the first byte of its `A` and its `R`.
pub(crate) const DROP_TAG: u8 = 0x02;

/// The tag of observation evidence, the first byte of its `A` and its `R`.
pub(crate) const OBSERVATION_TAG: u8 = 0x03;

/// Founding evidence, tag 0x04 (`09-security-model.md` §9.9.3 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundingEvidence {
    g: Vec<u8>,
    c: Vec<u8>,
    si: Vec<u8>,
    se: Vec<u8>,
    bh: Vec<u8>,
    condition: FoundingCondition,
}

impl FoundingEvidence {
    /// Builds founding evidence from its named fields.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field, or `v`, exceeds a
    /// `BE32` length; [`EvidenceError::EmptyStartItem`] when `si` is empty
    /// under the first condition; [`EvidenceError::MalformedChainEntry`]
    /// when `se` is no chain entry, or is empty under the first condition;
    /// and [`EvidenceError::MalformedBaselineHash`] or
    /// [`EvidenceError::TooManySignatures`] when `bh` is no baseline hash
    /// form.
    pub fn new(fields: FoundingEvidenceFields) -> Result<Self, EvidenceError> {
        let FoundingEvidenceFields {
            g,
            c,
            si,
            se,
            bh,
            condition,
        } = fields;
        let evidence = Self {
            g,
            c,
            si,
            se,
            bh,
            condition,
        };
        evidence.v_len()?;
        be32(evidence.c.len())?;
        for field in evidence.head_fields() {
            be32(field.len())?;
        }
        check_start(
            &evidence.si,
            &evidence.se,
            evidence.condition == FoundingCondition::FoundingRegion,
        )?;
        read_baseline_hash(&evidence.bh)?;
        Ok(evidence)
    }

    /// The genesis record `g`.
    #[must_use]
    pub fn g(&self) -> &[u8] {
        &self.g
    }

    /// The RFC 8785 bytes `c` of the genesis `ContextParams`.
    #[must_use]
    pub fn c(&self) -> &[u8] {
        &self.c
    }

    /// The start record item `si`.
    #[must_use]
    pub fn si(&self) -> &[u8] {
        &self.si
    }

    /// The start record's chain entry `se` at position 1.
    #[must_use]
    pub fn se(&self) -> &[u8] {
        &self.se
    }

    /// The hash form `bh` of a baseline.
    #[must_use]
    pub fn bh(&self) -> &[u8] {
        &self.bh
    }

    /// The condition the evidence proves, with the baseline fields `v`
    /// carries.
    #[must_use]
    pub const fn condition(&self) -> &FoundingCondition {
        &self.condition
    }

    /// `A` for the record carrier (`05-contexts.md` §5.16.7, "Records larger
    /// than one blob"): `tag`, `g`, `si`, `se`, `bh`, in that order. `c` is
    /// not in `A`: no check on `A` reads it, and with it `A` at 8 operators
    /// would pass `MAX_RECORD_HEAD_BYTES`; without it `A` is at most 78,182
    /// bytes (`09-security-model.md` §9.18.11).
    #[must_use]
    pub fn head_fields(&self) -> [&[u8]; 5] {
        [&[FOUNDING_TAG], &self.g, &self.si, &self.se, &self.bh]
    }

    /// `len(v)`, `BE32(r) ‖ r × (BE32(i) ‖ BE32(len(f)) ‖ f)`, when it fits a
    /// `BE32` length.
    fn v_len(&self) -> Result<usize, EvidenceError> {
        let mut len: usize = 4;
        for (_, field) in self.condition.v_fields() {
            be32(field.len())?;
            len = len
                .checked_add(8 + field.len())
                .ok_or(EvidenceError::FieldTooLong)?;
        }
        be32(len)?;
        Ok(len)
    }

    /// The tag-0x04 evidence bytes, `R` of the record carrier.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let v_fields = self.condition.v_fields();
        let mut v = Vec::with_capacity(self.v_len()?);
        v.extend_from_slice(&be32(v_fields.len())?);
        for (index, field) in v_fields {
            v.extend_from_slice(&index.to_be_bytes());
            push_field(&mut v, field)?;
        }
        let mut out = vec![EvidenceTag::FoundingContradiction as u8];
        for field in [&self.g, &self.c, &self.si, &self.se, &self.bh, &v] {
            push_field(&mut out, field)?;
        }
        Ok(out)
    }
}

/// Two chain entries at one position with different `entry_digest`, `e1`'s
/// first.
///
/// Only [`Evidence::equivocation`] and [`Evidence::decode`] build one,
/// so its entries are always chain entries in ascending order:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::evidence::{Equivocation, ProofAssignments};
/// fn unordered(e1: Vec<u8>, e2: Vec<u8>, assignments: ProofAssignments) -> Equivocation {
///     Equivocation { e1, e2, assignments }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::HostAssignment;
/// use scp_protocol::context::evidence::{Evidence, EvidenceError};
/// fn ordered(
///     a: Vec<u8>,
///     b: Vec<u8>,
///     assignments: Vec<HostAssignment>,
/// ) -> Result<Evidence, EvidenceError> {
///     Evidence::equivocation(a, b, assignments)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation {
    e1: Vec<u8>,
    e2: Vec<u8>,
    assignments: ProofAssignments,
}

impl Equivocation {
    /// The assignment tail.
    #[must_use]
    pub const fn assignments(&self) -> &ProofAssignments {
        &self.assignments
    }

    /// The tag-0x01 evidence bytes, tail included.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let mut out = vec![EvidenceTag::Equivocation as u8];
        push_field(&mut out, &self.e1)?;
        push_field(&mut out, &self.e2)?;
        self.assignments.write(&mut out)?;
        Ok(out)
    }

    /// The chain entry whose `entry_digest` sorts first.
    #[must_use]
    pub fn e1(&self) -> &[u8] {
        &self.e1
    }

    /// The other chain entry.
    #[must_use]
    pub fn e2(&self) -> &[u8] {
        &self.e2
    }
}

/// Tag 0x02: a Receipt frame body `r`, a chain entry `e` at the position
/// `r` names, and the member submission `s` whose SHA-256 `r` names.
///
/// Only [`DropEvidence::new`] and [`Evidence::decode`] build one, and both
/// read `e` through the chain-entry decoder:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::evidence::{DropEvidence, ProofAssignments};
/// fn unchecked(r: Vec<u8>, e: Vec<u8>, s: Vec<u8>, assignments: ProofAssignments) -> DropEvidence {
///     DropEvidence { r, e, s, assignments }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::HostAssignment;
/// use scp_protocol::context::evidence::{DropEvidence, EvidenceError};
/// fn checked(
///     r: Vec<u8>,
///     e: Vec<u8>,
///     s: Vec<u8>,
///     assignments: Vec<HostAssignment>,
/// ) -> Result<DropEvidence, EvidenceError> {
///     DropEvidence::new(r, e, s, assignments)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropEvidence {
    r: Vec<u8>,
    e: Vec<u8>,
    s: Vec<u8>,
    assignments: ProofAssignments,
}

impl DropEvidence {
    /// Drop evidence from its fields, after the checks [`Evidence::decode`]
    /// runs for tag 0x02.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32`
    /// length; [`EvidenceError::MalformedChainEntry`] when `e` is no chain
    /// entry; [`EvidenceError::MalformedReceipt`] when `r` is no Receipt
    /// frame body; [`EvidenceError::TooManySignatures`];
    /// [`EvidenceError::ItemTooLong`] for an `s` past `MAX_ITEM_BYTES`; and
    /// the errors of [`ProofAssignments::new`]. Signatures and `s`'s kind
    /// are checked by [`Evidence::verify`].
    pub fn new(
        r: Vec<u8>,
        e: Vec<u8>,
        s: Vec<u8>,
        assignments: Vec<HostAssignment>,
    ) -> Result<Self, EvidenceError> {
        check_drop(&r, &e, &s)?;
        Ok(Self {
            r,
            e,
            s,
            assignments: ProofAssignments::new(assignments)?,
        })
    }

    /// The assignment tail.
    #[must_use]
    pub const fn assignments(&self) -> &ProofAssignments {
        &self.assignments
    }

    /// The Receipt frame body.
    #[must_use]
    pub fn r(&self) -> &[u8] {
        &self.r
    }

    /// The chain entry at `r`'s position.
    #[must_use]
    pub fn e(&self) -> &[u8] {
        &self.e
    }

    /// The member submission `r` names.
    #[must_use]
    pub fn s(&self) -> &[u8] {
        &self.s
    }

    /// `A` for the record carrier (`05-contexts.md` §5.16.7, "Records larger
    /// than one blob"): `tag`, `r`, `e`, in that order.
    #[must_use]
    pub fn head_fields(&self) -> [&[u8]; 3] {
        [&[DROP_TAG], &self.r, &self.e]
    }

    /// The tag-0x02 evidence bytes, tail included: `R` of the record carrier.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let mut out = vec![DROP_TAG];
        for field in [&self.r, &self.e, &self.s] {
            push_field(&mut out, field)?;
        }
        self.assignments.write(&mut out)?;
        Ok(out)
    }
}

/// Tag 0x03: a chain entry `e` and its item `i`, which its holder observed
/// to be invalid.
///
/// Only [`ObservationEvidence::new`] and [`Evidence::decode`] build one,
/// and both read `e` through the chain-entry decoder:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::evidence::ObservationEvidence;
/// fn unchecked(e: Vec<u8>, i: Vec<u8>) -> ObservationEvidence {
///     ObservationEvidence { e, i }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::evidence::{EvidenceError, ObservationEvidence};
/// fn checked(e: Vec<u8>, i: Vec<u8>) -> Result<ObservationEvidence, EvidenceError> {
///     ObservationEvidence::new(e, i)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationEvidence {
    e: Vec<u8>,
    i: Vec<u8>,
}

impl ObservationEvidence {
    /// Observation evidence from its fields, after the checks
    /// [`Evidence::decode`] runs for tag 0x03.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32`
    /// length, [`EvidenceError::MalformedChainEntry`] or
    /// [`EvidenceError::TooManySignatures`] when `e` is no chain entry, and
    /// [`EvidenceError::ItemTooLong`] for an `i` past `MAX_ITEM_BYTES`.
    pub fn new(e: Vec<u8>, i: Vec<u8>) -> Result<Self, EvidenceError> {
        check_observation(&e, &i)?;
        Ok(Self { e, i })
    }

    /// The chain entry.
    #[must_use]
    pub fn e(&self) -> &[u8] {
        &self.e
    }

    /// Its item.
    #[must_use]
    pub fn i(&self) -> &[u8] {
        &self.i
    }

    /// `A` for the record carrier (`05-contexts.md` §5.16.7, "Records larger
    /// than one blob"): `tag`, `e`, in that order.
    #[must_use]
    pub fn head_fields(&self) -> [&[u8]; 2] {
        [&[OBSERVATION_TAG], &self.e]
    }

    /// The tag-0x03 evidence bytes: `R` of the record carrier.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let mut out = vec![OBSERVATION_TAG];
        push_field(&mut out, &self.e)?;
        push_field(&mut out, &self.i)?;
        Ok(out)
    }
}

/// The tag that begins evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EvidenceTag {
    /// Two chain entries at one position with different `entry_digest`.
    Equivocation = 0x01,
    /// A receipt and a chain entry at its position with another item hash.
    Drop = 0x02,
    /// A chain entry and its item, which its holder observed to be invalid.
    Observation = 0x03,
    /// A baseline that its genesis record contradicts.
    FoundingContradiction = 0x04,
}

/// Context misconduct evidence (`09-security-model.md` §9.9.3 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// Tag 0x01: `e1` and `e2`, `e1`'s `entry_digest` first.
    Equivocation(Equivocation),
    /// Tag 0x02: a receipt and a chain entry at its position.
    Drop(DropEvidence),
    /// Tag 0x03: a chain entry and its item.
    Observation(ObservationEvidence),
    /// Tag 0x04: founding evidence.
    Founding(FoundingEvidence),
}

impl Evidence {
    /// Builds an equivocation from two chain entries in either order, placing
    /// first the entry whose `entry_digest` sorts first, and its tail from
    /// `assignments` in any order.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::MalformedChainEntry`] or
    /// [`EvidenceError::TooManySignatures`] when either is not a chain entry,
    /// [`EvidenceError::EquivocationOutOfOrder`] when both have one
    /// `entry_digest`, and the errors of [`ProofAssignments::new`].
    pub fn equivocation(
        a: Vec<u8>,
        b: Vec<u8>,
        assignments: Vec<HostAssignment>,
    ) -> Result<Self, EvidenceError> {
        be32(a.len())?;
        be32(b.len())?;
        let (da, db) = (
            read_chain_entry(&a)?.entry_digest(),
            read_chain_entry(&b)?.entry_digest(),
        );
        let (e1, e2) = match da.cmp(&db) {
            std::cmp::Ordering::Less => (a, b),
            std::cmp::Ordering::Greater => (b, a),
            std::cmp::Ordering::Equal => return Err(EvidenceError::EquivocationOutOfOrder),
        };
        Ok(Self::Equivocation(Equivocation {
            e1,
            e2,
            assignments: ProofAssignments::new(assignments)?,
        }))
    }

    /// The tag this evidence encodes with.
    #[must_use]
    pub const fn tag(&self) -> EvidenceTag {
        match self {
            Self::Equivocation(_) => EvidenceTag::Equivocation,
            Self::Drop(_) => EvidenceTag::Drop,
            Self::Observation(_) => EvidenceTag::Observation,
            Self::Founding(_) => EvidenceTag::FoundingContradiction,
        }
    }

    /// The evidence bytes. Every value this returns, [`Self::decode`]
    /// accepts.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let mut out = self.encode_core()?;
        match self {
            Self::Equivocation(Equivocation { assignments, .. })
            | Self::Drop(DropEvidence { assignments, .. }) => assignments.write(&mut out)?,
            Self::Observation(_) | Self::Founding(_) => {}
        }
        Ok(out)
    }

    /// `evidence_core`: the evidence bytes without an equivocation's or a
    /// drop's assignment tail.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn encode_core(&self) -> Result<Vec<u8>, EvidenceError> {
        let fields: Vec<&[u8]> = match self {
            Self::Equivocation(Equivocation { e1, e2, .. }) => vec![e1, e2],
            Self::Drop(DropEvidence { r, e, s, .. }) => vec![r, e, s],
            Self::Observation(ObservationEvidence { e, i }) => vec![e, i],
            Self::Founding(founding) => return founding.encode(),
        };
        let mut out = vec![self.tag() as u8];
        for field in fields {
            push_field(&mut out, field)?;
        }
        Ok(out)
    }

    /// `evidence_hash = SHA-256("SCP-CONTEXT-EVIDENCE-V1:" ‖ evidence_core)`,
    /// the hash a re-founding genesis record's `predecessor` names. An
    /// equivocation's or a drop's assignment tail does not enter it.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn hash(&self) -> Result<[u8; 32], EvidenceError> {
        Ok(evidence_hash(&self.encode_core()?))
    }

    /// Decodes evidence, applying every reader rule that needs no signature.
    ///
    /// # Errors
    ///
    /// The [`EvidenceError`] variant of the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, EvidenceError> {
        let (&tag, rest) = bytes.split_first().ok_or(EvidenceError::Empty)?;
        let mut reader = Reader::new(rest);
        let evidence = match tag {
            0x01 => {
                let e1 = field(&mut reader)?.to_vec();
                let e2 = field(&mut reader)?.to_vec();
                let assignments = ProofAssignments::read(&mut reader)?;
                finish(&reader)?;
                check_equivocation_order(&e1, &e2)?;
                Self::Equivocation(Equivocation {
                    e1,
                    e2,
                    assignments,
                })
            }
            0x02 => {
                let r = field(&mut reader)?.to_vec();
                let e = field(&mut reader)?.to_vec();
                let s = field(&mut reader)?.to_vec();
                let assignments = ProofAssignments::read(&mut reader)?;
                finish(&reader)?;
                check_drop(&r, &e, &s)?;
                Self::Drop(DropEvidence {
                    r,
                    e,
                    s,
                    assignments,
                })
            }
            0x03 => {
                let e = field(&mut reader)?.to_vec();
                let i = field(&mut reader)?.to_vec();
                finish(&reader)?;
                check_observation(&e, &i)?;
                Self::Observation(ObservationEvidence { e, i })
            }
            0x04 => Self::Founding(decode_founding(&mut reader)?),
            other => return Err(EvidenceError::UnknownTag(other)),
        };
        Ok(evidence)
    }
}

/// Founding evidence's fields, borrowed from its bytes after every reader
/// rule has run: `A` (`g`, `c`, `si`, `se`, `bh`) and the fields `v` holds.
struct FoundingView<'a> {
    head: [&'a [u8]; 5],
    v: Option<[&'a [u8]; 3]>,
}

/// Reads tag-0x04 evidence after its tag, applying every reader rule and
/// copying nothing.
fn read_founding<'a>(reader: &mut Reader<'a>) -> Result<FoundingView<'a>, EvidenceError> {
    let head = [
        field(reader)?,
        field(reader)?,
        field(reader)?,
        field(reader)?,
        field(reader)?,
    ];
    let mut v_reader = Reader::new(field(reader)?);
    finish(reader)?;
    // The count is checked against the two allowed sets before any entry is
    // read, so no read follows an unbounded count.
    let v = match v_reader.be32().ok_or(EvidenceError::Truncated)? {
        0 => None,
        3 => {
            let mut values = [&[][..]; 3];
            for (value, want) in values.iter_mut().zip(OPERATOR_SET_CONDITION_INDICES) {
                if v_reader.be32().ok_or(EvidenceError::Truncated)? != want {
                    return Err(EvidenceError::BaselineFieldSet);
                }
                *value = field(&mut v_reader)?;
            }
            Some(values)
        }
        _ => return Err(EvidenceError::BaselineFieldSet),
    };
    finish(&v_reader)?;
    check_start(head[2], head[3], v.is_none())?;
    read_baseline_hash(head[4])?;
    Ok(FoundingView { head, v })
}

/// `A`'s fields of evidence `R`, `tag` first, borrowed from `R` after
/// every rule [`Evidence::decode`] applies to its tag, so the record carrier
/// compares `A` with `R` without a second copy of `R` (`05-contexts.md`
/// §5.16.7, "Records larger than one blob").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EvidenceHead<'a> {
    /// Tag 0x01, which the carrier does not chunk, so `A` is not read.
    Equivocation,
    /// Tag 0x02: `tag`, `r`, `e`.
    Drop([&'a [u8]; 3]),
    /// Tag 0x03: `tag`, `e`.
    Observation([&'a [u8]; 2]),
    /// Tag 0x04: `tag`, `g`, `si`, `se`, `bh`.
    Founding([&'a [u8]; 5]),
}

/// Reads evidence `R` as [`EvidenceHead`].
///
/// # Errors
///
/// The [`EvidenceError`] of the first rule `R` breaks.
pub(crate) fn evidence_head_fields(evidence: &[u8]) -> Result<EvidenceHead<'_>, EvidenceError> {
    let (tag, rest) = evidence.split_first().ok_or(EvidenceError::Empty)?;
    let tag_field = &evidence[..1];
    let mut reader = Reader::new(rest);
    match *tag {
        0x01 => Ok(EvidenceHead::Equivocation),
        DROP_TAG => {
            let (r, e, s) = (
                field(&mut reader)?,
                field(&mut reader)?,
                field(&mut reader)?,
            );
            ProofAssignments::read(&mut reader)?;
            finish(&reader)?;
            check_drop(r, e, s)?;
            Ok(EvidenceHead::Drop([tag_field, r, e]))
        }
        OBSERVATION_TAG => {
            let (e, i) = (field(&mut reader)?, field(&mut reader)?);
            finish(&reader)?;
            check_observation(e, i)?;
            Ok(EvidenceHead::Observation([tag_field, e]))
        }
        FOUNDING_TAG => {
            let [g, _c, si, se, bh] = read_founding(&mut reader)?.head;
            Ok(EvidenceHead::Founding([tag_field, g, si, se, bh]))
        }
        other => Err(EvidenceError::UnknownTag(other)),
    }
}

fn decode_founding(reader: &mut Reader<'_>) -> Result<FoundingEvidence, EvidenceError> {
    let FoundingView {
        head: [g, c, si, se, bh],
        v,
    } = read_founding(reader)?;
    let condition = match v {
        Some([governance_state, host_assignments, operator_set]) => {
            FoundingCondition::OperatorSet {
                governance_state: governance_state.to_vec(),
                host_assignments: host_assignments.to_vec(),
                operator_set: operator_set.to_vec(),
            }
        }
        None => FoundingCondition::FoundingRegion,
    };
    Ok(FoundingEvidence {
        g: g.to_vec(),
        c: c.to_vec(),
        si: si.to_vec(),
        se: se.to_vec(),
        bh: bh.to_vec(),
        condition,
    })
}

/// The checks of tag 0x02 that need no signature, run by
/// [`DropEvidence::new`] and by [`Evidence::decode`]: each field fits a
/// `BE32` length, `e` is a chain entry, `r` is a Receipt frame body under
/// `e`'s `genesis_hash`, and `s` is within `MAX_ITEM_BYTES`.
fn check_drop(r: &[u8], e: &[u8], s: &[u8]) -> Result<(), EvidenceError> {
    for f in [r, e, s] {
        be32(f.len())?;
    }
    check_item_len(s.len()).map_err(|_| EvidenceError::ItemTooLong)?;
    let entry = read_chain_entry(e)?;
    read_receipt(entry.fields().genesis_hash, r).map(drop)
}

/// The checks of tag 0x03 that need no signature, run by
/// [`ObservationEvidence::new`] and by [`Evidence::decode`]: each field
/// fits a `BE32` length, `e` is a chain entry, and `i` is within
/// `MAX_ITEM_BYTES`.
fn check_observation(e: &[u8], i: &[u8]) -> Result<(), EvidenceError> {
    for f in [e, i] {
        be32(f.len())?;
    }
    check_item_len(i.len()).map_err(|_| EvidenceError::ItemTooLong)?;
    read_chain_entry(e).map(drop)
}

/// Reads a drop's `r` through the one receipt decoder, under the
/// `genesis_hash` of the drop's `e` (`09-security-model.md` §9.9.3 step 1).
pub(crate) fn read_receipt(
    genesis_hash: [u8; 32],
    r: &[u8],
) -> Result<ReceivedReceipt, EvidenceError> {
    ReceivedReceipt::decode_body(genesis_hash, r).map_err(|error| match error {
        AnswerError::TooManySignatures(_) => EvidenceError::TooManySignatures,
        _ => EvidenceError::MalformedReceipt,
    })
}

/// Reads a founding `bh` through the one hash-form decoder.
pub(crate) fn read_baseline_hash(bh: &[u8]) -> Result<BaselineHashForm, EvidenceError> {
    BaselineHashForm::decode(bh).map_err(|error| match error {
        BaselineError::TooManySignatures(_) => EvidenceError::TooManySignatures,
        _ => EvidenceError::MalformedBaselineHash,
    })
}

/// Checks that `e1` and `e2` are chain entries and that `e1`'s
/// `entry_digest` sorts strictly before `e2`'s.
fn check_equivocation_order(e1: &[u8], e2: &[u8]) -> Result<(), EvidenceError> {
    if read_chain_entry(e1)?.entry_digest() < read_chain_entry(e2)?.entry_digest() {
        Ok(())
    } else {
        Err(EvidenceError::EquivocationOutOfOrder)
    }
}

/// Founding evidence's start record rules (`09-security-model.md` §9.9.3
/// step 1): "for this condition, `si` and `se` may be empty" holds for the
/// second condition only, so under the first (`first_condition`) an empty
/// `si` or `se` is refused; a non-empty `se` is a chain entry under either.
fn check_start(si: &[u8], se: &[u8], first_condition: bool) -> Result<(), EvidenceError> {
    if first_condition && si.is_empty() {
        return Err(EvidenceError::EmptyStartItem);
    }
    if first_condition && se.is_empty() {
        return Err(EvidenceError::MalformedChainEntry);
    }
    if se.is_empty() {
        Ok(())
    } else {
        read_chain_entry(se).map(drop)
    }
}

/// Reads a chain entry the evidence carries through the one chain-entry
/// decoder, so evidence accepts exactly the entries a chain reader accepts.
pub(crate) fn read_chain_entry(chain_entry: &[u8]) -> Result<ReceivedChainEntry, EvidenceError> {
    ReceivedChainEntry::decode(chain_entry).map_err(|error| match error {
        ChainError::TooManySignatures(_) => EvidenceError::TooManySignatures,
        _ => EvidenceError::MalformedChainEntry,
    })
}

/// Appends `BE32(len(field)) ‖ field`.
fn push_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), EvidenceError> {
    put_var(out, field).ok_or(EvidenceError::FieldTooLong)
}

fn be32(len: usize) -> Result<[u8; 4], EvidenceError> {
    be32_len(len).ok_or(EvidenceError::FieldTooLong)
}

/// Reads `BE32(len(f)) ‖ f`, checking `len(f)` against the bytes present.
fn field<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], EvidenceError> {
    reader.var().ok_or(EvidenceError::Truncated)
}

/// Refuses bytes after the last field.
const fn finish(reader: &Reader<'_>) -> Result<(), EvidenceError> {
    match reader.remaining() {
        0 => Ok(()),
        n => Err(EvidenceError::TrailingBytes(n)),
    }
}

mod verify;

pub use verify::{ActId, EvidenceCheck, EvidenceRecord, EvidenceVerifyError, VerifiedEvidence};

#[cfg(test)]
mod tests;
