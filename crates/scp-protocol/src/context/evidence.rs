//! Context misconduct evidence: the byte codec of `09-security-model.md`
//! §9.9.3 step 1.
//!
//! ```text
//! evidence = 0x01 ‖ BE32(len(e1)) ‖ e1 ‖ BE32(len(e2)) ‖ e2                       // equivocation
//!          | 0x02 ‖ BE32(len(r))  ‖ r  ‖ BE32(len(e))  ‖ e ‖ BE32(len(s)) ‖ s     // drop
//!          | 0x03 ‖ BE32(len(e))  ‖ e  ‖ BE32(len(i))  ‖ i                        // observation
//!          | 0x04 ‖ BE32(len(g))  ‖ g  ‖ BE32(len(c))  ‖ c ‖ BE32(len(si)) ‖ si
//!                 ‖ BE32(len(se)) ‖ se ‖ BE32(len(bh)) ‖ bh ‖ BE32(len(v)) ‖ v     // founding contradiction
//! evidence_hash = SHA-256("SCP-CONTEXT-EVIDENCE-V1:" ‖ evidence)
//! v             = BE32(r) ‖ r × (BE32(i) ‖ BE32(len(f)) ‖ f)
//! ```
//!
//! This module applies the reader rules that need no signature and no key
//! state: a known tag, every length within the bytes present, no byte after
//! the last field, `e1`, `e2`, a drop's `e`, an observation's `e` and a
//! non-empty founding `se` each a chain entry that
//! [`ReceivedChainEntry::decode`] accepts, `e1` before `e2`
//! in ascending byte order of `entry_digest`, a `v` whose indices are
//! none or exactly 1, 7 and 8, ascending, and, under the first founding
//! condition (`v` holds no field), a non-empty `si` and `se`.
//!
//! Every evidence kind is a type with private fields, built only by its
//! checked constructor or by [`Evidence::decode`], and both run the same
//! checks, so this crate builds no evidence its own decoder refuses.
//! Signature counts and key-event-log checks belong to the verifier
//! (RCTX-011).

use sha2::{Digest, Sha256};

use super::chain::ReceivedChainEntry;
use crate::bytes::{Reader, be32_len, put_var};

/// Domain separator of `evidence_hash`.
const EVIDENCE_HASH_SEPARATOR: &[u8] = b"SCP-CONTEXT-EVIDENCE-V1:";

/// The baseline field indices founding evidence's second condition reads:
/// `governance_state`, `host_assignments` and `operator_set`.
const OPERATOR_SET_CONDITION_INDICES: [u32; 3] = [1, 7, 8];

/// `evidence_hash = SHA-256("SCP-CONTEXT-EVIDENCE-V1:" ‖ evidence)` over
/// evidence bytes; [`Evidence::hash`] is its one public caller, so only
/// evidence that encodes is ever hashed.
fn evidence_hash(evidence: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(EVIDENCE_HASH_SEPARATOR);
    hasher.update(evidence);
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
    /// under the first condition; and [`EvidenceError::MalformedChainEntry`]
    /// when `se` is no chain entry, or is empty under the first condition.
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
        for field in evidence.head_fields() {
            be32(field.len())?;
        }
        check_start(
            &evidence.si,
            &evidence.se,
            evidence.condition == FoundingCondition::FoundingRegion,
        )?;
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
    /// than one blob"): `tag`, `g`, `c`, `si`, `se`, `bh`, in that order.
    #[must_use]
    pub fn head_fields(&self) -> [&[u8]; 6] {
        [
            &[FOUNDING_TAG],
            &self.g,
            &self.c,
            &self.si,
            &self.se,
            &self.bh,
        ]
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
/// use scp_protocol::context::evidence::Equivocation;
/// fn unordered(e1: Vec<u8>, e2: Vec<u8>) -> Equivocation {
///     Equivocation { e1, e2 }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::evidence::{Evidence, EvidenceError};
/// fn ordered(a: Vec<u8>, b: Vec<u8>) -> Result<Evidence, EvidenceError> {
///     Evidence::equivocation(a, b)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Equivocation {
    e1: Vec<u8>,
    e2: Vec<u8>,
}

impl Equivocation {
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
/// use scp_protocol::context::evidence::DropEvidence;
/// fn unchecked(r: Vec<u8>, e: Vec<u8>, s: Vec<u8>) -> DropEvidence {
///     DropEvidence { r, e, s }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::evidence::{DropEvidence, EvidenceError};
/// fn checked(r: Vec<u8>, e: Vec<u8>, s: Vec<u8>) -> Result<DropEvidence, EvidenceError> {
///     DropEvidence::new(r, e, s)
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropEvidence {
    r: Vec<u8>,
    e: Vec<u8>,
    s: Vec<u8>,
}

impl DropEvidence {
    /// Drop evidence from its fields, after the checks [`Evidence::decode`]
    /// runs for tag 0x02.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32`
    /// length, and [`EvidenceError::MalformedChainEntry`] when `e` is no
    /// chain entry. `r` and `s` are checked by the verifier (RCTX-009,
    /// RCTX-011).
    pub fn new(r: Vec<u8>, e: Vec<u8>, s: Vec<u8>) -> Result<Self, EvidenceError> {
        check_drop(&r, &e, &s)?;
        Ok(Self { r, e, s })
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
    /// length, and [`EvidenceError::MalformedChainEntry`] when `e` is no
    /// chain entry. `i` is checked by the verifier (RCTX-011).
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
    /// first the entry whose `entry_digest` sorts first.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::MalformedChainEntry`] when either is not a chain entry,
    /// and [`EvidenceError::EquivocationOutOfOrder`] when both have one
    /// `entry_digest`.
    pub fn equivocation(a: Vec<u8>, b: Vec<u8>) -> Result<Self, EvidenceError> {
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
        Ok(Self::Equivocation(Equivocation { e1, e2 }))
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
        let fields: Vec<&[u8]> = match self {
            Self::Equivocation(Equivocation { e1, e2 }) => vec![e1, e2],
            Self::Drop(DropEvidence { r, e, s }) => vec![r, e, s],
            Self::Observation(ObservationEvidence { e, i }) => vec![e, i],
            Self::Founding(founding) => return founding.encode(),
        };
        let mut out = vec![self.tag() as u8];
        for field in fields {
            push_field(&mut out, field)?;
        }
        Ok(out)
    }

    /// `evidence_hash = SHA-256("SCP-CONTEXT-EVIDENCE-V1:" ‖ evidence)`, the
    /// hash a re-founding genesis record's `predecessor` names.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length.
    pub fn hash(&self) -> Result<[u8; 32], EvidenceError> {
        Ok(evidence_hash(&self.encode()?))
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
                finish(&reader)?;
                check_equivocation_order(&e1, &e2)?;
                Self::Equivocation(Equivocation { e1, e2 })
            }
            0x02 => {
                let r = field(&mut reader)?.to_vec();
                let e = field(&mut reader)?.to_vec();
                let s = field(&mut reader)?.to_vec();
                finish(&reader)?;
                check_drop(&r, &e, &s)?;
                Self::Drop(DropEvidence { r, e, s })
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
    Ok(FoundingView { head, v })
}

/// `A`'s fields of founding evidence, `tag` first, borrowed from `evidence`
/// after every rule [`Evidence::decode`] applies to tag 0x04, or `None` for
/// evidence of tag 0x01, 0x02 or 0x03, whose fields it does not read. The
/// record carrier compares `A` through this, so it holds no second copy of
/// `R`.
pub(crate) fn founding_head_fields(evidence: &[u8]) -> Result<Option<[&[u8]; 6]>, EvidenceError> {
    match evidence.split_first() {
        None => Err(EvidenceError::Empty),
        Some((&FOUNDING_TAG, rest)) => {
            let [g, c, si, se, bh] = read_founding(&mut Reader::new(rest))?.head;
            Ok(Some([&evidence[..1], g, c, si, se, bh]))
        }
        Some((0x01..=0x03, _)) => Ok(None),
        Some((&other, _)) => Err(EvidenceError::UnknownTag(other)),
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
/// `BE32` length and `e` is a chain entry.
fn check_drop(r: &[u8], e: &[u8], s: &[u8]) -> Result<(), EvidenceError> {
    for f in [r, e, s] {
        be32(f.len())?;
    }
    read_chain_entry(e).map(drop)
}

/// The checks of tag 0x03 that need no signature, run by
/// [`ObservationEvidence::new`] and by [`Evidence::decode`]: each field
/// fits a `BE32` length and `e` is a chain entry.
fn check_observation(e: &[u8], i: &[u8]) -> Result<(), EvidenceError> {
    for f in [e, i] {
        be32(f.len())?;
    }
    read_chain_entry(e).map(drop)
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
fn read_chain_entry(chain_entry: &[u8]) -> Result<ReceivedChainEntry, EvidenceError> {
    ReceivedChainEntry::decode(chain_entry).map_err(|_| EvidenceError::MalformedChainEntry)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::chain::CHAIN_ENTRY_HEADER_LEN;
    use crate::context::test_fixtures::{VECTOR_101_GENESIS_HASH, fixture};
    use crate::test_kel::{TestResult, point};

    /// A chain entry of Vector 109's header: Vector 101's genesis hash,
    /// position 7, the fixture item hash and previous hash, followed by
    /// `BE32(count)` and one record signature of operator `[b; 32]` for each
    /// `b` in `operators`, each under a P-256 host key with filler signature
    /// bytes. The codec checks no signature.
    fn entry_with(item_label: &str, count: u32, operators: &[u8]) -> TestResult<Vec<u8>> {
        let mut entry = hex::decode(VECTOR_101_GENESIS_HASH)?;
        entry.extend_from_slice(&7u64.to_be_bytes());
        entry.extend_from_slice(&fixture(item_label));
        entry.extend_from_slice(&fixture("equivocation previous entry"));
        entry.extend_from_slice(&count.to_be_bytes());
        for operator in operators {
            entry.extend_from_slice(&[*operator; 32]);
            entry.extend_from_slice(&point(0x61));
            entry.extend_from_slice(&[0x62; 32]);
            entry.extend_from_slice(&[0x63; 64]);
        }
        Ok(entry)
    }

    /// [`entry_with`] carrying `k` record signatures in ascending order of
    /// operators, as Vector 109's entries carry two.
    fn chain_entry(item_label: &str, k: u8) -> TestResult<Vec<u8>> {
        let operators: Vec<u8> = (1..=k).collect();
        entry_with(item_label, u32::from(k), &operators)
    }

    fn framed(tag: u8, fields: &[&[u8]]) -> TestResult<Vec<u8>> {
        let mut out = vec![tag];
        for field in fields {
            out.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    /// Spec 25 Vector 109's two `entry_digest`s, from the entries as the
    /// chain-entry decoder reads them.
    #[test]
    fn entry_digest_matches_vector_109() -> TestResult {
        assert_eq!(
            hex::encode(
                ReceivedChainEntry::decode(&chain_entry("equivocation item b", 2)?)?.entry_digest()
            ),
            "1cdd216f031fd346dad36633084816ed64b8b9a65c9db3136397fb1f68dabb7a"
        );
        assert_eq!(
            hex::encode(
                ReceivedChainEntry::decode(&chain_entry("equivocation item a", 2)?)?.entry_digest()
            ),
            "b60d900643ec77bd96a45021f457065787d9797d8d8aceb83fd8c70a07716a2e"
        );
        Ok(())
    }

    #[test]
    fn equivocation_decodes_and_encodes_its_bytes() -> TestResult {
        let (e1, e2) = (
            chain_entry("equivocation item b", 2)?,
            chain_entry("equivocation item a", 2)?,
        );
        let bytes = framed(0x01, &[&e1, &e2])?;
        assert_eq!(bytes.len(), 869);
        let evidence = Evidence::decode(&bytes)?;
        let Evidence::Equivocation(read) = &evidence else {
            return Err("tag 0x01 decoded as another tag".into());
        };
        assert_eq!((read.e1(), read.e2()), (e1.as_slice(), e2.as_slice()));
        assert_eq!(evidence.encode()?, bytes);
        assert_eq!(Evidence::equivocation(e1.clone(), e2.clone())?, evidence);
        assert_eq!(Evidence::equivocation(e2, e1)?, evidence);
        Ok(())
    }

    #[test]
    fn equivocation_rejects_e1_e2_out_of_order() -> TestResult {
        let (e1, e2) = (
            chain_entry("equivocation item b", 2)?,
            chain_entry("equivocation item a", 2)?,
        );
        assert_eq!(
            Evidence::decode(&framed(0x01, &[&e2, &e1])?),
            Err(EvidenceError::EquivocationOutOfOrder)
        );
        assert_eq!(
            Evidence::decode(&framed(0x01, &[&e1, &e1])?),
            Err(EvidenceError::EquivocationOutOfOrder)
        );
        Ok(())
    }

    #[test]
    fn equivocation_rejects_an_entry_that_is_not_a_chain_entry() -> TestResult {
        let e1 = chain_entry("equivocation item b", 2)?;
        let mut short_sigs = chain_entry("equivocation item a", 2)?;
        short_sigs.pop();
        assert_eq!(
            Evidence::decode(&framed(0x01, &[&e1, &short_sigs])?),
            Err(EvidenceError::MalformedChainEntry)
        );
        let header_only = &e1[..CHAIN_ENTRY_HEADER_LEN];
        assert_eq!(
            Evidence::decode(&framed(0x01, &[header_only, &e1])?),
            Err(EvidenceError::MalformedChainEntry)
        );
        Ok(())
    }

    #[test]
    fn drop_and_observation_decode_and_encode_their_bytes() -> TestResult {
        let entry = chain_entry("equivocation item a", 2)?;
        let drop_bytes = framed(0x02, &[b"receipt", &entry, b"submission"])?;
        let evidence = Evidence::decode(&drop_bytes)?;
        let Evidence::Drop(drop) = &evidence else {
            return Err("tag 0x02 decoded as another tag".into());
        };
        assert_eq!(
            (drop.r(), drop.e(), drop.s()),
            (&b"receipt"[..], entry.as_slice(), &b"submission"[..])
        );
        assert_eq!(evidence.encode()?, drop_bytes);
        let observation = framed(0x03, &[&entry, b"item"])?;
        let evidence = Evidence::decode(&observation)?;
        let Evidence::Observation(observed) = &evidence else {
            return Err("tag 0x03 decoded as another tag".into());
        };
        assert_eq!(
            (observed.e(), observed.i()),
            (entry.as_slice(), &b"item"[..])
        );
        assert_eq!(evidence.encode()?, observation);
        Ok(())
    }

    /// Each kind built through its checked constructor encodes to bytes
    /// that decode to an equal value.
    #[test]
    fn equivocation_built_round_trips() -> TestResult {
        let built = Evidence::equivocation(
            chain_entry("equivocation item a", 2)?,
            chain_entry("equivocation item b", 2)?,
        )?;
        assert_eq!(Evidence::decode(&built.encode()?)?, built);
        Ok(())
    }

    #[test]
    fn drop_built_round_trips() -> TestResult {
        let built = Evidence::Drop(DropEvidence::new(
            b"receipt".to_vec(),
            chain_entry("equivocation item a", 2)?,
            b"submission".to_vec(),
        )?);
        assert_eq!(Evidence::decode(&built.encode()?)?, built);
        Ok(())
    }

    #[test]
    fn observation_built_round_trips() -> TestResult {
        let built = Evidence::Observation(ObservationEvidence::new(
            chain_entry("equivocation item a", 2)?,
            b"item".to_vec(),
        )?);
        assert_eq!(Evidence::decode(&built.encode()?)?, built);
        Ok(())
    }

    #[test]
    fn founding_built_round_trips() -> TestResult {
        for condition in [
            FoundingCondition::FoundingRegion,
            FoundingCondition::OperatorSet {
                governance_state: b"state".to_vec(),
                host_assignments: b"assignments".to_vec(),
                operator_set: b"set".to_vec(),
            },
        ] {
            let built = Evidence::Founding(FoundingEvidence::new(FoundingEvidenceFields {
                g: b"g".to_vec(),
                c: b"c".to_vec(),
                si: b"si".to_vec(),
                se: chain_entry("equivocation item a", 2)?,
                bh: b"bh".to_vec(),
                condition,
            })?);
            assert_eq!(Evidence::decode(&built.encode()?)?, built);
        }
        Ok(())
    }

    /// `09-security-model.md` §9.9.3 step 1: "for this condition, `si` and
    /// `se` may be empty" holds for the second condition only. Under the
    /// first (`v` holds no field) an empty `se` and an empty `si` are
    /// refused, read and built; under the second both pass.
    ///
    /// Mutants (each run, then restored): the empty-`se` refusal deleted;
    /// the empty-`si` refusal deleted; the condition ignored (both refused
    /// under either); `FoundingEvidence::new` and the reader each passing
    /// the second condition.
    #[test]
    fn founding_start_record_may_be_empty_only_under_the_second_condition() -> TestResult {
        let se = chain_entry("equivocation item a", 2)?;
        let first_v = v_bytes(&[])?;
        let second_v = v_bytes(&[(1, b"state"), (7, b"assignments"), (8, b"set")])?;
        let second = FoundingCondition::OperatorSet {
            governance_state: b"state".to_vec(),
            host_assignments: b"assignments".to_vec(),
            operator_set: b"set".to_vec(),
        };
        let build = |si: &[u8], se: &[u8], condition: FoundingCondition| {
            FoundingEvidence::new(FoundingEvidenceFields {
                g: b"g".to_vec(),
                c: b"c".to_vec(),
                si: si.to_vec(),
                se: se.to_vec(),
                bh: b"bh".to_vec(),
                condition,
            })
        };
        for (si, se, expected) in [
            (&b"si"[..], &b""[..], EvidenceError::MalformedChainEntry),
            (&b""[..], se.as_slice(), EvidenceError::EmptyStartItem),
        ] {
            let bytes = framed(0x04, &[b"g", b"c", si, se, b"bh", &first_v])?;
            assert_eq!(Evidence::decode(&bytes), Err(expected));
            assert_eq!(founding_head_fields(&bytes), Err(expected));
            assert_eq!(
                build(si, se, FoundingCondition::FoundingRegion),
                Err(expected)
            );
        }
        let bytes = framed(0x04, &[b"g", b"c", b"", b"", b"bh", &second_v])?;
        assert!(Evidence::decode(&bytes).is_ok());
        assert!(founding_head_fields(&bytes).is_ok());
        assert!(build(b"", b"", second).is_ok());
        Ok(())
    }

    /// `09-security-model.md` §9.9.3: evidence reads every chain entry it
    /// carries through the chain-entry decoder, so an entry with 17 record
    /// signatures, two of one operator, or two in descending order is
    /// refused as `e1`, as a drop's `e`, as an observation's `e` and as a
    /// founding `se`, read or built.
    ///
    /// Mutants (each run, then restored): a drop's `e` not decoded, read
    /// or built; an observation's `e` not decoded, read or built; `e1` read
    /// by its header alone; `se` not decoded.
    #[test]
    fn evidence_refuses_each_chain_entry_the_decoder_refuses() -> TestResult {
        let operators: Vec<u8> = (1..=17).collect();
        let good = chain_entry("equivocation item a", 2)?;
        for refused in [
            entry_with("equivocation item b", 17, &operators)?,
            entry_with("equivocation item b", 2, &[1, 1])?,
            entry_with("equivocation item b", 2, &[2, 1])?,
        ] {
            assert!(ReceivedChainEntry::decode(&refused).is_err());
            for evidence in [
                framed(0x01, &[&refused, &good])?,
                framed(0x02, &[b"receipt", &refused, b"submission"])?,
                framed(0x03, &[&refused, b"item"])?,
                framed(0x04, &[b"g", b"c", b"si", &refused, b"bh", &v_bytes(&[])?])?,
            ] {
                assert_eq!(
                    Evidence::decode(&evidence),
                    Err(EvidenceError::MalformedChainEntry),
                    "tag {:#04x}",
                    evidence[0]
                );
            }
            assert_eq!(
                founding_head_fields(&framed(
                    0x04,
                    &[b"g", b"c", b"si", &refused, b"bh", &v_bytes(&[])?]
                )?),
                Err(EvidenceError::MalformedChainEntry)
            );
            assert_eq!(
                FoundingEvidence::new(FoundingEvidenceFields {
                    g: b"g".to_vec(),
                    c: b"c".to_vec(),
                    si: b"si".to_vec(),
                    se: refused.clone(),
                    bh: b"bh".to_vec(),
                    condition: FoundingCondition::FoundingRegion,
                }),
                Err(EvidenceError::MalformedChainEntry)
            );
            assert_eq!(
                DropEvidence::new(b"receipt".to_vec(), refused.clone(), b"submission".to_vec()),
                Err(EvidenceError::MalformedChainEntry)
            );
            assert_eq!(
                ObservationEvidence::new(refused.clone(), b"item".to_vec()),
                Err(EvidenceError::MalformedChainEntry)
            );
            assert_eq!(
                Evidence::equivocation(refused, good.clone()),
                Err(EvidenceError::MalformedChainEntry)
            );
        }
        Ok(())
    }

    fn v_bytes(entries: &[(u32, &[u8])]) -> TestResult<Vec<u8>> {
        let mut v = u32::try_from(entries.len())?.to_be_bytes().to_vec();
        for (index, value) in entries {
            v.extend_from_slice(&index.to_be_bytes());
            v.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
            v.extend_from_slice(value);
        }
        Ok(v)
    }

    #[test]
    fn founding_evidence_decodes_and_encodes_both_conditions() -> TestResult {
        let empty_v = v_bytes(&[])?;
        assert_eq!(empty_v, [0, 0, 0, 0]);
        let se = chain_entry("equivocation item a", 2)?;
        let first = framed(0x04, &[b"g", b"c", b"si", &se, b"bh", &empty_v])?;
        let Evidence::Founding(founding) = Evidence::decode(&first)? else {
            return Err("tag 0x04 decoded as another tag".into());
        };
        assert_eq!(
            founding.head_fields(),
            [&[FOUNDING_TAG][..], b"g", b"c", b"si", &se, b"bh"]
        );
        assert_eq!(founding.condition(), &FoundingCondition::FoundingRegion);
        assert_eq!(Evidence::Founding(founding).encode()?, first);

        let second_v = v_bytes(&[(1, b"state"), (7, b"assignments"), (8, b"set")])?;
        let second = framed(0x04, &[b"g", b"c", b"", b"", b"bh", &second_v])?;
        let Evidence::Founding(founding) = Evidence::decode(&second)? else {
            return Err("tag 0x04 decoded as another tag".into());
        };
        assert_eq!(
            founding.condition(),
            &FoundingCondition::OperatorSet {
                governance_state: b"state".to_vec(),
                host_assignments: b"assignments".to_vec(),
                operator_set: b"set".to_vec(),
            }
        );
        assert_eq!(Evidence::Founding(founding.clone()).encode()?, second);
        let built = FoundingEvidence::new(FoundingEvidenceFields {
            g: b"g".to_vec(),
            c: b"c".to_vec(),
            si: vec![],
            se: vec![],
            bh: b"bh".to_vec(),
            condition: founding.condition().clone(),
        })?;
        assert_eq!(built, founding);
        Ok(())
    }

    #[test]
    fn founding_evidence_rejects_another_v_index_set() -> TestResult {
        // Counts 1, 2 and 4 sit beside the two allowed, 0 and 3.
        for entries in [
            vec![(1u32, &b"a"[..])],
            vec![(1, &b"a"[..]), (7, b"b")],
            vec![(1, &b"a"[..]), (7, b"b"), (8, b"c"), (9, b"d")],
            vec![(1, &b"a"[..]), (8, b"b"), (7, b"c")],
            vec![(0, &b"a"[..]), (7, b"b"), (8, b"c")],
        ] {
            let v = v_bytes(&entries)?;
            assert_eq!(
                Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"", b"bh", &v])?),
                Err(EvidenceError::BaselineFieldSet)
            );
        }
        Ok(())
    }

    #[test]
    fn decode_rejects_an_unknown_tag() -> TestResult {
        assert_eq!(
            Evidence::decode(&framed(0x05, &[b"e", b"i"])?),
            Err(EvidenceError::UnknownTag(0x05))
        );
        assert_eq!(Evidence::decode(&[]), Err(EvidenceError::Empty));
        Ok(())
    }

    #[test]
    fn decode_rejects_bytes_that_end_early() -> TestResult {
        let mut field_short = framed(0x03, &[b"entry", b"item"])?;
        field_short.pop();
        assert_eq!(
            Evidence::decode(&field_short),
            Err(EvidenceError::Truncated)
        );
        let prefix_short = framed(0x02, &[b"receipt", b"entry"])?;
        assert_eq!(
            Evidence::decode(&prefix_short),
            Err(EvidenceError::Truncated)
        );
        Ok(())
    }

    /// One valid encoding of each tag.
    fn one_of_each_tag() -> TestResult<[Vec<u8>; 4]> {
        let (e1, e2) = (
            chain_entry("equivocation item b", 2)?,
            chain_entry("equivocation item a", 2)?,
        );
        Ok([
            framed(0x01, &[&e1, &e2])?,
            framed(0x02, &[b"receipt", &e2, b"submission"])?,
            framed(0x03, &[&e2, b"item"])?,
            framed(0x04, &[b"g", b"c", b"si", &e2, b"bh", &v_bytes(&[])?])?,
        ])
    }

    /// Each tag's decoder refuses one byte after its last field.
    #[test]
    fn decode_rejects_bytes_after_the_last_field() -> TestResult {
        for valid in one_of_each_tag()? {
            assert!(Evidence::decode(&valid).is_ok(), "tag {:#04x}", valid[0]);
            let mut trailing = valid.clone();
            trailing.push(0);
            assert_eq!(
                Evidence::decode(&trailing),
                Err(EvidenceError::TrailingBytes(1)),
                "tag {:#04x}",
                valid[0]
            );
        }
        let mut v = v_bytes(&[])?;
        v.push(0);
        assert_eq!(
            Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"", b"bh", &v])?),
            Err(EvidenceError::TrailingBytes(1))
        );
        Ok(())
    }

    /// The carrier's borrowed read of founding evidence applies the rules
    /// `decode` applies and returns `A`; other tags give `None`.
    #[test]
    fn founding_head_fields_borrows_a_and_applies_the_reader_rules() -> TestResult {
        let [equivocation, drop, observation, founding] = one_of_each_tag()?;
        let se = chain_entry("equivocation item a", 2)?;
        assert_eq!(
            founding_head_fields(&founding)?,
            Some([&[FOUNDING_TAG][..], b"g", b"c", b"si", &se[..], b"bh"])
        );
        for other in [equivocation, drop, observation] {
            assert_eq!(founding_head_fields(&other)?, None);
        }
        let mut trailing = founding;
        trailing.push(0);
        assert_eq!(
            founding_head_fields(&trailing),
            Err(EvidenceError::TrailingBytes(1))
        );
        assert_eq!(
            founding_head_fields(&[0x05]),
            Err(EvidenceError::UnknownTag(0x05))
        );
        assert_eq!(founding_head_fields(&[]), Err(EvidenceError::Empty));
        Ok(())
    }
}
