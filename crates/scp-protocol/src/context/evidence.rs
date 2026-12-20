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
//! the last field, `e1` before `e2` in ascending byte order of `entry_digest`,
//! and a `v` whose indices are none or exactly 1, 7 and 8, ascending.
//! Signature counts and key-event-log checks belong to the verifier
//! (RCTX-011).

use sha2::{Digest, Sha256};

/// Domain separator of `evidence_hash`.
const EVIDENCE_HASH_SEPARATOR: &[u8] = b"SCP-CONTEXT-EVIDENCE-V1:";

/// Domain separator of a chain entry's `entry_digest` (`05-contexts.md`
/// §5.16.5, "Chain entry").
const ENTRY_DIGEST_SEPARATOR: &[u8] = b"SCP-CONTEXT-CHAIN-V2:";

/// Bytes of a chain entry before its record signatures: `genesis_hash`,
/// `BE64(position)`, `item_hash`, `previous_hash`.
const CHAIN_ENTRY_HEADER_LEN: usize = 32 + 8 + 32 + 32;

/// Length of one `record_sig` (`05-contexts.md` §5.16.5, "Record signature").
const RECORD_SIG_LEN: usize = 161;

/// The baseline field indices founding evidence's second condition reads:
/// `governance_state`, `host_assignments` and `operator_set`.
pub const OPERATOR_SET_CONDITION_INDICES: [u32; 3] = [1, 7, 8];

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
    /// An equivocation entry is not a chain entry: shorter than its header, or
    /// a length other than the header, `BE32(k)` and `k` record signatures.
    #[error("equivocation entry is not a chain entry")]
    MalformedChainEntry,
    /// `e1`'s `entry_digest` does not sort strictly before `e2`'s.
    #[error("equivocation entries are not in ascending order of entry_digest")]
    EquivocationOutOfOrder,
    /// `v` holds a set of field indices other than none or exactly 1, 7 and
    /// 8 in ascending order.
    #[error("founding evidence v holds a field index set other than none or 1, 7, 8")]
    BaselineFieldSet,
    /// A field is longer than a `BE32` length prefix can state.
    #[error("evidence field is longer than 2^32 - 1 bytes")]
    FieldTooLong,
}

/// One baseline field that founding evidence's `v` carries: its index in the
/// baseline's field order, counted from 0, and its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineFieldValue {
    index: u32,
    value: Vec<u8>,
}

impl BaselineFieldValue {
    /// The field's index in the baseline's field order.
    #[must_use]
    pub const fn index(&self) -> u32 {
        self.index
    }

    /// The field's bytes.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

/// Founding evidence, tag 0x04 (`09-security-model.md` §9.9.3 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundingEvidence {
    g: Vec<u8>,
    c: Vec<u8>,
    si: Vec<u8>,
    se: Vec<u8>,
    bh: Vec<u8>,
    v: Vec<BaselineFieldValue>,
}

impl FoundingEvidence {
    /// Builds founding evidence from its six fields. `v` is empty for the
    /// first condition, or holds the fields at indices 1, 7 and 8 in that
    /// order for the second.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::BaselineFieldSet`] when `v`'s indices are neither none
    /// nor 1, 7 and 8 in order, and [`EvidenceError::FieldTooLong`] when a
    /// field exceeds a `BE32` length.
    pub fn new(
        g: Vec<u8>,
        c: Vec<u8>,
        si: Vec<u8>,
        se: Vec<u8>,
        bh: Vec<u8>,
        v: Vec<(u32, Vec<u8>)>,
    ) -> Result<Self, EvidenceError> {
        let indices: Vec<u32> = v.iter().map(|(index, _)| *index).collect();
        if !indices.is_empty() && indices != OPERATOR_SET_CONDITION_INDICES {
            return Err(EvidenceError::BaselineFieldSet);
        }
        let v = v
            .into_iter()
            .map(|(index, value)| BaselineFieldValue { index, value })
            .collect();
        let evidence = Self {
            g,
            c,
            si,
            se,
            bh,
            v,
        };
        evidence.encode()?;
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

    /// The baseline fields `v`, in ascending order of index.
    #[must_use]
    pub fn v(&self) -> &[BaselineFieldValue] {
        &self.v
    }

    /// `A` for the record carrier (`05-contexts.md` §5.16.7, "Records larger
    /// than one blob"): `g`, `c`, `si`, `se`, `bh`, in that order.
    #[must_use]
    pub fn head_fields(&self) -> [&[u8]; 5] {
        [&self.g, &self.c, &self.si, &self.se, &self.bh]
    }

    /// The tag-0x04 evidence bytes, `R` of the record carrier.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let mut v = be32(self.v.len())?.to_vec();
        for field in &self.v {
            v.extend_from_slice(&field.index.to_be_bytes());
            push_field(&mut v, &field.value)?;
        }
        let mut out = vec![EvidenceTag::FoundingContradiction as u8];
        for field in [&self.g, &self.c, &self.si, &self.se, &self.bh, &v] {
            push_field(&mut out, field)?;
        }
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
    Equivocation {
        /// The chain entry whose `entry_digest` sorts first.
        e1: Vec<u8>,
        /// The other chain entry.
        e2: Vec<u8>,
    },
    /// Tag 0x02: a Receipt frame body `r`, a chain entry `e` at the position
    /// `r` names, and the member submission `s` whose SHA-256 `r` names.
    Drop {
        /// The Receipt frame body.
        r: Vec<u8>,
        /// The chain entry at `r`'s position.
        e: Vec<u8>,
        /// The member submission `r` names.
        s: Vec<u8>,
    },
    /// Tag 0x03: a chain entry `e` and its item `i`.
    Observation {
        /// The chain entry.
        e: Vec<u8>,
        /// Its item.
        i: Vec<u8>,
    },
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
        let (da, db) = (entry_digest(&a)?, entry_digest(&b)?);
        let evidence = match da.cmp(&db) {
            std::cmp::Ordering::Less => Self::Equivocation { e1: a, e2: b },
            std::cmp::Ordering::Greater => Self::Equivocation { e1: b, e2: a },
            std::cmp::Ordering::Equal => return Err(EvidenceError::EquivocationOutOfOrder),
        };
        evidence.encode()?;
        Ok(evidence)
    }

    /// The tag this evidence encodes with.
    #[must_use]
    pub const fn tag(&self) -> EvidenceTag {
        match self {
            Self::Equivocation { .. } => EvidenceTag::Equivocation,
            Self::Drop { .. } => EvidenceTag::Drop,
            Self::Observation { .. } => EvidenceTag::Observation,
            Self::Founding(_) => EvidenceTag::FoundingContradiction,
        }
    }

    /// The evidence bytes. Every value this returns, [`Self::decode`]
    /// accepts.
    ///
    /// # Errors
    ///
    /// [`EvidenceError::FieldTooLong`] when a field exceeds a `BE32` length,
    /// and the error [`Self::decode`] gives for an equivocation whose entries
    /// are not chain entries in ascending order of `entry_digest`.
    pub fn encode(&self) -> Result<Vec<u8>, EvidenceError> {
        let fields: Vec<&[u8]> = match self {
            Self::Equivocation { e1, e2 } => {
                check_equivocation_order(e1, e2)?;
                vec![e1, e2]
            }
            Self::Drop { r, e, s } => vec![r, e, s],
            Self::Observation { e, i } => vec![e, i],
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
        let mut reader = Reader { bytes: rest };
        let evidence = match tag {
            0x01 => {
                let e1 = reader.field()?.to_vec();
                let e2 = reader.field()?.to_vec();
                reader.finish()?;
                check_equivocation_order(&e1, &e2)?;
                Self::Equivocation { e1, e2 }
            }
            0x02 => {
                let r = reader.field()?.to_vec();
                let e = reader.field()?.to_vec();
                let s = reader.field()?.to_vec();
                reader.finish()?;
                Self::Drop { r, e, s }
            }
            0x03 => {
                let e = reader.field()?.to_vec();
                let i = reader.field()?.to_vec();
                reader.finish()?;
                Self::Observation { e, i }
            }
            0x04 => Self::Founding(decode_founding(&mut reader)?),
            other => return Err(EvidenceError::UnknownTag(other)),
        };
        Ok(evidence)
    }
}

fn decode_founding(reader: &mut Reader<'_>) -> Result<FoundingEvidence, EvidenceError> {
    let g = reader.field()?.to_vec();
    let c = reader.field()?.to_vec();
    let si = reader.field()?.to_vec();
    let se = reader.field()?.to_vec();
    let bh = reader.field()?.to_vec();
    let v_bytes = reader.field()?;
    reader.finish()?;
    let mut v_reader = Reader { bytes: v_bytes };
    let count = v_reader.be32()?;
    // The count is checked against the two allowed sets before any entry is
    // read, so no allocation follows an unbounded count.
    let expected: &[u32] = match count {
        0 => &[],
        3 => &OPERATOR_SET_CONDITION_INDICES,
        _ => return Err(EvidenceError::BaselineFieldSet),
    };
    let mut v = Vec::new();
    for &want in expected {
        let index = v_reader.be32()?;
        if index != want {
            return Err(EvidenceError::BaselineFieldSet);
        }
        v.push(BaselineFieldValue {
            index,
            value: v_reader.field()?.to_vec(),
        });
    }
    v_reader.finish()?;
    Ok(FoundingEvidence {
        g,
        c,
        si,
        se,
        bh,
        v,
    })
}

/// Checks that `e1`'s `entry_digest` sorts strictly before `e2`'s.
fn check_equivocation_order(e1: &[u8], e2: &[u8]) -> Result<(), EvidenceError> {
    if entry_digest(e1)? < entry_digest(e2)? {
        Ok(())
    } else {
        Err(EvidenceError::EquivocationOutOfOrder)
    }
}

/// `entry_digest` of a chain entry, after checking that its length is its
/// header, `BE32(k)` and `k` record signatures.
fn entry_digest(chain_entry: &[u8]) -> Result<[u8; 32], EvidenceError> {
    let header = chain_entry
        .get(..CHAIN_ENTRY_HEADER_LEN)
        .ok_or(EvidenceError::MalformedChainEntry)?;
    let mut reader = Reader {
        bytes: chain_entry
            .get(CHAIN_ENTRY_HEADER_LEN..)
            .ok_or(EvidenceError::MalformedChainEntry)?,
    };
    let k = reader
        .be32()
        .map_err(|_| EvidenceError::MalformedChainEntry)?;
    let sigs_len = usize::try_from(k)
        .ok()
        .and_then(|k| k.checked_mul(RECORD_SIG_LEN))
        .ok_or(EvidenceError::MalformedChainEntry)?;
    if reader.bytes.len() != sigs_len {
        return Err(EvidenceError::MalformedChainEntry);
    }
    let mut hasher = Sha256::new();
    hasher.update(ENTRY_DIGEST_SEPARATOR);
    hasher.update(header);
    Ok(hasher.finalize().into())
}

/// Appends `BE32(len(field)) ‖ field`.
fn push_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), EvidenceError> {
    out.extend_from_slice(&be32(field.len())?);
    out.extend_from_slice(field);
    Ok(())
}

fn be32(len: usize) -> Result<[u8; 4], EvidenceError> {
    u32::try_from(len)
        .map(u32::to_be_bytes)
        .map_err(|_| EvidenceError::FieldTooLong)
}

/// A cursor over evidence bytes. Every read checks the bytes present first.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn be32(&mut self) -> Result<u32, EvidenceError> {
        let (head, rest) = self
            .bytes
            .split_first_chunk::<4>()
            .ok_or(EvidenceError::Truncated)?;
        self.bytes = rest;
        Ok(u32::from_be_bytes(*head))
    }

    /// Reads `BE32(len(f)) ‖ f`, checking `len(f)` against the bytes present.
    fn field(&mut self) -> Result<&'a [u8], EvidenceError> {
        let len = usize::try_from(self.be32()?).map_err(|_| EvidenceError::Truncated)?;
        if len > self.bytes.len() {
            return Err(EvidenceError::Truncated);
        }
        let (field, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(field)
    }

    const fn finish(&self) -> Result<(), EvidenceError> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err(EvidenceError::TrailingBytes(self.bytes.len()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_kel::TestResult;

    fn fixture(label: &str) -> [u8; 32] {
        Sha256::digest(format!("SCP test vector {label}").as_bytes()).into()
    }

    /// Spec 25 Vector 101's `genesis_hash`.
    const VECTOR_101_GENESIS_HASH: &str =
        "1d1418a48827d15640185b4ad5abd61bb686e7ecb4c3b369a4c116bf4c593bb7";

    /// A chain entry of Vector 109's shape: Vector 101's genesis hash,
    /// position 7, the fixture item hash and previous hash, and `k` record
    /// signatures of filler bytes. The codec reads no signature.
    fn chain_entry(item_label: &str, k: u32) -> TestResult<Vec<u8>> {
        let mut entry = hex::decode(VECTOR_101_GENESIS_HASH)?;
        entry.extend_from_slice(&7u64.to_be_bytes());
        entry.extend_from_slice(&fixture(item_label));
        entry.extend_from_slice(&fixture("equivocation previous entry"));
        entry.extend_from_slice(&k.to_be_bytes());
        entry.extend(std::iter::repeat_n(0x5a, 161 * usize::try_from(k)?));
        Ok(entry)
    }

    fn framed(tag: u8, fields: &[&[u8]]) -> TestResult<Vec<u8>> {
        let mut out = vec![tag];
        for field in fields {
            out.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    /// Spec 25 Vector 109's two `entry_digest`s, from the entries' headers.
    #[test]
    fn entry_digest_matches_vector_109() -> TestResult {
        assert_eq!(
            hex::encode(entry_digest(&chain_entry("equivocation item b", 2)?)?),
            "0eb22aeae2b7f2cfbef87a704950ca3009ff315c5051b1c404d373b2ba7c5bde"
        );
        assert_eq!(
            hex::encode(entry_digest(&chain_entry("equivocation item a", 2)?)?),
            "7f0df16f39f50e2a02b2fb77790131a6d56fc0fe50575a177373ab882080cfa4"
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
        assert_eq!(
            evidence,
            Evidence::Equivocation {
                e1: e1.clone(),
                e2: e2.clone()
            }
        );
        assert_eq!(evidence.encode()?, bytes);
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
        let drop_bytes = framed(0x02, &[b"receipt", b"entry", b"submission"])?;
        let evidence = Evidence::decode(&drop_bytes)?;
        assert_eq!(
            evidence,
            Evidence::Drop {
                r: b"receipt".to_vec(),
                e: b"entry".to_vec(),
                s: b"submission".to_vec()
            }
        );
        assert_eq!(evidence.encode()?, drop_bytes);
        let observation = framed(0x03, &[b"entry", b"item"])?;
        let evidence = Evidence::decode(&observation)?;
        assert_eq!(
            evidence,
            Evidence::Observation {
                e: b"entry".to_vec(),
                i: b"item".to_vec()
            }
        );
        assert_eq!(evidence.encode()?, observation);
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
        let first = framed(0x04, &[b"g", b"c", b"si", b"se", b"bh", &empty_v])?;
        let Evidence::Founding(founding) = Evidence::decode(&first)? else {
            return Err("tag 0x04 decoded as another tag".into());
        };
        assert_eq!(
            founding.head_fields(),
            [&b"g"[..], b"c", b"si", b"se", b"bh"]
        );
        assert!(founding.v().is_empty());
        assert_eq!(Evidence::Founding(founding).encode()?, first);

        let second_v = v_bytes(&[(1, b"state"), (7, b"assignments"), (8, b"set")])?;
        let second = framed(0x04, &[b"g", b"c", b"", b"", b"bh", &second_v])?;
        let Evidence::Founding(founding) = Evidence::decode(&second)? else {
            return Err("tag 0x04 decoded as another tag".into());
        };
        let read: Vec<(u32, &[u8])> = founding
            .v()
            .iter()
            .map(|field| (field.index(), field.value()))
            .collect();
        assert_eq!(read, [(1, &b"state"[..]), (7, b"assignments"), (8, b"set")]);
        assert_eq!(Evidence::Founding(founding).encode()?, second);
        Ok(())
    }

    #[test]
    fn founding_evidence_rejects_another_v_index_set() -> TestResult {
        for entries in [
            vec![(1u32, &b"a"[..])],
            vec![(1, &b"a"[..]), (8, b"b"), (7, b"c")],
            vec![(0, &b"a"[..]), (7, b"b"), (8, b"c")],
        ] {
            let v = v_bytes(&entries)?;
            assert_eq!(
                Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"se", b"bh", &v])?),
                Err(EvidenceError::BaselineFieldSet)
            );
        }
        assert_eq!(
            FoundingEvidence::new(
                vec![],
                vec![],
                vec![],
                vec![],
                vec![],
                vec![(7, vec![]), (1, vec![]), (8, vec![])]
            ),
            Err(EvidenceError::BaselineFieldSet)
        );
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

    #[test]
    fn decode_rejects_bytes_after_the_last_field() -> TestResult {
        let mut trailing = framed(0x03, &[b"entry", b"item"])?;
        trailing.push(0);
        assert_eq!(
            Evidence::decode(&trailing),
            Err(EvidenceError::TrailingBytes(1))
        );
        let mut v = v_bytes(&[])?;
        v.push(0);
        assert_eq!(
            Evidence::decode(&framed(0x04, &[b"g", b"c", b"si", b"se", b"bh", &v])?),
            Err(EvidenceError::TrailingBytes(1))
        );
        Ok(())
    }
}
