//! The node-list record and its `0x06` frame at `scp:nls:`.
//!
//! Source: `09-security-model.md` §9.6.3 "The record" and §9.10.12:
//!
//! ```text
//! entries_hash     = SHA-256(BE32(e) ‖ e × (BE32(len(url)) ‖ url))
//! node_list_digest = SHA-256("SCP-NODE-LIST-V1:" ‖ genesis_hash ‖ BE64(sequence) ‖ BE32(m)
//!                            ‖ m × assignment_digest ‖ entries_hash)
//! node_list_record = genesis_hash ‖ operator_set ‖ rest_digest ‖ BE64(sequence)
//!                    ‖ BE32(m) ‖ m × assignment ‖ BE32(e) ‖ e × (BE32(len(url)) ‖ url)
//!                    ‖ BE32(k) ‖ k × record_sig
//! frame            = 0x06 ‖ node_list_record
//! ```
//!
//! The record's first field is its context's `genesis_hash`, so the frame's
//! 32-byte field is that hash and derives the `scp:nls:` routing id. Its
//! `operator_set` and `rest_digest` recompute `genesis_hash` under the
//! genesis commitment of `05-contexts.md` §5.16.6, which
//! `context::genesis::check_commitment` decides. Each `assignment` is a host assignment of
//! §5.16.5 and each `record_sig` a record signature over `node_list_digest`
//! under the host key a carried assignment names. An entry is a URL in its
//! §9.18.2 canonical form and nothing else, in strictly ascending byte
//! order.
//!
//! [`NodeListRecord`] is the record a running context builds and signs;
//! [`ReceivedNodeListRecord`] is the record a node or reader decodes. A
//! decoder refuses a `value` that does not decode as the rest of one record
//! ending exactly where the frame ends (§9.10.12).

use scp_did::NodeUrl;
use sha2::{Digest, Sha256};

use super::frame::{FramePrefixError, join_frame, split_frame};
use super::kind::NODE_LIST_FRAME_VERSION;
use crate::bytes::Reader;
use crate::context::chain::{
    CarriedRecordSigError, PushRecordSigError, RECORD_SIG_LEN, ReceivedRecordSig, RecordSig,
    RecordSigError, RecordSigListError, SignedRecord, SignerRule, push_carried_record_sig,
    read_record_sigs, sealed,
};
use crate::context::genesis::{
    self, CommitmentMismatch, GenesisError, OperatorSet, check_commitment,
};
use crate::context::host_assignment::{HOST_ASSIGNMENT_LEN, HostAssignment, HostAssignmentError};
use crate::envelope::did_record::MAX_BLOB_SIZE;

/// The most branches a kind that cites the per-operator branch bound keeps
/// against one chain of an operator (`09-security-model.md` §9.10.12
/// "Per-operator branch bound", §9.18.17).
pub const MAX_ADDRESS_BRANCHES_PER_OPERATOR: usize = 4;

/// The most node-list records a party reads from one source at one
/// `scp:nls:` routing id (`09-security-model.md` §9.6.3 "The fetch",
/// §9.18.17).
///
/// It is what an honest node keeps there: at most
/// [`genesis::MAX_OPERATORS`] operators, each with at most
/// `MAX_RETAINED_SUFFIXES` + 1 chains the node retains, each chain counting
/// at most [`MAX_ADDRESS_BRANCHES_PER_OPERATOR`] branches of one record each.
pub const MAX_NODE_LIST_RECORDS_PER_SOURCE: usize = genesis::MAX_OPERATORS
    * (scp_kel::constants::MAX_RETAINED_SUFFIXES as usize + 1)
    * MAX_ADDRESS_BRANCHES_PER_OPERATOR;

/// The most bootstrap URLs a node list or a release pointer names
/// (`09-security-model.md` §9.6.3 "The record", §9.18.17).
pub const MAX_BOOTSTRAP_NODES: usize = 15;

/// The longest node-list entry or bootstrap URL, in bytes
/// (`09-security-model.md` §9.6.3 "The record", §9.18.17).
pub const MAX_NODE_URL_BYTES: usize = 128;

/// The domain separator of `node_list_digest`.
const NODE_LIST_TAG: &[u8] = b"SCP-NODE-LIST-V1:";

/// The field of a node-list record that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeListField {
    /// `rest_digest`.
    RestDigest,
    /// `BE64(sequence)`.
    Sequence,
    /// `BE32(m)`.
    AssignmentCount,
    /// An `assignment`.
    Assignment,
    /// `BE32(e)`.
    UrlCount,
    /// A URL's `BE32` length.
    UrlLength,
    /// A URL's bytes.
    Url,
    /// `BE32(k)`.
    SignatureCount,
    /// A `record_sig`.
    RecordSignature,
}

/// Why bytes are not a node-list frame, a config builds no node-list
/// record, or a record signature cannot join one.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodeListError {
    /// The frame's prefix breaks a §9.10.12 decoder rule.
    #[error("frame prefix: {0}")]
    Prefix(#[from] FramePrefixError),
    /// The `operator_set` breaks a `05-contexts.md` §5.16.6 rule, or ends
    /// early.
    #[error("operator set: {0}")]
    OperatorSet(#[from] GenesisError),
    /// The bytes end inside this field.
    #[error("node-list record ends inside {0:?}")]
    Truncated(NodeListField),
    /// `operator_set` and `rest_digest` do not recompute the frame's
    /// `genesis_hash`.
    #[error("genesis commitment: {0}")]
    GenesisMismatch(#[from] CommitmentMismatch),
    /// `sequence` is 0; a node-list record's first sequence is 1.
    #[error("sequence 0")]
    SequenceZero,
    /// `m` exceeds the operator count `n`, read before any assignment byte.
    #[error("{m} assignments exceed {n} operators")]
    TooManyAssignments {
        /// The assignment count.
        m: u32,
        /// The operator count.
        n: u32,
    },
    /// An assignment does not decode.
    #[error("assignment: {0}")]
    Assignment(HostAssignmentError),
    /// An assignment names an operator the set does not list.
    #[error("an assignment names an operator outside the operator set")]
    OperatorNotInSet,
    /// Two assignments name one operator.
    #[error("two assignments name one operator")]
    DuplicateAssignmentOperator,
    /// A URL count whose four-byte minimum per URL runs past the bytes.
    #[error("{0} URLs cannot fit the bytes left")]
    CountPastEnd(u32),
    /// A URL that is not UTF-8, has no §9.18.2 canonical form, or is not
    /// written in it.
    #[error("a URL is not in its canonical form")]
    UrlNotCanonical,
    /// The URLs are not in strictly ascending byte order.
    #[error("URLs are not strictly ascending")]
    UrlOrder,
    /// `k` exceeds `MAX_OPERATORS`, read before any signature byte.
    #[error("{0} record signatures exceed MAX_OPERATORS")]
    TooManySignatures(u32),
    /// A record signature's `host_key` is no P-256 point.
    #[error("record signature: {0}")]
    RecordSig(RecordSigError),
    /// A record signature's operator sorts before the one ahead of it.
    #[error("record signatures out of ascending operator order")]
    SignatureOrder,
    /// Two record signatures name one operator.
    #[error("two record signatures name one operator")]
    DuplicateSignatureOperator,
    /// This many bytes follow the last record signature.
    #[error("{0} bytes follow the last record signature")]
    TrailingBytes(usize),
    /// The frame with one record signature per assignment would be this
    /// many bytes, more than `Max blob size` (262,144).
    #[error("a node-list frame of {0} bytes exceeds the maximum blob size")]
    TooLarge(usize),
    /// A record signature covers another record than this one.
    #[error("the record signature covers another record")]
    SignatureForOtherRecord,
    /// No carried assignment names the record signature's operator and
    /// host key.
    #[error("no carried assignment names the signer")]
    SignerNotCarried,
}

/// What a running context builds a node-list record from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListConfig {
    /// The context's genesis operator set (`05-contexts.md` §5.16.6).
    pub operator_set: OperatorSet,
    /// The context's genesis remainder digest (§5.16.6).
    pub rest_digest: [u8; 32],
    /// The record's sequence, 1 or more.
    pub sequence: u64,
    /// The current host assignments of the operators that sign, at most one
    /// per operator, each of an operator the set lists.
    pub assignments: Vec<HostAssignment>,
    /// The list's entry URLs, in strictly ascending byte order.
    pub urls: Vec<NodeUrl>,
}

/// The fields both record types share, with the `genesis_hash` the
/// commitment recomputes and the `node_list_digest` they sign.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fields {
    operator_set: OperatorSet,
    rest_digest: [u8; 32],
    genesis_hash: [u8; 32],
    sequence: u64,
    assignments: Vec<HostAssignment>,
    urls: Vec<NodeUrl>,
    digest: [u8; 32],
}

impl Fields {
    fn new(
        operator_set: &OperatorSet,
        rest_digest: [u8; 32],
        genesis_hash: [u8; 32],
        sequence: u64,
        assignments: Vec<HostAssignment>,
        urls: Vec<NodeUrl>,
    ) -> Self {
        let digest = node_list_digest(&genesis_hash, sequence, &assignments, &urls);
        Self {
            operator_set: *operator_set,
            rest_digest,
            genesis_hash,
            sequence,
            assignments,
            urls,
            digest,
        }
    }

    /// The frame: `0x06 ‖ genesis_hash ‖` the rest of the record with
    /// `sigs` as its record signatures, in the order given. Every count fits
    /// a `BE32`, because a record holds at most [`MAX_OPERATORS`](genesis::MAX_OPERATORS)
    /// assignments and signatures and its URLs fit `Max blob size`.
    fn encode_frame(&self, sigs: &[[u8; RECORD_SIG_LEN]]) -> Vec<u8> {
        let mut value = self.operator_set.encode();
        value.extend_from_slice(&self.rest_digest);
        value.extend_from_slice(&self.sequence.to_be_bytes());
        value.extend_from_slice(&count(self.assignments.len()));
        for assignment in &self.assignments {
            value.extend_from_slice(&assignment.encode());
        }
        value.extend_from_slice(&entries_preimage(&self.urls));
        value.extend_from_slice(&count(sigs.len()));
        for sig in sigs {
            value.extend_from_slice(sig);
        }
        join_frame(NODE_LIST_FRAME_VERSION, &self.genesis_hash, &value)
    }
}

/// `BE32(len)` of a count a record bounds below `u32::MAX`.
fn count(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

/// `BE32(e) ‖ e × (BE32(len(url)) ‖ url)`.
fn entries_preimage(urls: &[NodeUrl]) -> Vec<u8> {
    let mut out = count(urls.len()).to_vec();
    for url in urls {
        out.extend_from_slice(&count(url.as_str().len()));
        out.extend_from_slice(url.as_str().as_bytes());
    }
    out
}

/// `node_list_digest` of §9.6.3.
fn node_list_digest(
    genesis_hash: &[u8; 32],
    sequence: u64,
    assignments: &[HostAssignment],
    urls: &[NodeUrl],
) -> [u8; 32] {
    let entries_hash: [u8; 32] = Sha256::digest(entries_preimage(urls)).into();
    let mut hasher = Sha256::new();
    hasher.update(NODE_LIST_TAG);
    hasher.update(genesis_hash);
    hasher.update(sequence.to_be_bytes());
    hasher.update(count(assignments.len()));
    for assignment in assignments {
        hasher.update(assignment.assignment_digest(genesis_hash));
    }
    hasher.update(entries_hash);
    hasher.finalize().into()
}

/// Admits `next` after `held`: its operator is one `operator_set` lists,
/// and no held assignment names it.
fn admit_assignment(
    operator_set: &OperatorSet,
    held: &[HostAssignment],
    next: &HostAssignment,
) -> Result<(), NodeListError> {
    if !operator_set.operators().contains(&next.operator) {
        return Err(NodeListError::OperatorNotInSet);
    }
    if held
        .iter()
        .any(|assignment| assignment.operator == next.operator)
    {
        return Err(NodeListError::DuplicateAssignmentOperator);
    }
    Ok(())
}

/// Admits `next` after `held`: it sorts strictly after the last held URL.
fn admit_url(held: &[NodeUrl], next: &NodeUrl) -> Result<(), NodeListError> {
    match held.last() {
        Some(last) if last.as_str().as_bytes() >= next.as_str().as_bytes() => {
            Err(NodeListError::UrlOrder)
        }
        _ => Ok(()),
    }
}

/// The frame length of `config` with one record signature per assignment:
/// the prefix, `operator_set` (40 + 32n), `rest_digest`, `sequence`, the
/// three counts, the assignments, the URLs with their lengths, and the
/// signatures. `None` on overflow.
fn frame_len(config: &NodeListConfig) -> Option<usize> {
    let operators = config.operator_set.operators().len();
    let m = config.assignments.len();
    let fixed = 1 + 32 + 40 + 32 * operators + 32 + 8 + 4 + 4 + 4;
    let assignments = m.checked_mul(HOST_ASSIGNMENT_LEN + RECORD_SIG_LEN)?;
    config
        .urls
        .iter()
        .try_fold(fixed.checked_add(assignments)?, |len, url| {
            len.checked_add(4)?.checked_add(url.as_str().len())
        })
}

/// A node-list record a running context builds, and the record signatures
/// its operators' host keys made over its `node_list_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeListRecord {
    fields: Fields,
    record_sigs: Vec<RecordSig>,
}

impl NodeListRecord {
    /// A node-list record with no record signature yet. Its `genesis_hash`
    /// is the one `operator_set` and `rest_digest` recompute.
    ///
    /// # Errors
    ///
    /// [`NodeListError::SequenceZero`]; [`NodeListError::OperatorNotInSet`]
    /// and [`NodeListError::DuplicateAssignmentOperator`];
    /// [`NodeListError::UrlOrder`]; and [`NodeListError::TooLarge`] when
    /// the frame with one record signature per assignment would exceed
    /// `Max blob size`, computed before any byte of it is written.
    pub fn new(config: NodeListConfig) -> Result<Self, NodeListError> {
        if config.sequence == 0 {
            return Err(NodeListError::SequenceZero);
        }
        for (at, assignment) in config.assignments.iter().enumerate() {
            admit_assignment(&config.operator_set, &config.assignments[..at], assignment)?;
        }
        for (at, url) in config.urls.iter().enumerate() {
            admit_url(&config.urls[..at], url)?;
        }
        match frame_len(&config) {
            Some(len) if len <= MAX_BLOB_SIZE => {}
            len => return Err(NodeListError::TooLarge(len.unwrap_or(usize::MAX))),
        }
        let NodeListConfig {
            operator_set,
            rest_digest,
            sequence,
            assignments,
            urls,
        } = config;
        let genesis_hash = genesis::genesis_hash_from_commitment(&operator_set, &rest_digest);
        Ok(Self {
            fields: Fields::new(
                &operator_set,
                rest_digest,
                genesis_hash,
                sequence,
                assignments,
                urls,
            ),
            record_sigs: Vec::new(),
        })
    }

    /// Adds `sig` in its place in ascending byte order of operators. Each
    /// signature then has a distinct carried assignment, so a record holds
    /// at most as many signatures as assignments.
    ///
    /// # Errors
    ///
    /// [`NodeListError::SignatureForOtherRecord`] when `sig` covers another
    /// `record_digest` than [`Self::node_list_digest`];
    /// [`NodeListError::SignerNotCarried`] when no carried assignment names
    /// `sig`'s operator and host key; and
    /// [`NodeListError::DuplicateSignatureOperator`] when the record holds a
    /// signature of `sig`'s operator.
    pub fn push_signature(&mut self, sig: RecordSig) -> Result<(), NodeListError> {
        push_carried_record_sig(
            &mut self.record_sigs,
            &self.fields.digest,
            &self.fields.assignments,
            sig,
        )
        .map_err(|error| match error {
            CarriedRecordSigError::NotCarried => NodeListError::SignerNotCarried,
            CarriedRecordSigError::Push(PushRecordSigError::OtherRecord) => {
                NodeListError::SignatureForOtherRecord
            }
            CarriedRecordSigError::Push(PushRecordSigError::DuplicateOperator) => {
                NodeListError::DuplicateSignatureOperator
            }
            CarriedRecordSigError::Push(PushRecordSigError::TooMany(count)) => {
                NodeListError::TooManySignatures(count)
            }
        })
    }

    /// The context's `genesis_hash`, the frame's 32-byte field.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    /// The record's `node_list_digest`, which every record signature covers.
    #[must_use]
    pub const fn node_list_digest(&self) -> [u8; 32] {
        self.fields.digest
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn record_sigs(&self) -> &[RecordSig] {
        &self.record_sigs
    }

    /// The `0x06` frame.
    #[must_use]
    pub fn encode_frame(&self) -> Vec<u8> {
        let sigs: Vec<[u8; RECORD_SIG_LEN]> =
            self.record_sigs.iter().map(RecordSig::encode).collect();
        self.fields.encode_frame(&sigs)
    }
}

impl sealed::Sealed for NodeListRecord {}

impl SignedRecord for NodeListRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(&self.fields.assignments)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.fields.digest
    }
}

/// A node-list record read from a `0x06` frame.
///
/// Its record signatures and carried assignments still have to verify: a
/// node checks them for availability, and a reader accepts the record under
/// §9.6.3's steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedNodeListRecord {
    fields: Fields,
    record_sigs: Vec<ReceivedRecordSig>,
}

impl ReceivedNodeListRecord {
    /// Reads a `0x06` frame in §9.10.12's and §9.6.3's order: the frame
    /// prefix; `operator_set`, whose count is bounded before any allocation
    /// sized from it; `rest_digest`; the genesis commitment of the frame's
    /// field; `sequence`; `m`, bounded by the operator count before any
    /// assignment is read; the assignments; `e`, bounded by the bytes left;
    /// the URLs; `k`, bounded by [`MAX_OPERATORS`](genesis::MAX_OPERATORS) before any signature is
    /// read; the record signatures; and no byte after them.
    ///
    /// # Errors
    ///
    /// [`NodeListError::Prefix`]; [`NodeListError::OperatorSet`];
    /// [`NodeListError::Truncated`] naming the field the bytes end in;
    /// [`NodeListError::GenesisMismatch`]; [`NodeListError::SequenceZero`];
    /// [`NodeListError::TooManyAssignments`];
    /// [`NodeListError::Assignment`], [`NodeListError::OperatorNotInSet`]
    /// and [`NodeListError::DuplicateAssignmentOperator`];
    /// [`NodeListError::CountPastEnd`]; [`NodeListError::UrlNotCanonical`]
    /// and [`NodeListError::UrlOrder`];
    /// [`NodeListError::TooManySignatures`]; [`NodeListError::RecordSig`],
    /// [`NodeListError::SignatureOrder`] and
    /// [`NodeListError::DuplicateSignatureOperator`]; and
    /// [`NodeListError::TrailingBytes`].
    pub fn decode_frame(frame: &[u8]) -> Result<Self, NodeListError> {
        let (genesis_hash, value) = split_frame(frame, NODE_LIST_FRAME_VERSION)?;
        let (operator_set, consumed) = OperatorSet::decode(value)?;
        let mut reader = Reader::new(value);
        reader
            .take(consumed)
            .ok_or(NodeListError::Truncated(NodeListField::RestDigest))?;
        let rest_digest = reader
            .array()
            .ok_or(NodeListError::Truncated(NodeListField::RestDigest))?;
        check_commitment(&operator_set, &rest_digest, &genesis_hash)?;
        let sequence = reader
            .be64()
            .ok_or(NodeListError::Truncated(NodeListField::Sequence))?;
        if sequence == 0 {
            return Err(NodeListError::SequenceZero);
        }
        let assignments = read_assignments(&mut reader, &operator_set)?;
        let urls = read_urls(&mut reader)?;
        let record_sigs = read_signatures(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(NodeListError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            fields: Fields::new(
                &operator_set,
                rest_digest,
                genesis_hash,
                sequence,
                assignments,
                urls,
            ),
            record_sigs,
        })
    }

    /// The context's `genesis_hash`, the frame's 32-byte field, which the
    /// record's `operator_set` and `rest_digest` recompute.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    /// The context's genesis operator set.
    #[must_use]
    pub const fn operator_set(&self) -> &OperatorSet {
        &self.fields.operator_set
    }

    /// The context's genesis remainder digest.
    #[must_use]
    pub const fn rest_digest(&self) -> &[u8; 32] {
        &self.fields.rest_digest
    }

    /// The record's sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.fields.sequence
    }

    /// The carried host assignments, in the frame's order.
    #[must_use]
    pub fn assignments(&self) -> &[HostAssignment] {
        &self.fields.assignments
    }

    /// The list's entry URLs, in ascending byte order.
    #[must_use]
    pub fn urls(&self) -> &[NodeUrl] {
        &self.fields.urls
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn record_sigs(&self) -> &[ReceivedRecordSig] {
        &self.record_sigs
    }

    /// The record's `node_list_digest`.
    #[must_use]
    pub const fn node_list_digest(&self) -> [u8; 32] {
        self.fields.digest
    }

    /// The frame, written from the record's fields: the bytes it was read
    /// from, because the decoder accepts one encoding of each record.
    #[must_use]
    pub fn encode_frame(&self) -> Vec<u8> {
        let sigs: Vec<[u8; RECORD_SIG_LEN]> = self
            .record_sigs
            .iter()
            .map(ReceivedRecordSig::encode)
            .collect();
        self.fields.encode_frame(&sigs)
    }
}

impl sealed::Sealed for ReceivedNodeListRecord {}

impl SignedRecord for ReceivedNodeListRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::Carried(&self.fields.assignments)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.fields.digest
    }
}

/// `BE32(m) ‖ m × assignment`, with `m` bounded by the operator count before
/// any assignment byte is read.
fn read_assignments(
    reader: &mut Reader<'_>,
    operator_set: &OperatorSet,
) -> Result<Vec<HostAssignment>, NodeListError> {
    let m = reader
        .be32()
        .ok_or(NodeListError::Truncated(NodeListField::AssignmentCount))?;
    let n = count_of(operator_set.operators().len());
    if m > n {
        return Err(NodeListError::TooManyAssignments { m, n });
    }
    let mut assignments: Vec<HostAssignment> = Vec::new();
    for _ in 0..m {
        let bytes = reader
            .take(HOST_ASSIGNMENT_LEN)
            .ok_or(NodeListError::Truncated(NodeListField::Assignment))?;
        let assignment = HostAssignment::decode(bytes).map_err(NodeListError::Assignment)?;
        admit_assignment(operator_set, &assignments, &assignment)?;
        assignments.push(assignment);
    }
    Ok(assignments)
}

/// `BE32(e) ‖ e × (BE32(len) ‖ url)`, with `e` bounded by the bytes left
/// before any URL is read; each URL is UTF-8 written in its §9.18.2
/// canonical form and sorts strictly after the one before it.
fn read_urls(reader: &mut Reader<'_>) -> Result<Vec<NodeUrl>, NodeListError> {
    let e = reader
        .be32()
        .ok_or(NodeListError::Truncated(NodeListField::UrlCount))?;
    if u64::from(e).saturating_mul(4) > u64::try_from(reader.remaining()).unwrap_or(u64::MAX) {
        return Err(NodeListError::CountPastEnd(e));
    }
    let mut urls: Vec<NodeUrl> = Vec::new();
    for _ in 0..e {
        let len = reader
            .be32()
            .ok_or(NodeListError::Truncated(NodeListField::UrlLength))?;
        let bytes = usize::try_from(len)
            .ok()
            .and_then(|len| reader.take(len))
            .ok_or(NodeListError::Truncated(NodeListField::Url))?;
        let text = std::str::from_utf8(bytes).map_err(|_| NodeListError::UrlNotCanonical)?;
        let url = NodeUrl::new(text).map_err(|_| NodeListError::UrlNotCanonical)?;
        if url.as_str() != text {
            return Err(NodeListError::UrlNotCanonical);
        }
        admit_url(&urls, &url)?;
        urls.push(url);
    }
    Ok(urls)
}

/// `BE32(k) ‖ k × record_sig`, read by the one reader every record that
/// carries such a list calls.
fn read_signatures(reader: &mut Reader<'_>) -> Result<Vec<ReceivedRecordSig>, NodeListError> {
    read_record_sigs(reader).map_err(|e| match e {
        RecordSigListError::TruncatedCount => {
            NodeListError::Truncated(NodeListField::SignatureCount)
        }
        RecordSigListError::TooMany(k) => NodeListError::TooManySignatures(k),
        RecordSigListError::TruncatedSignature => {
            NodeListError::Truncated(NodeListField::RecordSignature)
        }
        RecordSigListError::RecordSig(e) => NodeListError::RecordSig(e),
        RecordSigListError::Order => NodeListError::SignatureOrder,
        RecordSigListError::DuplicateOperator => NodeListError::DuplicateSignatureOperator,
    })
}

/// An operator count, at most [`MAX_OPERATORS`](genesis::MAX_OPERATORS), as a `u32`.
fn count_of(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
