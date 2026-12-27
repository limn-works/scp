//! The baseline a running context hands a joiner (`05-contexts.md` §5.16.6
//! "Join bundle").
//!
//! It is the context's state at the position `p_add` where the joiner was
//! added, its digest, and the signed form, frame 0x06 and §5.12.3.1's
//! `baseline`.
//!
//! ```text
//! baseline_body   = BE64(p_add) ‖ entry_digest(p_add) ‖ BE32(9) ‖ 9 × (BE32(len(f)) ‖ f)
//! baseline_digest = SHA-256("SCP-CONTEXT-BASELINE-V2:" ‖ genesis_hash ‖ BE64(p_add) ‖ entry_digest(p_add)
//!                           ‖ BE32(9) ‖ 9 × SHA-256(f))
//! signed baseline = baseline_body ‖ BE32(k) ‖ k × record_sig
//! ```
//!
//! The nine fields, in order: `genesis_record`, `governance_state`,
//! `governance_policy`, `capability_ceiling`, `economic_policy`,
//! `key_positions`, `open_proposals`, `host_assignments` and
//! `operator_set`.
//!
//! The reader parses three fields: `governance_state` through
//! [`GovernanceStateValue::decode`], `host_assignments` as an
//! [`AssignmentList`], and `operator_set` as an [`OperatorSet`]. It keeps
//! the other six as bytes: `genesis_record` needs the context's parameters
//! to parse, and the joiner compares fields 2 to 6 with the values it
//! computes itself (RCTX-035). A field's `BE32(len(f))` passes
//! `MAX_ITEM_BYTES` before any byte of the field is read, and a body whose
//! kind-0x11 item would exceed `MAX_ITEM_BYTES` is refused. No error
//! carries bytes from the input.
//!
//! This module builds no verified type: a [`ReceivedBaselineFrame`]'s
//! record signatures still pass acceptance (§5.16.6 check 6, RCTX-035).

use std::borrow::Cow;

use sha2::{Digest, Sha256};

use super::chain::{
    CarriedRecordSigError, PushRecordSigError, ReceivedRecordSig, RecordSig, RecordSigError,
    RecordSigListError, SignedRecord, SignerRule, push_carried_record_sig, read_record_sigs,
    sealed, write_record_sigs,
};
use super::genesis::{GenesisError, OperatorSet};
use super::governance::state::{GovernanceStateValue, GovernanceStateValueError};
use super::host_assignment::{AssignmentList, AssignmentListError};
use super::submission::check_item_len;
use crate::bytes::Reader;

#[cfg(test)]
pub mod tests;
#[cfg(test)]
mod vector_tests;

/// The domain separator of `baseline_digest`.
pub const BASELINE_TAG: &[u8; 24] = b"SCP-CONTEXT-BASELINE-V2:";

/// The number of fields in a baseline body, written `BE32(9)`.
pub const BASELINE_FIELD_COUNT: u32 = 9;

/// The bytes of a body before its fields: `BE64(p_add)`,
/// `entry_digest(p_add)` and `BE32(9)`.
const BODY_HEADER_LEN: usize = 8 + 32 + 4;

/// A baseline's nine fields, in §5.16.6 order.
///
/// `governance_state` is the value `GovernanceState::governance_state_value`
/// returns, so a byte string that is not a §5.13.3 value has no field:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::{AssignmentList, BaselineFields};
/// use scp_protocol::context::genesis::OperatorSet;
/// fn fields(raw: Vec<u8>, host_assignments: AssignmentList, operator_set: OperatorSet) -> BaselineFields {
///     BaselineFields {
///         genesis_record: Vec::new(),
///         governance_state: raw,
///         governance_policy: Vec::new(),
///         capability_ceiling: Vec::new(),
///         economic_policy: Vec::new(),
///         key_positions: Vec::new(),
///         open_proposals: Vec::new(),
///         host_assignments,
///         operator_set,
///     }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::{AssignmentList, BaselineFields};
/// use scp_protocol::context::genesis::OperatorSet;
/// use scp_protocol::context::governance::state::GovernanceStateValue;
/// fn fields(
///     governance_state: GovernanceStateValue,
///     host_assignments: AssignmentList,
///     operator_set: OperatorSet,
/// ) -> BaselineFields {
///     BaselineFields {
///         genesis_record: Vec::new(),
///         governance_state,
///         governance_policy: Vec::new(),
///         capability_ceiling: Vec::new(),
///         economic_policy: Vec::new(),
///         key_positions: Vec::new(),
///         open_proposals: Vec::new(),
///         host_assignments,
///         operator_set,
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineFields {
    /// The genesis record's bytes.
    pub genesis_record: Vec<u8>,
    /// The §5.13.3 governance state value.
    pub governance_state: GovernanceStateValue,
    /// The governance policy, in its RFC 8785 form.
    pub governance_policy: Vec<u8>,
    /// The capability ceiling, in its RFC 8785 form.
    pub capability_ceiling: Vec<u8>,
    /// The economic policy, in its RFC 8785 form.
    pub economic_policy: Vec<u8>,
    /// The key positions, in their RFC 8785 form.
    pub key_positions: Vec<u8>,
    /// The open proposals, in their RFC 8785 form.
    pub open_proposals: Vec<u8>,
    /// One assignment per operator of `operator_set`, ascending by operator.
    pub host_assignments: AssignmentList,
    /// The operator set in force at `p_add`.
    pub operator_set: OperatorSet,
}

impl BaselineFields {
    /// `SHA-256(f)` of each field, in §5.16.6 order.
    #[must_use]
    pub fn field_hashes(&self) -> [[u8; 32]; 9] {
        self.bytes().map(|field| Sha256::digest(&field).into())
    }

    /// Each field's bytes `f`, in §5.16.6 order.
    fn bytes(&self) -> [Cow<'_, [u8]>; 9] {
        [
            Cow::Borrowed(&self.genesis_record),
            Cow::Borrowed(self.governance_state.as_bytes()),
            Cow::Borrowed(&self.governance_policy),
            Cow::Borrowed(&self.capability_ceiling),
            Cow::Borrowed(&self.economic_policy),
            Cow::Borrowed(&self.key_positions),
            Cow::Borrowed(&self.open_proposals),
            Cow::Owned(self.host_assignments.encode()),
            Cow::Owned(self.operator_set.encode()),
        ]
    }
}

/// What [`BaselineBody::new`] takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineBodyConfig {
    /// The position where the joiner was added.
    pub p_add: u64,
    /// The `entry_digest` of the entry at `p_add`.
    pub entry_digest: [u8; 32],
    /// The nine fields.
    pub fields: BaselineFields,
}

/// A `baseline_body` whose fields passed the shared check: its
/// `host_assignments` name `operator_set`'s operators, in order, and its
/// kind-0x11 item is no longer than `MAX_ITEM_BYTES`.
///
/// Only [`Self::new`] and the readers build one, and each runs the same
/// check, so its fields are private:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::{BaselineBody, BaselineFields};
/// fn body(fields: BaselineFields) -> BaselineBody {
///     BaselineBody { p_add: 1, entry_digest: [0; 32], fields }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::{BaselineBody, BaselineBodyConfig, BaselineError, BaselineFields};
/// fn body(fields: BaselineFields) -> Result<BaselineBody, BaselineError> {
///     BaselineBody::new(BaselineBodyConfig { p_add: 1, entry_digest: [0; 32], fields })
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineBody {
    p_add: u64,
    entry_digest: [u8; 32],
    fields: BaselineFields,
}

impl BaselineBody {
    /// A body of `config`'s fields.
    ///
    /// # Errors
    ///
    /// [`BaselineError::AssignmentsNotOperatorSet`] when `host_assignments`
    /// does not name exactly `operator_set`'s operators, and
    /// [`BaselineError::TooLong`] when the body's kind-0x11 item would
    /// exceed `MAX_ITEM_BYTES`.
    pub fn new(config: BaselineBodyConfig) -> Result<Self, BaselineError> {
        let body = Self {
            p_add: config.p_add,
            entry_digest: config.entry_digest,
            fields: config.fields,
        };
        body.check_fields()?;
        Ok(body)
    }

    /// Reads a `baseline_body` from `reader`, leaving any bytes after it.
    /// The kind-0x11 record reader and the signed-baseline reader share it.
    ///
    /// # Errors
    ///
    /// [`BaselineError::Truncated`]; [`BaselineError::FieldCount`] for a
    /// count other than 9; [`BaselineError::FieldTooLong`] for a field
    /// length past `MAX_ITEM_BYTES`, before any byte of the field is read;
    /// [`BaselineError::GovernanceState`], [`BaselineError::HostAssignments`]
    /// or [`BaselineError::OperatorSet`] for a field that does not parse;
    /// and the errors of [`Self::new`].
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, BaselineError> {
        let p_add = reader
            .be64()
            .ok_or(BaselineError::Truncated(BaselineField::PAdd))?;
        let entry_digest = reader
            .array()
            .ok_or(BaselineError::Truncated(BaselineField::EntryDigest))?;
        let count = reader
            .be32()
            .ok_or(BaselineError::Truncated(BaselineField::FieldCount))?;
        if count != BASELINE_FIELD_COUNT {
            return Err(BaselineError::FieldCount(count));
        }
        // The 0x04 item so far: the record-type byte and the header, then
        // each field as its length is read, so a body past the bound is
        // refused before the field that crosses it is copied or parsed.
        let mut item_len = 1 + BODY_HEADER_LEN;
        let genesis_record =
            read_field(reader, &mut item_len, BaselineField::GenesisRecord)?.to_vec();
        let governance_state = GovernanceStateValue::decode(read_field(
            reader,
            &mut item_len,
            BaselineField::GovernanceState,
        )?)
        .map_err(BaselineError::GovernanceState)?;
        let governance_policy =
            read_field(reader, &mut item_len, BaselineField::GovernancePolicy)?.to_vec();
        let capability_ceiling =
            read_field(reader, &mut item_len, BaselineField::CapabilityCeiling)?.to_vec();
        let economic_policy =
            read_field(reader, &mut item_len, BaselineField::EconomicPolicy)?.to_vec();
        let key_positions =
            read_field(reader, &mut item_len, BaselineField::KeyPositions)?.to_vec();
        let open_proposals =
            read_field(reader, &mut item_len, BaselineField::OpenProposals)?.to_vec();
        let host_assignments = AssignmentList::decode_exact(read_field(
            reader,
            &mut item_len,
            BaselineField::HostAssignments,
        )?)
        .map_err(BaselineError::HostAssignments)?;
        let operator_set = OperatorSet::decode_exact(read_field(
            reader,
            &mut item_len,
            BaselineField::OperatorSet,
        )?)
        .map_err(BaselineError::OperatorSet)?;
        Self::new(BaselineBodyConfig {
            p_add,
            entry_digest,
            fields: BaselineFields {
                genesis_record,
                governance_state,
                governance_policy,
                capability_ceiling,
                economic_policy,
                key_positions,
                open_proposals,
                host_assignments,
                operator_set,
            },
        })
    }

    /// Reads exactly one `baseline_body` from `bytes`.
    ///
    /// # Errors
    ///
    /// The errors the body reader returns: [`BaselineError::Truncated`],
    /// [`BaselineError::FieldCount`], [`BaselineError::FieldTooLong`],
    /// [`BaselineError::GovernanceState`], [`BaselineError::HostAssignments`],
    /// [`BaselineError::OperatorSet`] and the errors of [`Self::new`]; and
    /// [`BaselineError::TrailingBytes`] for any byte after the body.
    pub fn decode(bytes: &[u8]) -> Result<Self, BaselineError> {
        let mut reader = Reader::new(bytes);
        let body = Self::read(&mut reader)?;
        finish(&reader)?;
        Ok(body)
    }

    /// The position where the joiner was added.
    #[must_use]
    pub const fn p_add(&self) -> u64 {
        self.p_add
    }

    /// The `entry_digest` of the entry at `p_add`.
    #[must_use]
    pub const fn entry_digest(&self) -> &[u8; 32] {
        &self.entry_digest
    }

    /// The nine fields.
    #[must_use]
    pub const fn fields(&self) -> &BaselineFields {
        &self.fields
    }

    /// The length of `baseline_body`.
    pub(crate) fn encoded_len(&self) -> usize {
        self.fields
            .bytes()
            .iter()
            .fold(BODY_HEADER_LEN, |len, field| {
                len.saturating_add(4).saturating_add(field.len())
            })
    }

    /// Appends `baseline_body`. Every field is shorter than the body, which
    /// [`Self::check_fields`] bounds by `MAX_ITEM_BYTES`, so each length
    /// fits a `BE32`.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.p_add.to_be_bytes());
        out.extend_from_slice(&self.entry_digest);
        out.extend_from_slice(&BASELINE_FIELD_COUNT.to_be_bytes());
        for field in self.fields.bytes() {
            out.extend_from_slice(&u32::try_from(field.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(&field);
        }
    }

    /// The `baseline_body` bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.write(&mut out);
        out
    }

    /// `SHA-256(f)` of each field, in order: what the hash form `bh`
    /// (`09-security-model.md` §9.9.3) carries in place of the fields.
    #[must_use]
    pub fn field_hashes(&self) -> [[u8; 32]; 9] {
        self.fields.field_hashes()
    }

    /// `baseline_digest` in the context `genesis_hash`.
    #[must_use]
    pub fn baseline_digest(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        baseline_digest(
            genesis_hash,
            self.p_add,
            &self.entry_digest,
            &self.field_hashes(),
        )
    }

    /// The check [`Self::new`] and [`Self::read`] share: `host_assignments`
    /// holds exactly one assignment per operator of `operator_set`
    /// (§5.16.6 check 6), and since both lists ascend, their operator
    /// sequences are equal; and the 0x04 item, one byte and the body, is no
    /// longer than `MAX_ITEM_BYTES` (`09-security-model.md` §9.18.11).
    fn check_fields(&self) -> Result<(), BaselineError> {
        let assigned = self
            .fields
            .host_assignments
            .as_slice()
            .iter()
            .map(|assignment| &assignment.operator);
        if !assigned.eq(self.fields.operator_set.operators()) {
            return Err(BaselineError::AssignmentsNotOperatorSet);
        }
        let item_len = self.encoded_len().saturating_add(1);
        check_item_len(item_len).map_err(|_| BaselineError::TooLong(item_len))
    }
}

/// The one computation of `baseline_digest`, over the nine field hashes,
/// so a verifier holding only the hash form `bh` (`09-security-model.md`
/// §9.9.3) and a holder of the full body compute one value.
#[must_use]
pub fn baseline_digest(
    genesis_hash: &[u8; 32],
    p_add: u64,
    entry_digest: &[u8; 32],
    field_hashes: &[[u8; 32]; 9],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(BASELINE_TAG);
    hasher.update(genesis_hash);
    hasher.update(p_add.to_be_bytes());
    hasher.update(entry_digest);
    hasher.update(BASELINE_FIELD_COUNT.to_be_bytes());
    for hash in field_hashes {
        hasher.update(hash);
    }
    hasher.finalize().into()
}

/// The signed baseline a running context builds: frame 0x06 and
/// §5.12.3.1's `baseline`, the body and its operators' record signatures
/// over `baseline_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineFrame {
    genesis_hash: [u8; 32],
    body: BaselineBody,
    digest: [u8; 32],
    signatures: Vec<RecordSig>,
}

impl sealed::Sealed for BaselineFrame {}

impl SignedRecord for BaselineFrame {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.body.p_add)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.digest
    }
}

impl BaselineFrame {
    /// The signed baseline of `body` in the context `genesis_hash`, with no
    /// record signature yet.
    #[must_use]
    pub fn new(genesis_hash: [u8; 32], body: BaselineBody) -> Self {
        let digest = body.baseline_digest(&genesis_hash);
        Self {
            genesis_hash,
            body,
            digest,
            signatures: Vec::new(),
        }
    }

    /// Adds `sig` in its place in ascending byte order of operators.
    ///
    /// Only a [`RecordSig`], which a signing request produces, is taken; a
    /// signature read from bytes is not:
    ///
    /// ```compile_fail,E0308
    /// use scp_protocol::context::{BaselineFrame, ReceivedRecordSig};
    /// fn push(frame: &mut BaselineFrame, sig: ReceivedRecordSig) {
    ///     let _ = frame.push_signature(sig);
    /// }
    /// ```
    ///
    /// ```
    /// use scp_protocol::context::{BaselineError, BaselineFrame, RecordSig};
    /// fn push(frame: &mut BaselineFrame, sig: RecordSig) -> Result<(), BaselineError> {
    ///     frame.push_signature(sig)
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`BaselineError::SignatureForOtherRecord`] when `sig` covers another
    /// digest than this baseline's `baseline_digest`;
    /// [`BaselineError::SignerNotCarried`] when no assignment of the body's
    /// `host_assignments` names `sig`'s operator and host key, because a
    /// joiner verifies the signatures under those assignments (§5.16.6
    /// check 6); [`BaselineError::DuplicateOperator`] when its operator
    /// already signed; and [`BaselineError::TooManySignatures`] past
    /// `MAX_OPERATORS`.
    pub fn push_signature(&mut self, sig: RecordSig) -> Result<(), BaselineError> {
        push_carried_record_sig(
            &mut self.signatures,
            &self.digest,
            self.body.fields.host_assignments.as_slice(),
            sig,
        )
        .map_err(|error| match error {
            CarriedRecordSigError::NotCarried => BaselineError::SignerNotCarried,
            CarriedRecordSigError::Push(PushRecordSigError::OtherRecord) => {
                BaselineError::SignatureForOtherRecord
            }
            CarriedRecordSigError::Push(PushRecordSigError::DuplicateOperator) => {
                BaselineError::DuplicateOperator
            }
            CarriedRecordSigError::Push(PushRecordSigError::TooMany(count)) => {
                BaselineError::TooManySignatures(count)
            }
        })
    }

    /// The body.
    #[must_use]
    pub const fn body(&self) -> &BaselineBody {
        &self.body
    }

    /// The record signatures, ascending by operator.
    #[must_use]
    pub fn signatures(&self) -> &[RecordSig] {
        &self.signatures
    }

    /// The body's `baseline_digest`, which each record signature covers.
    #[must_use]
    pub const fn baseline_digest(&self) -> [u8; 32] {
        self.digest
    }

    /// `baseline_body ‖ BE32(k) ‖ k × record_sig`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(&self.body, self.signatures.iter().map(RecordSig::encode))
    }
}

/// A signed baseline read from bytes. Its record signatures still have to
/// pass acceptance (§5.16.6 check 6, RCTX-035).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedBaselineFrame {
    genesis_hash: [u8; 32],
    body: BaselineBody,
    digest: [u8; 32],
    signatures: Vec<ReceivedRecordSig>,
}

impl sealed::Sealed for ReceivedBaselineFrame {}

impl SignedRecord for ReceivedBaselineFrame {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.body.p_add)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.digest
    }
}

impl ReceivedBaselineFrame {
    /// Reads `baseline_body ‖ BE32(k) ‖ k × record_sig`. `genesis_hash` is
    /// the joiner's context's, because the body carries none.
    ///
    /// # Errors
    ///
    /// The errors of [`BaselineBody::decode`];
    /// [`BaselineError::Truncated`] inside `BE32(k)` or a record signature;
    /// [`BaselineError::TooManySignatures`] for `k` past `MAX_OPERATORS`,
    /// before any signature byte is read; [`BaselineError::RecordSig`];
    /// [`BaselineError::SignatureOrder`] and
    /// [`BaselineError::DuplicateOperator`]; and
    /// [`BaselineError::TrailingBytes`].
    pub fn decode(genesis_hash: [u8; 32], bytes: &[u8]) -> Result<Self, BaselineError> {
        let mut reader = Reader::new(bytes);
        let body = BaselineBody::read(&mut reader)?;
        let signatures = read_record_sigs(&mut reader).map_err(sig_list_error)?;
        finish(&reader)?;
        let digest = body.baseline_digest(&genesis_hash);
        Ok(Self {
            genesis_hash,
            body,
            digest,
            signatures,
        })
    }

    /// The body.
    #[must_use]
    pub const fn body(&self) -> &BaselineBody {
        &self.body
    }

    /// The record signatures, ascending by operator.
    #[must_use]
    pub fn signatures(&self) -> &[ReceivedRecordSig] {
        &self.signatures
    }

    /// The body's `baseline_digest`, which each record signature must
    /// cover.
    #[must_use]
    pub const fn baseline_digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The bytes it was read from.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_frame(
            &self.body,
            self.signatures.iter().map(ReceivedRecordSig::encode),
        )
    }
}

/// `baseline_body ‖ BE32(k) ‖ k × record_sig`; both frame types hold at
/// most `MAX_OPERATORS` signatures, so `k` fits a `BE32`.
fn encode_frame(
    body: &BaselineBody,
    sigs: impl ExactSizeIterator<Item = [u8; super::chain::RECORD_SIG_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        body.encoded_len()
            .saturating_add(4)
            .saturating_add(sigs.len() * super::chain::RECORD_SIG_LEN),
    );
    body.write(&mut out);
    write_record_sigs(&mut out, sigs);
    out
}

/// One field's `BE32(len(f)) ‖ f`. Before any byte of the field is read,
/// the length passes `MAX_ITEM_BYTES`, and so does `item_len`, the 0x04
/// item's length up to the end of this field, which the call advances.
fn read_field<'a>(
    reader: &mut Reader<'a>,
    item_len: &mut usize,
    field: BaselineField,
) -> Result<&'a [u8], BaselineError> {
    let len = reader.be32().ok_or(BaselineError::Truncated(field))?;
    // A length that does not fit a `usize` is past the bound too.
    let len = usize::try_from(len).unwrap_or(usize::MAX);
    check_item_len(len).map_err(|_| BaselineError::FieldTooLong { field, len })?;
    *item_len = item_len.saturating_add(4).saturating_add(len);
    check_item_len(*item_len).map_err(|_| BaselineError::TooLong(*item_len))?;
    reader.take(len).ok_or(BaselineError::Truncated(field))
}

/// Refuses bytes left after the body or the last record signature.
const fn finish(reader: &Reader<'_>) -> Result<(), BaselineError> {
    match reader.remaining() {
        0 => Ok(()),
        n => Err(BaselineError::TrailingBytes(n)),
    }
}

/// A record-signature list error as the baseline part it ended in or the
/// rule it broke.
const fn sig_list_error(error: RecordSigListError) -> BaselineError {
    match error {
        RecordSigListError::TruncatedCount => {
            BaselineError::Truncated(BaselineField::SignatureCount)
        }
        RecordSigListError::TooMany(count) => BaselineError::TooManySignatures(count),
        RecordSigListError::TruncatedSignature => {
            BaselineError::Truncated(BaselineField::RecordSignature)
        }
        RecordSigListError::RecordSig(error) => BaselineError::RecordSig(error),
        RecordSigListError::Order => BaselineError::SignatureOrder,
        RecordSigListError::DuplicateOperator => BaselineError::DuplicateOperator,
    }
}

/// The bytes of a baseline's hash form before its record signatures:
/// `BE64(p_add) ‖ entry_digest ‖ BE32(9) ‖ 9 × 32`.
pub const BASELINE_HASH_FORM_HEAD_LEN: usize = 8 + 32 + 4 + 9 * 32;

const _: () = assert!(BASELINE_HASH_FORM_HEAD_LEN == 332);

/// A baseline's hash form `bh` (`09-security-model.md` §9.9.3 step 1).
///
/// It is `BE64(p_add) ‖ entry_digest(p_add) ‖ BE32(9) ‖ 9 × SHA-256(f) ‖
/// BE32(k) ‖ k × record_sig`: the parts of `baseline_digest`'s preimage
/// after `genesis_hash`, then the baseline's record signatures.
///
/// [`Self::decode`] bounds `k` by `MAX_OPERATORS` before any signature byte
/// is read and takes the signatures in strictly ascending operator order;
/// their count against a threshold, and their verification, belong to the
/// verifier, which holds the operator set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineHashForm {
    p_add: u64,
    entry_digest: [u8; 32],
    field_hashes: [[u8; 32]; 9],
    signatures: Vec<ReceivedRecordSig>,
}

impl BaselineHashForm {
    /// Reads a hash form.
    ///
    /// # Errors
    ///
    /// [`BaselineError::Truncated`] naming the part the bytes end in;
    /// [`BaselineError::FieldCount`] when the count is not 9; the
    /// record-signature errors of [`ReceivedBaselineFrame::decode`]; and
    /// [`BaselineError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, BaselineError> {
        let mut reader = Reader::new(bytes);
        let p_add = reader
            .be64()
            .ok_or(BaselineError::Truncated(BaselineField::PAdd))?;
        let entry_digest: [u8; 32] = reader
            .array()
            .ok_or(BaselineError::Truncated(BaselineField::EntryDigest))?;
        let count = reader
            .be32()
            .ok_or(BaselineError::Truncated(BaselineField::FieldCount))?;
        if count != BASELINE_FIELD_COUNT {
            return Err(BaselineError::FieldCount(count));
        }
        let mut field_hashes = [[0u8; 32]; 9];
        for (hash, field) in field_hashes.iter_mut().zip(FIELD_ORDER) {
            *hash = reader.array().ok_or(BaselineError::Truncated(field))?;
        }
        let signatures = read_record_sigs(&mut reader).map_err(sig_list_error)?;
        finish(&reader)?;
        Ok(Self {
            p_add,
            entry_digest,
            field_hashes,
            signatures,
        })
    }

    /// The hash form of `body` with the record signatures `signatures`,
    /// which must stand in strictly ascending operator order and number at
    /// most `MAX_OPERATORS`.
    ///
    /// # Errors
    ///
    /// [`BaselineError::TooManySignatures`],
    /// [`BaselineError::SignatureOrder`] and
    /// [`BaselineError::DuplicateOperator`].
    pub fn new(
        body: &BaselineBody,
        signatures: Vec<ReceivedRecordSig>,
    ) -> Result<Self, BaselineError> {
        Self::from_parts(
            body.p_add(),
            *body.entry_digest(),
            body.field_hashes(),
            signatures,
        )
    }

    /// The hash form of its parts, under [`Self::new`]'s signature rules.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::new`].
    pub fn from_parts(
        p_add: u64,
        entry_digest: [u8; 32],
        field_hashes: [[u8; 32]; 9],
        signatures: Vec<ReceivedRecordSig>,
    ) -> Result<Self, BaselineError> {
        let form = Self {
            p_add,
            entry_digest,
            field_hashes,
            signatures,
        };
        Self::decode(&form.encode())?;
        Ok(form)
    }

    /// The hash form's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            BASELINE_HASH_FORM_HEAD_LEN + 4 + self.signatures.len() * super::chain::RECORD_SIG_LEN,
        );
        out.extend_from_slice(&self.p_add.to_be_bytes());
        out.extend_from_slice(&self.entry_digest);
        out.extend_from_slice(&BASELINE_FIELD_COUNT.to_be_bytes());
        for hash in &self.field_hashes {
            out.extend_from_slice(hash);
        }
        // At most `MAX_OPERATORS` signatures: `decode` and `from_parts`
        // bound them.
        out.extend_from_slice(
            &u32::try_from(self.signatures.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for sig in &self.signatures {
            out.extend_from_slice(&sig.encode());
        }
        out
    }

    /// `p_add`.
    #[must_use]
    pub const fn p_add(&self) -> u64 {
        self.p_add
    }

    /// `entry_digest(p_add)`.
    #[must_use]
    pub const fn entry_digest(&self) -> &[u8; 32] {
        &self.entry_digest
    }

    /// The nine field hashes, in §5.16.6 order.
    #[must_use]
    pub const fn field_hashes(&self) -> &[[u8; 32]; 9] {
        &self.field_hashes
    }

    /// The record signatures, ascending by operator.
    #[must_use]
    pub fn signatures(&self) -> &[ReceivedRecordSig] {
        &self.signatures
    }

    /// `baseline_digest` in the context `genesis_hash`.
    #[must_use]
    pub fn baseline_digest(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        baseline_digest(
            genesis_hash,
            self.p_add,
            &self.entry_digest,
            &self.field_hashes,
        )
    }

    /// The baseline this hash form commits, in the context `genesis_hash`,
    /// as the record its signatures sign: `baseline_digest`, recomputed
    /// from the hash form, under the rule of the operators in force at
    /// `p_add` (`09-security-model.md` §9.9.3 step 1).
    #[must_use]
    pub fn record(&self, genesis_hash: [u8; 32]) -> HashFormRecord {
        HashFormRecord {
            genesis_hash,
            p_add: self.p_add,
            digest: self.baseline_digest(&genesis_hash),
        }
    }
}

/// The signed record of a [`BaselineHashForm`] in one context, built by
/// [`BaselineHashForm::record`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashFormRecord {
    genesis_hash: [u8; 32],
    p_add: u64,
    digest: [u8; 32],
}

impl sealed::Sealed for HashFormRecord {}

impl SignedRecord for HashFormRecord {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.p_add)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// The nine fields, in §5.16.6 order, as the part a read ends in.
const FIELD_ORDER: [BaselineField; 9] = [
    BaselineField::GenesisRecord,
    BaselineField::GovernanceState,
    BaselineField::GovernancePolicy,
    BaselineField::CapabilityCeiling,
    BaselineField::EconomicPolicy,
    BaselineField::KeyPositions,
    BaselineField::OpenProposals,
    BaselineField::HostAssignments,
    BaselineField::OperatorSet,
];

/// The part of a baseline that ended early or whose length is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BaselineField {
    /// `BE64(p_add)`.
    PAdd,
    /// `entry_digest(p_add)`.
    EntryDigest,
    /// `BE32(9)`.
    FieldCount,
    /// Field 0, `genesis_record`.
    GenesisRecord,
    /// Field 1, `governance_state`.
    GovernanceState,
    /// Field 2, `governance_policy`.
    GovernancePolicy,
    /// Field 3, `capability_ceiling`.
    CapabilityCeiling,
    /// Field 4, `economic_policy`.
    EconomicPolicy,
    /// Field 5, `key_positions`.
    KeyPositions,
    /// Field 6, `open_proposals`.
    OpenProposals,
    /// Field 7, `host_assignments`.
    HostAssignments,
    /// Field 8, `operator_set`.
    OperatorSet,
    /// A signed baseline's `BE32(k)`.
    SignatureCount,
    /// One of a signed baseline's record signatures.
    RecordSignature,
}

/// Why bytes are not a baseline, or why a baseline is refused.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BaselineError {
    /// The body's field count is this, not 9.
    #[error("baseline lists {0} fields, not 9")]
    FieldCount(u32),
    /// The bytes end inside this part.
    #[error("baseline ends inside {0:?}")]
    Truncated(BaselineField),
    /// A field's `BE32(len(f))` is past `MAX_ITEM_BYTES`.
    #[error("baseline field {field:?} of {len} bytes exceeds MAX_ITEM_BYTES")]
    FieldTooLong {
        /// The field.
        field: BaselineField,
        /// Its stated length.
        len: usize,
    },
    /// The body's kind-0x11 item would be this many bytes, more than
    /// `MAX_ITEM_BYTES`.
    #[error("baseline item of {0} bytes exceeds MAX_ITEM_BYTES")]
    TooLong(usize),
    /// `governance_state` is not a §5.13.3 value.
    #[error("governance_state: {0}")]
    GovernanceState(GovernanceStateValueError),
    /// `host_assignments` is refused.
    #[error("host_assignments: {0}")]
    HostAssignments(AssignmentListError),
    /// `operator_set` is refused.
    #[error("operator_set: {0}")]
    OperatorSet(GenesisError),
    /// `host_assignments` does not name exactly `operator_set`'s operators.
    #[error("host_assignments do not name the operator set's operators")]
    AssignmentsNotOperatorSet,
    /// This many bytes follow the body or the last record signature.
    #[error("{0} bytes follow the baseline")]
    TrailingBytes(usize),
    /// The baseline would carry this many record signatures, more than
    /// `MAX_OPERATORS`.
    #[error("{0} record signatures exceed MAX_OPERATORS")]
    TooManySignatures(u32),
    /// A record signature's operator sorts before the one ahead of it.
    #[error("record signatures out of ascending operator order")]
    SignatureOrder,
    /// Two record signatures name one operator.
    #[error("two record signatures name one operator")]
    DuplicateOperator,
    /// A record signature does not decode.
    #[error("record signature: {0}")]
    RecordSig(RecordSigError),
    /// A record signature covers another record than this baseline.
    #[error("the record signature covers another record")]
    SignatureForOtherRecord,
    /// No assignment of the body's `host_assignments` names the record
    /// signature's operator and host key.
    #[error("no baseline host assignment names the signer and its host key")]
    SignerNotCarried,
}
