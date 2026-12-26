//! A running context's answers to a submission: the receipt and the
//! refusal, and the bodies of the link frames that carry them.
//!
//! Source: `05-contexts.md` §5.16.5 "Receipt and refusal" and §5.16.7
//! "Context link" (frames 0x02 and 0x03):
//!
//! ```text
//! receipt_digest = SHA-256("SCP-CONTEXT-RECEIPT-V2:" ‖ genesis_hash ‖ BE64(position) ‖ submission_hash)
//! refusal_digest = SHA-256("SCP-CONTEXT-REFUSAL-V2:" ‖ genesis_hash ‖ submission_hash
//!                          ‖ BE64(head_position) ‖ head_entry_digest ‖ BE16(reason) ‖ BE32(len(detail)) ‖ detail)
//! receipt body   = BE64(position) ‖ submission_hash ‖ BE32(k) ‖ k × record_sig
//! refusal body   = submission_hash ‖ BE64(head_position) ‖ head_entry_digest ‖ BE16(reason)
//!                  ‖ BE32(len(detail)) ‖ detail ‖ BE32(k) ‖ k × record_sig
//! ```
//!
//! A body carries no `genesis_hash`: a link runs in one context, so a
//! decoder takes the link's. `detail` is empty except under reason 8,
//! where it may be `BE64(request_seq)`. A receipt is signed under the
//! assignments in force at its `position`, and a refusal under those in
//! force at the `head_position` it binds (§5.16.5 "Record signature").
//! [`Receipt`] and [`Refusal`] are what a running context builds and
//! signs; [`ReceivedReceipt`] and [`ReceivedRefusal`] are what a member
//! client decodes and checks under acceptance.

use sha2::{Digest, Sha256};

use super::chain::{
    ChainEntry, RECORD_SIG_LEN, ReceivedRecordSig, RecordSig, RecordSigError, RecordSigListError,
    SignedRecord, SignerRule, read_record_sigs, sealed, write_record_sigs,
};
use super::genesis::MAX_OPERATORS;
use super::refusal_reason::{RefusalReason, UnknownRefusalReason};
use crate::bytes::Reader;

/// The domain separator of `receipt_digest`.
pub const RECEIPT_TAG: &[u8; 23] = b"SCP-CONTEXT-RECEIPT-V2:";
/// The domain separator of `refusal_digest`.
pub const REFUSAL_TAG: &[u8; 23] = b"SCP-CONTEXT-REFUSAL-V2:";

/// The length of a reason-8 `detail`, `BE64(request_seq)`.
const REQUEST_SEQ_LEN: u32 = 8;

/// `receipt_digest` of §5.16.5.
#[must_use]
pub(crate) fn receipt_digest(
    genesis_hash: &[u8; 32],
    position: u64,
    submission_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RECEIPT_TAG);
    hasher.update(genesis_hash);
    hasher.update(position.to_be_bytes());
    hasher.update(submission_hash);
    hasher.finalize().into()
}

/// `refusal_digest` of §5.16.5.
#[must_use]
pub(crate) fn refusal_digest(fields: &RefusalFields) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(REFUSAL_TAG);
    hasher.update(fields.genesis_hash);
    hasher.update(fields.submission_hash);
    hasher.update(fields.head_position.to_be_bytes());
    hasher.update(fields.head_entry_digest);
    hasher.update(fields.reason.code().to_be_bytes());
    hasher.update(fields.detail.encode());
    hasher.finalize().into()
}

/// A refusal's `detail` (§5.16.5 "Receipt and refusal").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalDetail {
    /// No bytes: `BE32(0)`.
    Empty,
    /// `BE32(8) ‖ BE64(request_seq)`: in a reason-8 refusal of a re-seat for
    /// an identity whose chain records a re-seat for its latest
    /// `RootRecovery`, the `request_seq` that identity's recorded `reseat`
    /// holds.
    RequestSeq(u64),
}

impl RefusalDetail {
    /// `BE32(len(detail)) ‖ detail`.
    fn encode(self) -> Vec<u8> {
        match self {
            Self::Empty => 0u32.to_be_bytes().to_vec(),
            Self::RequestSeq(seq) => {
                let mut out = REQUEST_SEQ_LEN.to_be_bytes().to_vec();
                out.extend_from_slice(&seq.to_be_bytes());
                out
            }
        }
    }
}

/// Every field `receipt_digest` covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReceiptFields {
    /// The context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The position of the entry the running context appended.
    pub position: u64,
    /// That entry's `item_hash`: the submission's `submission_hash`, a
    /// resubmission's inner one, or a re-seat Commit's `item_hash`.
    pub submission_hash: [u8; 32],
}

/// Every field `refusal_digest` covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RefusalFields {
    /// The context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The refused submission's own `submission_hash`; for a resubmission,
    /// the resubmission's.
    pub submission_hash: [u8; 32],
    /// The position of the chain head at refusal.
    pub head_position: u64,
    /// The `entry_digest` of that head.
    pub head_entry_digest: [u8; 32],
    /// The refusal reason.
    pub reason: RefusalReason,
    /// The detail, empty except under reason 8.
    pub detail: RefusalDetail,
}

impl RefusalFields {
    /// Refuses a `detail` outside reason 8.
    const fn check(&self) -> Result<(), AnswerError> {
        match (self.detail, self.reason) {
            (RefusalDetail::RequestSeq(_), reason)
                if !matches!(reason, RefusalReason::ReseatRule) =>
            {
                Err(AnswerError::DetailOutsideReason8)
            }
            _ => Ok(()),
        }
    }
}

/// The field of a receipt or refusal body that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnswerField {
    /// A receipt's `BE64(position)`.
    Position,
    /// `submission_hash`.
    SubmissionHash,
    /// A refusal's `BE64(head_position)`.
    HeadPosition,
    /// A refusal's `head_entry_digest`.
    HeadEntryDigest,
    /// A refusal's `BE16(reason)`.
    Reason,
    /// A refusal's `BE32(len(detail))`.
    DetailLength,
    /// A refusal's `detail`.
    Detail,
    /// `BE32(k)`.
    SignatureCount,
    /// A `record_sig`.
    RecordSignature,
}

/// Why bytes are not a receipt or refusal body, or why an answer cannot be
/// built or take a record signature.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnswerError {
    /// The body ends inside this field.
    #[error("answer body ends inside {0:?}")]
    Truncated(AnswerField),
    /// This many bytes follow the last record signature.
    #[error("{0} bytes follow the last record signature")]
    TrailingBytes(usize),
    /// The answer carries more than [`MAX_OPERATORS`] record signatures.
    #[error("{0} record signatures exceed MAX_OPERATORS")]
    TooManySignatures(u32),
    /// A record signature's operator sorts before the one ahead of it.
    #[error("record signatures out of ascending operator order")]
    SignatureOrder,
    /// Two record signatures name one operator.
    #[error("two record signatures name one operator")]
    DuplicateOperator,
    /// A record signature's `host_key` is no P-256 point.
    #[error("record signature: {0}")]
    RecordSig(RecordSigError),
    /// `BE16(reason)` names no code of the §5.16.5 table.
    #[error("{0}")]
    UnknownReason(UnknownRefusalReason),
    /// `len(detail)` is neither 0 nor, under reason 8, 8.
    #[error("a detail of {0} bytes")]
    DetailLength(u32),
    /// A `detail` under another reason than 8.
    #[error("a detail outside reason 8")]
    DetailOutsideReason8,
    /// A record signature covers another record than this answer.
    #[error("the record signature covers another record")]
    SignatureForOtherRecord,
    /// The entry at position 0 holds the genesis record, which no
    /// submission's receipt names.
    #[error("the genesis entry has no receipt")]
    GenesisEntry,
}

/// Maps a record-signature list error into the answer's own.
const fn list_error(e: RecordSigListError) -> AnswerError {
    match e {
        RecordSigListError::TruncatedCount => AnswerError::Truncated(AnswerField::SignatureCount),
        RecordSigListError::TooMany(k) => AnswerError::TooManySignatures(k),
        RecordSigListError::TruncatedSignature => {
            AnswerError::Truncated(AnswerField::RecordSignature)
        }
        RecordSigListError::RecordSig(e) => AnswerError::RecordSig(e),
        RecordSigListError::Order => AnswerError::SignatureOrder,
        RecordSigListError::DuplicateOperator => AnswerError::DuplicateOperator,
    }
}

/// Adds `sig` over `digest` in its place in ascending byte order of
/// operators.
fn push_sorted(
    signatures: &mut Vec<RecordSig>,
    digest: &[u8; 32],
    sig: RecordSig,
) -> Result<(), AnswerError> {
    if sig.record_digest() != digest {
        return Err(AnswerError::SignatureForOtherRecord);
    }
    let Err(at) = signatures
        .binary_search_by(|held| held.operator().as_bytes().cmp(sig.operator().as_bytes()))
    else {
        return Err(AnswerError::DuplicateOperator);
    };
    if signatures.len() >= MAX_OPERATORS {
        return Err(AnswerError::TooManySignatures(
            u32::try_from(signatures.len() + 1).unwrap_or(u32::MAX),
        ));
    }
    signatures.insert(at, sig);
    Ok(())
}

/// Refuses bytes left after the last record signature.
const fn finish(reader: &Reader<'_>) -> Result<(), AnswerError> {
    match reader.remaining() {
        0 => Ok(()),
        n => Err(AnswerError::TrailingBytes(n)),
    }
}

impl ReceiptFields {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.position.to_be_bytes());
        out.extend_from_slice(&self.submission_hash);
    }

    fn read(genesis_hash: [u8; 32], reader: &mut Reader<'_>) -> Result<Self, AnswerError> {
        Ok(Self {
            genesis_hash,
            position: reader
                .be64()
                .ok_or(AnswerError::Truncated(AnswerField::Position))?,
            submission_hash: reader
                .array()
                .ok_or(AnswerError::Truncated(AnswerField::SubmissionHash))?,
        })
    }

    fn digest(&self) -> [u8; 32] {
        receipt_digest(&self.genesis_hash, self.position, &self.submission_hash)
    }

    fn encode_body(&self, sigs: impl ExactSizeIterator<Item = [u8; RECORD_SIG_LEN]>) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 32 + 4 + sigs.len() * RECORD_SIG_LEN);
        self.write(&mut out);
        write_record_sigs(&mut out, sigs);
        out
    }
}

impl RefusalFields {
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.submission_hash);
        out.extend_from_slice(&self.head_position.to_be_bytes());
        out.extend_from_slice(&self.head_entry_digest);
        out.extend_from_slice(&self.reason.code().to_be_bytes());
        out.extend_from_slice(&self.detail.encode());
    }

    /// Reads the fields before `BE32(k)`. `len(detail)` is checked against
    /// the reason before any `detail` byte is read.
    fn read(genesis_hash: [u8; 32], reader: &mut Reader<'_>) -> Result<Self, AnswerError> {
        let submission_hash = reader
            .array()
            .ok_or(AnswerError::Truncated(AnswerField::SubmissionHash))?;
        let head_position = reader
            .be64()
            .ok_or(AnswerError::Truncated(AnswerField::HeadPosition))?;
        let head_entry_digest = reader
            .array()
            .ok_or(AnswerError::Truncated(AnswerField::HeadEntryDigest))?;
        let code = reader
            .array::<2>()
            .map(u16::from_be_bytes)
            .ok_or(AnswerError::Truncated(AnswerField::Reason))?;
        let reason = RefusalReason::try_from(code).map_err(AnswerError::UnknownReason)?;
        let len = reader
            .be32()
            .ok_or(AnswerError::Truncated(AnswerField::DetailLength))?;
        let detail = match (len, reason) {
            (0, _) => RefusalDetail::Empty,
            (REQUEST_SEQ_LEN, RefusalReason::ReseatRule) => RefusalDetail::RequestSeq(
                reader
                    .be64()
                    .ok_or(AnswerError::Truncated(AnswerField::Detail))?,
            ),
            (REQUEST_SEQ_LEN, _) => return Err(AnswerError::DetailOutsideReason8),
            (len, _) => return Err(AnswerError::DetailLength(len)),
        };
        Ok(Self {
            genesis_hash,
            submission_hash,
            head_position,
            head_entry_digest,
            reason,
            detail,
        })
    }

    fn encode_body(&self, sigs: impl ExactSizeIterator<Item = [u8; RECORD_SIG_LEN]>) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 8 + 32 + 2 + 12 + 4 + sigs.len() * RECORD_SIG_LEN);
        self.write(&mut out);
        write_record_sigs(&mut out, sigs);
        out
    }
}

/// A receipt a running context builds for an entry it appended, and the
/// record signatures its operators' host keys made over its
/// `receipt_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    fields: ReceiptFields,
    signatures: Vec<RecordSig>,
}

impl Receipt {
    /// The receipt of `entry`, with no record signature yet. Its `position`
    /// and `submission_hash` are the entry's position and `item_hash`, so a
    /// resubmission's receipt names its inner `submission_hash` and a
    /// re-seat request's answer names the re-seat Commit's `item_hash`
    /// (§5.16.5 "Receipt and refusal").
    ///
    /// RCTX-021 criterion 12 has the running context build every receipt here.
    ///
    /// # Errors
    ///
    /// [`AnswerError::GenesisEntry`] for the entry at position 0.
    pub const fn for_entry(entry: &ChainEntry) -> Result<Self, AnswerError> {
        let fields = entry.fields();
        if fields.position == 0 {
            return Err(AnswerError::GenesisEntry);
        }
        Ok(Self {
            fields: ReceiptFields {
                genesis_hash: fields.genesis_hash,
                position: fields.position,
                submission_hash: fields.item_hash,
            },
            signatures: Vec::new(),
        })
    }

    /// The receipt's fields.
    #[must_use]
    pub const fn fields(&self) -> &ReceiptFields {
        &self.fields
    }

    /// The receipt's `receipt_digest`.
    #[must_use]
    pub fn receipt_digest(&self) -> [u8; 32] {
        self.fields.digest()
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signatures(&self) -> &[RecordSig] {
        &self.signatures
    }

    /// Adds `sig` in its place in ascending byte order of operators.
    ///
    /// # Errors
    ///
    /// [`AnswerError::SignatureForOtherRecord`] when `sig` covers another
    /// `record_digest` than [`Self::receipt_digest`];
    /// [`AnswerError::DuplicateOperator`] when the receipt holds a signature
    /// of `sig`'s operator; and [`AnswerError::TooManySignatures`] when it
    /// holds [`MAX_OPERATORS`].
    pub fn push_signature(&mut self, sig: RecordSig) -> Result<(), AnswerError> {
        let digest = self.receipt_digest();
        push_sorted(&mut self.signatures, &digest, sig)
    }

    /// The frame 0x02 body.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        self.fields
            .encode_body(self.signatures.iter().map(RecordSig::encode))
    }
}

impl sealed::Sealed for Receipt {}

impl SignedRecord for Receipt {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.fields.position)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.receipt_digest()
    }
}

/// A refusal a running context builds, and the record signatures its
/// operators' host keys made over its `refusal_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    fields: RefusalFields,
    signatures: Vec<RecordSig>,
}

impl Refusal {
    /// A refusal with no record signature yet.
    ///
    /// RCTX-021 criterion 12 has the running context build every refusal here.
    ///
    /// # Errors
    ///
    /// [`AnswerError::DetailOutsideReason8`] for a
    /// [`RefusalDetail::RequestSeq`] under another reason than 8.
    pub fn new(fields: RefusalFields) -> Result<Self, AnswerError> {
        fields.check()?;
        Ok(Self {
            fields,
            signatures: Vec::new(),
        })
    }

    /// The refusal's fields.
    #[must_use]
    pub const fn fields(&self) -> &RefusalFields {
        &self.fields
    }

    /// The refusal's `refusal_digest`.
    #[must_use]
    pub fn refusal_digest(&self) -> [u8; 32] {
        refusal_digest(&self.fields)
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signatures(&self) -> &[RecordSig] {
        &self.signatures
    }

    /// Adds `sig` in its place in ascending byte order of operators.
    ///
    /// # Errors
    ///
    /// As [`Receipt::push_signature`], over [`Self::refusal_digest`].
    pub fn push_signature(&mut self, sig: RecordSig) -> Result<(), AnswerError> {
        let digest = self.refusal_digest();
        push_sorted(&mut self.signatures, &digest, sig)
    }

    /// The frame 0x03 body.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        self.fields
            .encode_body(self.signatures.iter().map(RecordSig::encode))
    }
}

impl sealed::Sealed for Refusal {}

impl SignedRecord for Refusal {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.fields.head_position)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.refusal_digest()
    }
}

/// A receipt a member client read from a frame 0x02 body; its record
/// signatures still have to pass acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedReceipt {
    fields: ReceiptFields,
    signatures: Vec<ReceivedRecordSig>,
}

impl ReceivedReceipt {
    /// Reads a frame 0x02 body. `genesis_hash` is the link's context's,
    /// because the body carries none. The count of record signatures is
    /// checked against [`MAX_OPERATORS`] before any signature byte is read.
    ///
    /// RCTX-031 criterion 6 has the member client read every receipt body here.
    ///
    /// # Errors
    ///
    /// [`AnswerError::Truncated`] naming the field the body ends in;
    /// [`AnswerError::TooManySignatures`]; [`AnswerError::RecordSig`],
    /// [`AnswerError::SignatureOrder`] and [`AnswerError::DuplicateOperator`];
    /// and [`AnswerError::TrailingBytes`].
    pub fn decode_body(genesis_hash: [u8; 32], body: &[u8]) -> Result<Self, AnswerError> {
        let mut reader = Reader::new(body);
        let fields = ReceiptFields::read(genesis_hash, &mut reader)?;
        let signatures = read_record_sigs(&mut reader).map_err(list_error)?;
        finish(&reader)?;
        Ok(Self { fields, signatures })
    }

    /// The receipt's fields.
    #[must_use]
    pub const fn fields(&self) -> &ReceiptFields {
        &self.fields
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signatures(&self) -> &[ReceivedRecordSig] {
        &self.signatures
    }

    /// The receipt's `receipt_digest`.
    #[must_use]
    pub fn receipt_digest(&self) -> [u8; 32] {
        self.fields.digest()
    }

    /// The body, written from the fields and record signatures: the bytes
    /// it was read from, because the decoder accepts one encoding of each.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        self.fields
            .encode_body(self.signatures.iter().map(ReceivedRecordSig::encode))
    }
}

impl sealed::Sealed for ReceivedReceipt {}

impl SignedRecord for ReceivedReceipt {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.fields.position)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.receipt_digest()
    }
}

/// A refusal a member client read from a frame 0x03 body; its record
/// signatures still have to pass acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedRefusal {
    fields: RefusalFields,
    signatures: Vec<ReceivedRecordSig>,
}

impl ReceivedRefusal {
    /// Reads a frame 0x03 body. `genesis_hash` is the link's context's.
    /// `len(detail)` is checked against the reason before any `detail`
    /// byte is read, and the count of record signatures against
    /// [`MAX_OPERATORS`] before any signature byte.
    ///
    /// RCTX-031 criterion 6 has the member client read every refusal body here.
    ///
    /// # Errors
    ///
    /// [`AnswerError::Truncated`] naming the field the body ends in;
    /// [`AnswerError::UnknownReason`]; [`AnswerError::DetailOutsideReason8`]
    /// and [`AnswerError::DetailLength`]; every record-signature error of
    /// [`ReceivedReceipt::decode_body`]; and [`AnswerError::TrailingBytes`].
    pub fn decode_body(genesis_hash: [u8; 32], body: &[u8]) -> Result<Self, AnswerError> {
        let mut reader = Reader::new(body);
        let fields = RefusalFields::read(genesis_hash, &mut reader)?;
        let signatures = read_record_sigs(&mut reader).map_err(list_error)?;
        finish(&reader)?;
        Ok(Self { fields, signatures })
    }

    /// The refusal's fields.
    #[must_use]
    pub const fn fields(&self) -> &RefusalFields {
        &self.fields
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signatures(&self) -> &[ReceivedRecordSig] {
        &self.signatures
    }

    /// The refusal's `refusal_digest`.
    #[must_use]
    pub fn refusal_digest(&self) -> [u8; 32] {
        refusal_digest(&self.fields)
    }

    /// The body, written from the fields and record signatures: the bytes
    /// it was read from.
    #[must_use]
    pub fn encode_body(&self) -> Vec<u8> {
        self.fields
            .encode_body(self.signatures.iter().map(ReceivedRecordSig::encode))
    }
}

impl sealed::Sealed for ReceivedRefusal {}

impl SignedRecord for ReceivedRefusal {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.fields.head_position)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.refusal_digest()
    }
}

#[cfg(test)]
mod tests;
