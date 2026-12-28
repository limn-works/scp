//! A running context's chain entries and the record signatures they carry.
//!
//! Source: `05-contexts.md` §5.16.5 "Chain entry" and "Record signature":
//!
//! ```text
//! item_hash     = SHA-256(submission)                                  for a member item
//!               = SHA-256(ITEM_TAG ‖ BE8(kind) ‖ item)                 for a context leaf's item
//!               = genesis_hash                                         at position 0
//! entry_digest  = SHA-256(CHAIN_TAG ‖ genesis_hash ‖ BE64(position) ‖ item_hash ‖ previous_hash)
//! chain_entry   = genesis_hash ‖ BE64(position) ‖ item_hash ‖ previous_hash ‖ BE32(k) ‖ k × record_sig
//! signer_digest = SHA-256(RECORD_SIG_TAG ‖ record_digest ‖ operator (32) ‖ host_key_id (32) ‖ key_state_head (32))
//! record_sig    = operator ‖ host_key_id ‖ key_state_head ‖ Sign(host key, signer_digest)     // 4,828 bytes
//! ```
//!
//! The host key signs the whole preimage of `signer_digest` under
//! `SCP-HOST-SIGNATURE-V1`, and its signature travels in the 4,732-byte
//! signature field (`09-security-model.md` §9.5). A verifier takes the host
//! key from its operator's key-event log, never from the record.
//!
//! `CHAIN_TAG`, `ITEM_TAG` and `RECORD_SIG_TAG` are the three domain
//! separators this module defines once.
//!
//! A chain entry carries at most [`MAX_OPERATORS`] record signatures, in
//! ascending byte order of operators, one per operator
//! (`09-security-model.md` §9.9.3, §9.18.11).

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositeError, CompositePublicKey};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::genesis::MAX_OPERATORS;
use super::host_assignment::{
    AssignmentInForce, CurrentAssignment, HostAssignment, VoidCause, void_cause,
};
use super::submission::{CheckedSubmission, ItemBytes, ItemKind, ReceiptSubject};
use crate::bytes::Reader;
use crate::crypto::anchored_key::{
    AnchoredHost, AnchoredKeyError, FreshState, current_host, host_entry_at,
};

/// The `previous_hash` of the entry at position 0: SHA-256 of the one byte
/// 0x00.
pub const ENTRY0_PREVIOUS: [u8; 32] = [
    0x6e, 0x34, 0x0b, 0x9c, 0xff, 0xb3, 0x7a, 0x98, 0x9c, 0xa5, 0x44, 0xe6, 0xbb, 0x78, 0x0a, 0x2c,
    0x78, 0x90, 0x1d, 0x3f, 0xb3, 0x37, 0x38, 0x76, 0x85, 0x11, 0xa3, 0x06, 0x17, 0xaf, 0xa0, 0x1d,
];

/// The length of one `record_sig`.
pub const RECORD_SIG_LEN: usize = 4828;

/// The bytes of a chain entry before its record signatures: `genesis_hash`,
/// `BE64(position)`, `item_hash`, `previous_hash`.
pub(crate) const CHAIN_ENTRY_HEADER_LEN: usize = 32 + 8 + 32 + 32;

const _: () = assert!(32 + 32 + 32 + SCP_SIGNATURE_BYTES == RECORD_SIG_LEN);

/// The domain separator of `entry_digest`.
const CHAIN_TAG: &[u8] = b"SCP-CONTEXT-CHAIN-V2:";
/// The domain separator of a context leaf's `item_hash`.
const ITEM_TAG: &[u8] = b"SCP-CONTEXT-ITEM-V1:";
/// The domain separator of `signer_digest`.
const RECORD_SIG_TAG: &[u8] = b"SCP-CONTEXT-RECORD-SIG-V1:";

/// The field of a chain entry that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainField {
    /// `genesis_hash`.
    GenesisHash,
    /// `BE64(position)`.
    Position,
    /// `item_hash`.
    ItemHash,
    /// `previous_hash`.
    PreviousHash,
    /// `BE32(k)`.
    SignatureCount,
    /// A `record_sig`.
    RecordSignature,
}

/// Why bytes are not a chain entry, an item has no item hash, or a record
/// signature cannot join an entry.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The bytes end inside this field.
    #[error("chain entry ends inside {0:?}")]
    Truncated(ChainField),
    /// This many bytes follow the last record signature.
    #[error("{0} bytes follow the last record signature")]
    TrailingBytes(usize),
    /// The entry carries more than [`MAX_OPERATORS`] record signatures.
    #[error("{0} record signatures exceed MAX_OPERATORS")]
    TooManySignatures(u32),
    /// A record signature's operator sorts before the one ahead of it.
    #[error("record signatures out of ascending operator order")]
    SignatureOrder,
    /// Two record signatures name one operator.
    #[error("two record signatures name one operator")]
    DuplicateOperator,
    /// A position-0 entry whose `item_hash` is not `genesis_hash` or whose
    /// `previous_hash` is not [`ENTRY0_PREVIOUS`].
    #[error("position 0 entry breaks the founding rule")]
    FoundingEntry,
    /// A re-seat request (kind 0x04) is no chain item; the re-seat Commit
    /// that seats it is.
    #[error("a re-seat request is no chain item")]
    ReseatRequestIsNoItem,
    /// A record signature's signature field does not decode.
    #[error("record signature: {0}")]
    RecordSig(RecordSigError),
    /// A record signature covers another record than this entry.
    #[error("the record signature covers another record")]
    SignatureForOtherRecord,
    /// A member item was checked for another context than this chain's.
    #[error("the member item was checked for another context")]
    ItemForOtherContext,
}

/// The item a chain entry orders.
#[derive(Debug, Clone, Copy)]
pub enum ChainItem<'a> {
    /// The genesis record, at position 0.
    Genesis,
    /// A member's or a subscriber's submission.
    Member(&'a CheckedSubmission),
    /// A context leaf's item of `kind`.
    Context {
        /// The item's kind, 0x10 or 0x11.
        kind: ItemKind,
        /// The item's bytes, no longer than `MAX_ITEM_BYTES`.
        item: ItemBytes<'a>,
    },
}

/// The `item_hash` of `item` in the context `genesis_hash`.
///
/// A resubmission's item is its inner submission, so its `item_hash` is
/// that inner `submission_hash`.
///
/// # Errors
///
/// [`ChainError::ItemForOtherContext`] for a member item whose
/// `genesis_hash` is not `genesis_hash`, and
/// [`ChainError::ReseatRequestIsNoItem`] for a re-seat request.
pub fn item_hash(genesis_hash: &[u8; 32], item: ChainItem<'_>) -> Result<[u8; 32], ChainError> {
    match item {
        ChainItem::Genesis => Ok(*genesis_hash),
        ChainItem::Member(checked) if checked.submission().genesis_hash != *genesis_hash => {
            Err(ChainError::ItemForOtherContext)
        }
        ChainItem::Member(checked) => match checked.receipt_subject() {
            ReceiptSubject::Hash(hash) => Ok(hash),
            ReceiptSubject::ReseatCommit => Err(ChainError::ReseatRequestIsNoItem),
        },
        ChainItem::Context { kind, item } => {
            let mut hasher = Sha256::new();
            hasher.update(ITEM_TAG);
            hasher.update([kind.byte()]);
            hasher.update(item.as_slice());
            Ok(hasher.finalize().into())
        }
    }
}

/// `entry_digest`, which excludes the record signatures, so adding a
/// signature changes no chain. Outside this crate a caller reads it from
/// [`ChainEntryFields::entry_digest`].
#[must_use]
pub(crate) fn entry_digest(
    genesis_hash: &[u8; 32],
    position: u64,
    item_hash: &[u8; 32],
    previous_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHAIN_TAG);
    hasher.update(genesis_hash);
    hasher.update(position.to_be_bytes());
    hasher.update(item_hash);
    hasher.update(previous_hash);
    hasher.finalize().into()
}

/// The header of a chain entry: every field `entry_digest` covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainEntryFields {
    /// The context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The entry's position.
    pub position: u64,
    /// The `item_hash` of the item at `position`.
    pub item_hash: [u8; 32],
    /// The predecessor's `entry_digest`, or [`ENTRY0_PREVIOUS`] at position 0.
    pub previous_hash: [u8; 32],
}

impl ChainEntryFields {
    /// The entry's `entry_digest`.
    #[must_use]
    pub fn entry_digest(&self) -> [u8; 32] {
        entry_digest(
            &self.genesis_hash,
            self.position,
            &self.item_hash,
            &self.previous_hash,
        )
    }

    /// Refuses a position-0 header whose item is not the genesis record or
    /// whose `previous_hash` is not SHA-256(0x00).
    fn check_founding(&self) -> Result<(), ChainError> {
        if self.position == 0
            && (self.item_hash != self.genesis_hash || self.previous_hash != ENTRY0_PREVIOUS)
        {
            return Err(ChainError::FoundingEntry);
        }
        Ok(())
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.position.to_be_bytes());
        out.extend_from_slice(&self.item_hash);
        out.extend_from_slice(&self.previous_hash);
    }
}

pub(crate) mod sealed {
    /// Seals [`super::SignedRecord`]: only this crate's record types
    /// implement it.
    pub trait Sealed {}
}

/// Which assignment each signer of a record signs under (`05-contexts.md`
/// §5.16.5 "Record signature").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerRule<'a> {
    /// A record at a chain position: each signer's assignment is the one in
    /// force there.
    InForceAt(u64),
    /// A record that carries its signers' assignments, a node-list record
    /// (`09-security-model.md` §9.6.3): each signer's assignment is its
    /// current assignment, and the record must carry it.
    Carried(&'a [HostAssignment]),
}

/// A record a running context signs with record signatures
/// (`05-contexts.md` §5.16.5 "Record signature").
///
/// It names its context, the rule that names each signer's assignment, and
/// the `record_digest` a record signature covers. A record-signature request and a verification read all three from the
/// record, so no caller hands in a digest that names another record or
/// context, or an assignment of the kind the record does not take. Chain
/// entries and node-list records implement it; each later record type
/// implements it when its story lands.
pub trait SignedRecord: sealed::Sealed {
    /// The `genesis_hash` of the record's context.
    fn genesis_hash(&self) -> &[u8; 32];
    /// The rule that names each signer's assignment.
    fn signer_rule(&self) -> SignerRule<'_>;
    /// The `record_digest` a record signature covers.
    fn record_digest(&self) -> [u8; 32];
}

/// A chain entry a running context builds: its header and the record
/// signatures its operators' host keys made over its `entry_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEntry {
    fields: ChainEntryFields,
    signatures: Vec<RecordSig>,
}

impl sealed::Sealed for ChainEntry {}

impl SignedRecord for ChainEntry {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.fields.position)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.entry_digest()
    }
}

impl ChainEntry {
    /// A chain entry with no record signature yet.
    ///
    /// # Errors
    ///
    /// [`ChainError::FoundingEntry`] for a position-0 header whose
    /// `item_hash` is not `genesis_hash` or whose `previous_hash` is not
    /// [`ENTRY0_PREVIOUS`].
    pub fn new(fields: ChainEntryFields) -> Result<Self, ChainError> {
        fields.check_founding()?;
        Ok(Self {
            fields,
            signatures: Vec::new(),
        })
    }

    /// The entry's header.
    #[must_use]
    pub const fn fields(&self) -> &ChainEntryFields {
        &self.fields
    }

    /// The entry's `entry_digest`.
    #[must_use]
    pub fn entry_digest(&self) -> [u8; 32] {
        self.fields.entry_digest()
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signatures(&self) -> &[RecordSig] {
        &self.signatures
    }

    /// Adds `sig` in its place in ascending byte order of operators. Only a
    /// [`RecordSig`] joins an entry; a [`ReceivedRecordSig`] read from bytes
    /// does not type-check:
    ///
    /// ```compile_fail,E0308
    /// use scp_protocol::context::{ChainEntry, ReceivedRecordSig};
    /// fn misuse(entry: &mut ChainEntry, received: ReceivedRecordSig) {
    ///     let _ = entry.push_signature(received);
    /// }
    /// ```
    ///
    /// ```
    /// use scp_protocol::context::{ChainEntry, RecordSig};
    /// fn intended(entry: &mut ChainEntry, sig: RecordSig) {
    ///     let _ = entry.push_signature(sig);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`ChainError::SignatureForOtherRecord`] when `sig` covers another
    /// `record_digest` than this entry's `entry_digest`;
    /// [`ChainError::DuplicateOperator`] when the entry holds a signature of
    /// `sig`'s operator; and [`ChainError::TooManySignatures`] when it holds
    /// [`MAX_OPERATORS`].
    pub fn push_signature(&mut self, sig: RecordSig) -> Result<(), ChainError> {
        let digest = self.entry_digest();
        push_record_sig(&mut self.signatures, &digest, sig).map_err(|error| match error {
            PushRecordSigError::OtherRecord => ChainError::SignatureForOtherRecord,
            PushRecordSigError::DuplicateOperator => ChainError::DuplicateOperator,
            PushRecordSigError::TooMany(count) => ChainError::TooManySignatures(count),
        })
    }

    /// The entry's bytes: header, `BE32(k)` and the `k` record signatures.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_entry(&self.fields, self.signatures.iter().map(RecordSig::encode))
    }
}

/// A chain entry's bytes: `fields`, `BE32(k)` and the `k` record signatures
/// `sigs` in the order given. Both entry types hold at most
/// [`MAX_OPERATORS`] signatures, so `k` fits a `BE32`.
fn encode_entry(
    fields: &ChainEntryFields,
    sigs: impl ExactSizeIterator<Item = [u8; RECORD_SIG_LEN]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(CHAIN_ENTRY_HEADER_LEN + 4 + sigs.len() * RECORD_SIG_LEN);
    fields.write(&mut out);
    write_record_sigs(&mut out, sigs);
    out
}

/// A chain entry read from bytes; each record signature still has to verify
/// against its operator's key-event log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedChainEntry {
    fields: ChainEntryFields,
    signatures: Vec<ReceivedRecordSig>,
}

impl ReceivedChainEntry {
    /// Reads a chain entry. The count of record signatures is checked
    /// against [`MAX_OPERATORS`] before any signature byte is read.
    ///
    /// # Errors
    ///
    /// [`ChainError::Truncated`] naming the field the bytes end in;
    /// [`ChainError::TooManySignatures`]; [`ChainError::RecordSig`] for a
    /// signature field §9.5 refuses; [`ChainError::SignatureOrder`]
    /// and [`ChainError::DuplicateOperator`]; [`ChainError::TrailingBytes`];
    /// and [`ChainError::FoundingEntry`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ChainError> {
        let mut reader = Reader::new(bytes);
        let entry = Self::read_parts(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(ChainError::TrailingBytes(reader.remaining()));
        }
        entry.fields.check_founding()?;
        Ok(entry)
    }

    /// Reads one chain entry from `reader`, leaving any later bytes unread:
    /// the reader of an entry that other bytes follow, such as a join
    /// bundle's `add_entry` (`05-contexts.md` §5.12.3.1). It runs every
    /// check of [`Self::decode`] but the refusal of trailing bytes.
    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, ChainError> {
        let entry = Self::read_parts(reader)?;
        entry.fields.check_founding()?;
        Ok(entry)
    }

    /// The header and the record signatures, without the founding check.
    fn read_parts(reader: &mut Reader<'_>) -> Result<Self, ChainError> {
        let fields = ChainEntryFields {
            genesis_hash: reader
                .array()
                .ok_or(ChainError::Truncated(ChainField::GenesisHash))?,
            position: reader
                .be64()
                .ok_or(ChainError::Truncated(ChainField::Position))?,
            item_hash: reader
                .array()
                .ok_or(ChainError::Truncated(ChainField::ItemHash))?,
            previous_hash: reader
                .array()
                .ok_or(ChainError::Truncated(ChainField::PreviousHash))?,
        };
        let signatures = read_record_sigs(reader).map_err(|e| match e {
            RecordSigListError::TruncatedCount => ChainError::Truncated(ChainField::SignatureCount),
            RecordSigListError::TooMany(count) => ChainError::TooManySignatures(count),
            RecordSigListError::TruncatedSignature => {
                ChainError::Truncated(ChainField::RecordSignature)
            }
            RecordSigListError::RecordSig(e) => ChainError::RecordSig(e),
            RecordSigListError::Order => ChainError::SignatureOrder,
            RecordSigListError::DuplicateOperator => ChainError::DuplicateOperator,
        })?;
        Ok(Self { fields, signatures })
    }

    /// The entry's header.
    #[must_use]
    pub const fn fields(&self) -> &ChainEntryFields {
        &self.fields
    }

    /// The record signatures, in ascending byte order of operators.
    #[must_use]
    pub fn signatures(&self) -> &[ReceivedRecordSig] {
        &self.signatures
    }

    /// The entry's `entry_digest`.
    #[must_use]
    pub fn entry_digest(&self) -> [u8; 32] {
        self.fields.entry_digest()
    }

    /// The entry's bytes, written from its fields and record signatures:
    /// the bytes it was read from, because the decoder accepts one encoding
    /// of each entry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_entry(
            &self.fields,
            self.signatures.iter().map(ReceivedRecordSig::encode),
        )
    }
}

impl sealed::Sealed for ReceivedChainEntry {}

impl SignedRecord for ReceivedChainEntry {
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.fields.genesis_hash
    }

    fn signer_rule(&self) -> SignerRule<'_> {
        SignerRule::InForceAt(self.fields.position)
    }

    fn record_digest(&self) -> [u8; 32] {
        self.entry_digest()
    }
}

/// The preimage of `signer_digest`: the bytes an operator's host key signs
/// over a `record_digest` (`09-security-model.md` §9.5, "A signature over a
/// §9.5.1 structure signs the whole §9.5.1 preimage"). Outside this crate a
/// caller reads it from [`RecordSigRequest::signed_preimage`].
#[must_use]
pub(crate) fn signer_preimage(
    record_digest: &[u8; 32],
    operator: &Identifier,
    host_key_id: &[u8; 32],
    key_state_head: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_SIG_TAG.len() + 4 * 32);
    out.extend_from_slice(RECORD_SIG_TAG);
    out.extend_from_slice(record_digest);
    out.extend_from_slice(operator.as_bytes());
    out.extend_from_slice(host_key_id);
    out.extend_from_slice(key_state_head);
    out
}

/// `signer_digest`, SHA-256 of [`signer_preimage`]: the name of one record
/// signature's statement, which a member's first-seen set keys on.
#[must_use]
pub(crate) fn signer_digest(
    record_digest: &[u8; 32],
    operator: &Identifier,
    host_key_id: &[u8; 32],
    key_state_head: &[u8; 32],
) -> [u8; 32] {
    Sha256::digest(signer_preimage(
        record_digest,
        operator,
        host_key_id,
        key_state_head,
    ))
    .into()
}

/// Writes the 4,828 bytes of a `record_sig`.
fn record_sig_bytes(
    operator: &Identifier,
    host_key_id: &[u8; 32],
    key_state_head: &[u8; 32],
    signature: &ScpSignature,
) -> [u8; RECORD_SIG_LEN] {
    let mut out = [0u8; RECORD_SIG_LEN];
    let (op, rest) = out.split_at_mut(32);
    op.copy_from_slice(operator.as_bytes());
    let (key, rest) = rest.split_at_mut(32);
    key.copy_from_slice(host_key_id);
    let (head, sig) = rest.split_at_mut(32);
    head.copy_from_slice(key_state_head);
    sig.copy_from_slice(signature.as_bytes());
    out
}

/// Verifies `signature` over the preimage of `signer_digest` under `key`
/// with the host context string (§9.5), after checking that `key` is the
/// key `host_key_id` names: the one signature check of every record
/// signature verifier.
pub(crate) fn verify_record_signature(
    key: &CompositePublicKey,
    record_digest: &[u8; 32],
    operator: &Identifier,
    host_key_id: &[u8; 32],
    key_state_head: &[u8; 32],
    signature: &ScpSignature,
) -> Result<(), RecordSigError> {
    if key.key_id().as_bytes() != host_key_id {
        return Err(RecordSigError::KeyIdMismatch);
    }
    composite::verify(
        key,
        &signer_preimage(record_digest, operator, host_key_id, key_state_head),
        SignatureContext::Host,
        signature.signature(),
    )
    .map_err(RecordSigError::Signature)
}

/// A record signature a running context made under one of its operators'
/// host keys, naming the `record_digest` it covers.
///
/// [`RecordSigRequest::signed`] is its only constructor, and it refuses a
/// signature that does not verify, so no caller wraps bytes the host key
/// did not sign. A literal does not compile:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::RecordSig;
/// fn forge(operator: scp_did::Identifier, signature: scp_crypto::signature_field::ScpSignature) -> RecordSig {
///     RecordSig {
///         operator,
///         host_key_id: [2; 32],
///         key_state_head: [0; 32],
///         record_digest: [0; 32],
///         signature,
///     }
/// }
/// ```
///
/// ```
/// use scp_crypto::signature_field::ScpSignature;
/// use scp_protocol::context::{RecordSig, RecordSigRequest};
/// fn produce(request: RecordSigRequest, signature: ScpSignature) -> Option<RecordSig> {
///     request.signed(signature).ok()
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSig {
    operator: Identifier,
    host_key_id: [u8; 32],
    key_state_head: [u8; 32],
    record_digest: [u8; 32],
    signature: ScpSignature,
}

impl RecordSig {
    /// The `record_digest` the signature covers.
    #[must_use]
    pub const fn record_digest(&self) -> &[u8; 32] {
        &self.record_digest
    }

    /// The operator whose host key signed.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.operator
    }

    /// The `key_id` of the host key that signed.
    #[must_use]
    pub const fn host_key_id(&self) -> &[u8; 32] {
        &self.host_key_id
    }

    /// The key-state head of the operator's log that lists the host key.
    #[must_use]
    pub const fn key_state_head(&self) -> &[u8; 32] {
        &self.key_state_head
    }

    /// The signature over the preimage of `signer_digest`.
    #[must_use]
    pub const fn signature(&self) -> &ScpSignature {
        &self.signature
    }

    /// The 4,828 bytes of the `record_sig`.
    #[must_use]
    pub fn encode(&self) -> [u8; RECORD_SIG_LEN] {
        record_sig_bytes(
            &self.operator,
            &self.host_key_id,
            &self.key_state_head,
            &self.signature,
        )
    }
}

/// The assignment a record signature is requested under, of the kind the
/// record's [`SignerRule`] takes.
#[derive(Debug, Clone, Copy)]
pub enum SigningAssignment<'a> {
    /// The signing operator's assignment in force at the record's position,
    /// for a [`SignerRule::InForceAt`] record.
    InForce(&'a AssignmentInForce),
    /// The signing operator's current assignment, which the record carries,
    /// for a [`SignerRule::Carried`] record.
    Current(&'a CurrentAssignment),
}

#[cfg(test)]
impl RecordSig {
    /// A record signature under `host` over `record`, for tests whose
    /// `key_state_head` is a fixture digest that no resolved key state
    /// holds, so no [`RecordSigRequest`] can be made for it.
    pub(crate) fn sign_for_testing(
        record: &dyn SignedRecord,
        operator: Identifier,
        host: &scp_crypto::composite::CompositeSigningKey,
        key_state_head: [u8; 32],
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let record_digest = record.record_digest();
        let host_key_id = *host.public_key().key_id().as_bytes();
        let signature = ScpSignature::from_composite(&host.sign(
            &signer_preimage(&record_digest, &operator, &host_key_id, &key_state_head),
            SignatureContext::Host,
        )?)?;
        Ok(Self {
            operator,
            host_key_id,
            key_state_head,
            record_digest,
            signature,
        })
    }
}

/// The inputs of [`RecordSigRequest::new`].
#[derive(Clone, Copy)]
pub struct RecordSigRequestConfig<'a> {
    /// The record the signature covers; its context, signer rule and
    /// `record_digest` are read from it.
    pub record: &'a dyn SignedRecord,
    /// The signing operator's assignment, of the kind the record's signer
    /// rule takes.
    pub assignment: SigningAssignment<'a>,
    /// The adopted key-event log of the assigning operator; the request is
    /// made at its head.
    pub operator_state: &'a ResolvedState,
    /// The signer's current time, at which `operator_state` must be fresh
    /// (`09-security-model.md` §9.7.1): a host key an older state lists
    /// `Current` may be one a later event dropped.
    pub now: SystemTime,
}

/// Why the operator's key state at its head no longer supports an
/// assignment in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StaleCause {
    /// The assignment is void at the head (`05-contexts.md` §5.16.5 "Host
    /// assignment": a live record needs an assignment that is not void).
    #[error("the assignment is void: {0:?}")]
    Void(VoidCause),
    /// The host key is not `Current` in a host role at the head
    /// (§5.16.5 "Acceptance" condition 2).
    #[error("the host key is not Current in a host role")]
    HostKeyNotCurrent,
    /// The operator's key state is not fresh at the signer's current time
    /// (`09-security-model.md` §9.7.1, §9.18.7), so its head reads no key
    /// `Current`.
    #[error("the operator's key state is not fresh")]
    KeyStateNotFresh,
}

/// Why no record signature can be requested under an assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordSigRequestError {
    /// The key-event log handed in is another identity's than the
    /// assignment's operator.
    #[error("the key-event log is another operator's than the assignment's")]
    OperatorMismatch,
    /// The assignment is in force in another context than the record's.
    #[error("the assignment is in force in another context than the record's")]
    ContextMismatch,
    /// The assignment is in force at another position than the record's.
    #[error("the assignment is in force at another position than the record's")]
    PositionMismatch,
    /// The current assignment is not one the record carries.
    #[error("the record does not carry the current assignment")]
    NotCarried,
    /// An assignment in force for a record that carries its signers'
    /// assignments, or a current assignment for a record at a chain position.
    #[error("the assignment is not of the kind the record's signer rule takes")]
    RuleMismatch,
    /// The operator's key state at its head no longer supports the
    /// assignment.
    #[error("the assignment is stale: {0}")]
    Stale(StaleCause),
}

/// A request for one operator's record signature over one record
/// (`05-contexts.md` §5.16.5 "Record signature").
///
/// The signing host key is the one that operator's assignment names: the
/// assignment in force at the record's position, or for a record that
/// carries its signers' assignments the operator's current assignment the
/// record carries. The host runtime that holds the host key signs
/// [`Self::signed_preimage`] under [`SignatureContext::Host`] and hands the
/// signature to [`Self::signed`]. The request is neither `Clone` nor
/// `Copy`, so each signature comes from one request.
#[derive(Debug, PartialEq, Eq)]
pub struct RecordSigRequest {
    operator: Identifier,
    host_key_id: [u8; 32],
    host_wrap_key_id: [u8; 32],
    key_state_head: [u8; 32],
    record_digest: [u8; 32],
    key: CompositePublicKey,
}

impl RecordSigRequest {
    /// A request at `operator_state`'s head.
    ///
    /// The checks run in this order: the assignment is of the kind the
    /// record's signer rule takes; `operator_state` is the assignment's
    /// operator's; the record's context is the assignment's; the assignment
    /// is in force at the record's position, or the record carries it; the
    /// assignment is not void at the head; `operator_state` is fresh at
    /// `now`; and the host key is `Current` in a host role there.
    ///
    /// # Errors
    ///
    /// [`RecordSigRequestError::RuleMismatch`],
    /// [`RecordSigRequestError::OperatorMismatch`],
    /// [`RecordSigRequestError::ContextMismatch`],
    /// [`RecordSigRequestError::PositionMismatch`],
    /// [`RecordSigRequestError::NotCarried`], and
    /// [`RecordSigRequestError::Stale`] with [`StaleCause::Void`],
    /// [`StaleCause::KeyStateNotFresh`] or [`StaleCause::HostKeyNotCurrent`].
    pub fn new(config: RecordSigRequestConfig<'_>) -> Result<Self, RecordSigRequestError> {
        let RecordSigRequestConfig {
            record,
            assignment,
            operator_state,
            now,
        } = config;
        // The pairing is checked before anything is read, so no caller signs
        // a node-list record under an assignment in force or a chain entry
        // under a current assignment.
        let (held, genesis_hash, placed) = match (assignment, record.signer_rule()) {
            (SigningAssignment::InForce(in_force), SignerRule::InForceAt(position)) => (
                in_force.assignment(),
                in_force.genesis_hash(),
                if position == in_force.position() {
                    Ok(())
                } else {
                    Err(RecordSigRequestError::PositionMismatch)
                },
            ),
            (SigningAssignment::Current(current), SignerRule::Carried(carried)) => (
                current.assignment(),
                current.genesis_hash(),
                if carried.iter().any(|assignment| {
                    assignment.is_same_assignment(current.assignment(), current.genesis_hash())
                }) {
                    Ok(())
                } else {
                    Err(RecordSigRequestError::NotCarried)
                },
            ),
            (SigningAssignment::InForce(_), SignerRule::Carried(_))
            | (SigningAssignment::Current(_), SignerRule::InForceAt(_)) => {
                return Err(RecordSigRequestError::RuleMismatch);
            }
        };
        // `void_cause` compares identities before any read, and that is its
        // only error.
        let void = void_cause(held, operator_state)
            .map_err(|_| RecordSigRequestError::OperatorMismatch)?;
        if record.genesis_hash() != genesis_hash {
            return Err(RecordSigRequestError::ContextMismatch);
        }
        placed?;
        if let Some(cause) = void {
            return Err(RecordSigRequestError::Stale(StaleCause::Void(cause)));
        }
        let fresh = FreshState::check(operator_state, now)
            .map_err(|_| RecordSigRequestError::Stale(StaleCause::KeyStateNotFresh))?;
        // `current_host` fails on another identity, which `void_cause`
        // excluded, and on a host key not `Current` in a host role.
        let entry = current_host(&fresh, &held.operator, &held.host_key_id)
            .map_err(|_| RecordSigRequestError::Stale(StaleCause::HostKeyNotCurrent))?;
        Ok(Self {
            operator: held.operator,
            host_key_id: entry.host_key_id,
            host_wrap_key_id: held.host_wrap_key_id,
            key_state_head: operator_state.head_digest(),
            record_digest: record.record_digest(),
            key: entry.key,
        })
    }

    /// The operator the signature is for.
    #[must_use]
    pub const fn operator(&self) -> &Identifier {
        &self.operator
    }

    /// The `key_id` of the host key that must sign.
    #[must_use]
    pub const fn host_key_id(&self) -> &[u8; 32] {
        &self.host_key_id
    }

    /// The `wrapping_key_id` of the host wrapping key listed beside the
    /// host key.
    #[must_use]
    pub const fn host_wrap_key_id(&self) -> &[u8; 32] {
        &self.host_wrap_key_id
    }

    /// The operator's key-state head the signature names.
    #[must_use]
    pub const fn key_state_head(&self) -> &[u8; 32] {
        &self.key_state_head
    }

    /// The preimage of `signer_digest`: the bytes the host key signs under
    /// [`SignatureContext::Host`], and the bytes
    /// [`ReceivedRecordSig::verify_log_anchored`] verifies.
    #[must_use]
    pub fn signed_preimage(&self) -> Vec<u8> {
        signer_preimage(
            &self.record_digest,
            &self.operator,
            &self.host_key_id,
            &self.key_state_head,
        )
    }

    /// The record signature, when `signature` verifies over
    /// [`Self::signed_preimage`] under the host key with the host context
    /// string, as [`ReceivedRecordSig::verify_log_anchored`] verifies it.
    ///
    /// # Errors
    ///
    /// [`RecordSigError::Signature`] when it does not.
    pub fn signed(self, signature: ScpSignature) -> Result<RecordSig, RecordSigError> {
        verify_record_signature(
            &self.key,
            &self.record_digest,
            &self.operator,
            &self.host_key_id,
            &self.key_state_head,
            &signature,
        )?;
        Ok(RecordSig {
            operator: self.operator,
            host_key_id: self.host_key_id,
            key_state_head: self.key_state_head,
            record_digest: self.record_digest,
            signature,
        })
    }
}

/// Why a count-prefixed list of record signatures does not read. Each
/// record that carries such a list maps it into its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordSigListError {
    /// The bytes end inside `BE32(k)`.
    TruncatedCount,
    /// `k` exceeds [`MAX_OPERATORS`].
    TooMany(u32),
    /// The bytes end inside a record signature.
    TruncatedSignature,
    /// A record signature does not decode.
    RecordSig(RecordSigError),
    /// A record signature's operator sorts before the one ahead of it.
    Order,
    /// Two record signatures name one operator.
    DuplicateOperator,
}

/// Why [`push_record_sig`] refused a record signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushRecordSigError {
    /// The signature covers another `record_digest` than the record's.
    OtherRecord,
    /// The list already holds a signature of the signature's operator.
    DuplicateOperator,
    /// The list would hold this many signatures, more than
    /// [`MAX_OPERATORS`].
    TooMany(u32),
}

/// Why [`push_carried_record_sig`] refused a record signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CarriedRecordSigError {
    /// No carried assignment names the signature's operator and host key.
    NotCarried,
    /// A rule of [`push_record_sig`].
    Push(PushRecordSigError),
}

/// Adds `sig` over `digest` to `signatures` in its place in ascending byte
/// order of operators (`05-contexts.md` §5.16.5 "Record signature"): the
/// one writer-side rule of every record a running context signs. A chain
/// entry, a receipt and a refusal carry no assignments and call this; a
/// record that carries the assignments its signers sign under (an address
/// record, a node-list record and a signed baseline) calls
/// [`push_carried_record_sig`], which adds one check before the same rule.
///
/// # Errors
///
/// [`PushRecordSigError::OtherRecord`] when `sig` covers another digest,
/// [`PushRecordSigError::DuplicateOperator`] when its operator already
/// signed, and [`PushRecordSigError::TooMany`] when `signatures` already
/// holds [`MAX_OPERATORS`]; checked in that order, before anything changes.
pub(crate) fn push_record_sig(
    signatures: &mut Vec<RecordSig>,
    digest: &[u8; 32],
    sig: RecordSig,
) -> Result<(), PushRecordSigError> {
    if sig.record_digest != *digest {
        return Err(PushRecordSigError::OtherRecord);
    }
    insert_record_sig(signatures, sig)
}

/// [`push_record_sig`] for a record that carries its signers' assignments:
/// after the digest comparison, `sig` must be by an operator that an
/// assignment of `carried` names, under the host key that assignment
/// names, because a reader verifies the record's signatures under those
/// assignments.
///
/// # Errors
///
/// [`CarriedRecordSigError::Push`] of [`PushRecordSigError::OtherRecord`]
/// when `sig` covers another digest; [`CarriedRecordSigError::NotCarried`]
/// when no assignment of `carried` names its operator and host key; and the
/// rest of [`push_record_sig`]'s errors; checked in that order, before
/// anything changes.
pub(crate) fn push_carried_record_sig(
    signatures: &mut Vec<RecordSig>,
    digest: &[u8; 32],
    carried: &[HostAssignment],
    sig: RecordSig,
) -> Result<(), CarriedRecordSigError> {
    if sig.record_digest != *digest {
        return Err(CarriedRecordSigError::Push(PushRecordSigError::OtherRecord));
    }
    if !carried.iter().any(|assignment| {
        assignment.operator == sig.operator && assignment.host_key_id == sig.host_key_id
    }) {
        return Err(CarriedRecordSigError::NotCarried);
    }
    insert_record_sig(signatures, sig).map_err(CarriedRecordSigError::Push)
}

/// The duplicate-operator and count rules and the ascending insert that
/// both writers share.
fn insert_record_sig(
    signatures: &mut Vec<RecordSig>,
    sig: RecordSig,
) -> Result<(), PushRecordSigError> {
    let Err(at) =
        signatures.binary_search_by(|held| held.operator.as_bytes().cmp(sig.operator.as_bytes()))
    else {
        return Err(PushRecordSigError::DuplicateOperator);
    };
    if signatures.len() >= MAX_OPERATORS {
        return Err(PushRecordSigError::TooMany(
            u32::try_from(signatures.len() + 1).unwrap_or(u32::MAX),
        ));
    }
    signatures.insert(at, sig);
    Ok(())
}

/// Reads `BE32(k) ‖ k × record_sig` (`05-contexts.md` §5.16.5 "Record
/// signature"), the one reader of every such list: a chain entry's, a
/// node-list record's, a receipt's, a refusal's, an address record's, and
/// a signed baseline's. `k` is checked against [`MAX_OPERATORS`] before any
/// signature byte is read, and the signatures must stand in strictly
/// ascending byte order of operators.
///
/// # Errors
///
/// A [`RecordSigListError`] naming the first rule the bytes break.
pub(crate) fn read_record_sigs(
    reader: &mut Reader<'_>,
) -> Result<Vec<ReceivedRecordSig>, RecordSigListError> {
    let k = reader.be32().ok_or(RecordSigListError::TruncatedCount)?;
    // A count that does not fit a `usize` is above the bound too.
    if !usize::try_from(k).is_ok_and(|k| k <= MAX_OPERATORS) {
        return Err(RecordSigListError::TooMany(k));
    }
    let mut sigs: Vec<ReceivedRecordSig> = Vec::new();
    for _ in 0..k {
        let raw: [u8; RECORD_SIG_LEN] = reader
            .array()
            .ok_or(RecordSigListError::TruncatedSignature)?;
        let sig = ReceivedRecordSig::decode(&raw).map_err(RecordSigListError::RecordSig)?;
        if let Some(last) = sigs.last() {
            match last.operator.as_bytes().cmp(sig.operator.as_bytes()) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Err(RecordSigListError::DuplicateOperator),
                std::cmp::Ordering::Greater => return Err(RecordSigListError::Order),
            }
        }
        sigs.push(sig);
    }
    Ok(sigs)
}

/// Writes `BE32(k) ‖ k × record_sig` with the `k` record signatures `sigs`
/// in the order given, the one writer of every list [`read_record_sigs`]
/// reads. Every record holds at most [`MAX_OPERATORS`] signatures, so `k`
/// fits a `BE32`.
pub(crate) fn write_record_sigs(
    out: &mut Vec<u8>,
    sigs: impl ExactSizeIterator<Item = [u8; RECORD_SIG_LEN]>,
) {
    out.extend_from_slice(&u32::try_from(sigs.len()).unwrap_or(u32::MAX).to_be_bytes());
    for sig in sigs {
        out.extend_from_slice(&sig);
    }
}

/// Why a record signature does not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordSigError {
    /// The key-event log handed in is another identity's than the
    /// signature's operator.
    #[error("the key-event log is another operator's")]
    OperatorMismatch,
    /// The host key is not `Current` in a host role at `key_state_head`, or
    /// that head is not on the operator's chain.
    #[error("host key: {0}")]
    Key(AnchoredKeyError),
    /// The signature does not verify under the composite rules of §9.5.
    #[error("record signature: {0}")]
    Signature(CompositeError),
    /// The signature field breaks a rule of §9.5 "The signature field".
    #[error("record signature field: {0}")]
    SignatureField(SignatureFieldError),
    /// The key handed to the verifier has another `key_id` than the
    /// signature's `host_key_id`.
    #[error("the key's key_id is not the signature's host_key_id")]
    KeyIdMismatch,
}

/// A record signature read from bytes. Its fields are public because every
/// value of them is well formed; [`Self::verify_log_anchored`] decides
/// whether it counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedRecordSig {
    /// The operator whose host key signed.
    pub operator: Identifier,
    /// The `key_id` of the host key that signed.
    pub host_key_id: [u8; 32],
    /// The key-state head of the operator's log that lists the host key.
    pub key_state_head: [u8; 32],
    /// The signature over the preimage of `signer_digest`.
    pub signature: ScpSignature,
}

/// Whether the operator's log marks a counted signature's host key
/// `Compromised` anywhere on its chain.
///
/// Attribution outside a first-seen record refuses `Compromised`;
/// re-founding counts it (`05-contexts.md` §5.16.5 "Attribution").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostKeyStanding {
    /// No event lists the host key `Compromised`.
    Uncompromised,
    /// An event lists the host key `Compromised{from}`.
    Compromised {
        /// The position the `Compromised` entry names.
        from: u64,
    },
}

/// A record signature that verified as log-anchored evidence over one
/// record, with its host key's standing, which every caller matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedRecordSig {
    sig: ReceivedRecordSig,
    standing: HostKeyStanding,
    record_digest: [u8; 32],
    genesis_hash: [u8; 32],
}

impl CountedRecordSig {
    /// The `record_digest` the signature verified over.
    #[must_use]
    pub const fn record_digest(&self) -> &[u8; 32] {
        &self.record_digest
    }

    /// The `genesis_hash` of the record's context.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    /// The verified signature.
    #[must_use]
    pub const fn sig(&self) -> &ReceivedRecordSig {
        &self.sig
    }

    /// Whether the operator's log marks the host key `Compromised`.
    #[must_use]
    pub const fn standing(&self) -> HostKeyStanding {
        self.standing
    }

    /// The member's first-seen mark of this verified signature, its
    /// `signer_digest`, which binds the record's `record_digest`, the
    /// operator, the host key and the `key_state_head`
    /// (`09-security-model.md` §9.7.1). `None` when the operator's log
    /// marks the host key `Compromised`: a signature verified against a
    /// chain that lists the mark earns no first-seen record.
    #[must_use]
    pub fn first_seen_mark(&self) -> Option<super::first_seen::FirstSeenMark> {
        (self.standing == HostKeyStanding::Uncompromised)
            .then(|| super::first_seen::FirstSeenMark::verified(self.first_seen_key()))
    }

    /// The key the member's first-seen set holds this signature's standing
    /// under.
    pub(crate) fn first_seen_key(&self) -> [u8; 32] {
        signer_digest(
            &self.record_digest,
            &self.sig.operator,
            &self.sig.host_key_id,
            &self.sig.key_state_head,
        )
    }
}

impl ReceivedRecordSig {
    /// Reads a record signature from its 4,828 bytes.
    ///
    /// # Errors
    ///
    /// [`RecordSigError::SignatureField`] when the signature field breaks a
    /// rule of §9.5 "The signature field".
    pub fn decode(bytes: &[u8; RECORD_SIG_LEN]) -> Result<Self, RecordSigError> {
        let (operator_bytes, rest) = bytes.split_at(32);
        let (key_id_bytes, rest) = rest.split_at(32);
        let (head_bytes, signature_bytes) = rest.split_at(32);
        let (mut operator, mut host_key_id, mut key_state_head) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        operator.copy_from_slice(operator_bytes);
        host_key_id.copy_from_slice(key_id_bytes);
        key_state_head.copy_from_slice(head_bytes);
        let signature =
            ScpSignature::decode(signature_bytes).map_err(RecordSigError::SignatureField)?;
        Ok(Self {
            operator: Identifier::from_bytes(operator),
            host_key_id,
            key_state_head,
            signature,
        })
    }

    /// The 4,828 bytes of the `record_sig`.
    #[must_use]
    pub fn encode(&self) -> [u8; RECORD_SIG_LEN] {
        record_sig_bytes(
            &self.operator,
            &self.host_key_id,
            &self.key_state_head,
            &self.signature,
        )
    }

    /// Verifies the signature over the preimage of `signer_digest` of
    /// `record`'s `record_digest` under `key`, which must be the key
    /// `host_key_id` names.
    ///
    /// The check is for availability only (`09-security-model.md` §9.6.3
    /// "What a node keeps"; `05-contexts.md` §5.16.5 "Address record"): a
    /// node runs it before it keeps a record, with `key` taken from the
    /// operator's chain it retains, and no reader's acceptance reads it,
    /// because it says nothing about whether the key is `Current` in its
    /// operator's host role.
    ///
    /// # Errors
    ///
    /// [`RecordSigError::KeyIdMismatch`] when `key`'s `key_id` is not
    /// `host_key_id`, checked first, and [`RecordSigError::Signature`] when
    /// the signature does not verify.
    pub fn verify_under_key(
        &self,
        record: &dyn SignedRecord,
        key: &CompositePublicKey,
    ) -> Result<(), RecordSigError> {
        verify_record_signature(
            key,
            &record.record_digest(),
            &self.operator,
            &self.host_key_id,
            &self.key_state_head,
            &self.signature,
        )
    }

    /// Verifies the signature over `record`'s `record_digest` as log-anchored
    /// evidence (`09-security-model.md` §9.7.1): the operator's key state at
    /// `key_state_head` lists `host_key_id` `Current` in a `Host` role, the
    /// key that entry installs has that `key_id`, and the composite signature
    /// verifies over the preimage of `signer_digest` under the host context
    /// string. A later rotation or retirement of the host key leaves it
    /// counted; a `Compromised` mark anywhere on the chain is named in
    /// [`CountedRecordSig::standing`].
    ///
    /// # Errors
    ///
    /// [`RecordSigError::OperatorMismatch`] when `operator_state` is another
    /// identity's, before any key read; [`RecordSigError::Key`] when the key
    /// state lists `host_key_id` in no `Current` `Host` entry there;
    /// [`RecordSigError::KeyIdMismatch`]; and [`RecordSigError::Signature`].
    pub fn verify_log_anchored(
        &self,
        record: &dyn SignedRecord,
        operator_state: &ResolvedState,
        now: SystemTime,
    ) -> Result<CountedRecordSig, RecordSigError> {
        let record_digest = record.record_digest();
        if operator_state.identifier() != &self.operator {
            return Err(RecordSigError::OperatorMismatch);
        }
        let (entry, standing) = match FreshState::check(operator_state, now)
            .and_then(|fresh| {
                host_entry_at(
                    &fresh,
                    &self.operator,
                    &self.key_state_head,
                    &self.host_key_id,
                )
            })
            .map_err(RecordSigError::Key)?
        {
            AnchoredHost::Uncompromised(entry) => (entry, HostKeyStanding::Uncompromised),
            AnchoredHost::Compromised { entry, from } => {
                (entry, HostKeyStanding::Compromised { from })
            }
        };
        verify_record_signature(
            &entry.key,
            &record_digest,
            &self.operator,
            &self.host_key_id,
            &self.key_state_head,
            &self.signature,
        )?;
        Ok(CountedRecordSig {
            sig: self.clone(),
            standing,
            record_digest,
            genesis_hash: *record.genesis_hash(),
        })
    }
}

#[cfg(test)]
mod tests;
