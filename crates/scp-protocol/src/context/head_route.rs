//! The records a member client posts at its context's head route, their one
//! seal, and the reader of a blob found there.
//!
//! Source: `05-contexts.md` §5.16.7, "Join-time key", "Heads", "Divergence
//! post", "Founding confirmation", "Close notice", and §5.16.5 "Head
//! re-attestation":
//!
//! ```text
//! head_digest           = SHA-256("SCP-CONTEXT-HEAD-V1:" ‖ genesis_hash ‖ BE64(position) ‖ entry_digest
//!                                 ‖ BE64(last_sent_sequence) ‖ member (32) ‖ BE32(leaf_index) ‖ key_state_head (32))
//! head_record           = BE64(position) ‖ entry_digest ‖ BE64(last_sent_sequence) ‖ member ‖ BE32(leaf_index)
//!                         ‖ key_state_head ‖ signature (64) ‖ BE32(len(e)) ‖ e
//! ```
//!
//! Every decoder here compares each count and length with the bytes left
//! before it reads or allocates, accepts one encoding of each value, and
//! `encode` returns the bytes `decode` read. No error carries bytes from the
//! input.

use scp_crypto::p256::{P256Error, SIGNATURE_LEN, verify_prehash_strict};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::chain::{ChainError, ReceivedChainEntry};
use super::join_key::{JoinKey, JoinKeyError, JoinKeySeal, SealLabel};
use super::record_carrier::{
    CarrierError, FoundingEvidenceKind, RecordSeal, RecordSealError, sealed,
};
use crate::bytes::Reader;
use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, active_at};

/// The domain separator of `head_digest`.
pub const HEAD_TAG: &[u8; 20] = b"SCP-CONTEXT-HEAD-V1:";

/// The domain separator of `founding_digest`.
pub const FOUNDING_OK_TAG: &[u8; 27] = b"SCP-CONTEXT-FOUNDING-OK-V1:";

/// The length of a founding confirmation: `operator`, `key_state_head`,
/// `entry_digest_2` and the 64-byte signature.
pub const FOUNDING_CONFIRMATION_LEN: usize = 32 + 32 + 32 + SIGNATURE_LEN;

const _: () = assert!(FOUNDING_CONFIRMATION_LEN == 160);

/// The bytes of a head record before `BE32(len(e))`: `BE64(position)`,
/// `entry_digest`, `BE64(last_sent_sequence)`, `member`, `BE32(leaf_index)`,
/// `key_state_head` and the 64-byte signature.
pub const HEAD_RECORD_FIXED_LEN: usize = 8 + 32 + 8 + 32 + 4 + 32 + SIGNATURE_LEN;

const _: () = assert!(HEAD_RECORD_FIXED_LEN == 180);

/// The field of a head-route record that ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeadRouteField {
    /// `BE64(position)`.
    Position,
    /// `entry_digest`, or a founding confirmation's `entry_digest_2`.
    EntryDigest,
    /// `BE64(last_sent_sequence)`.
    LastSentSequence,
    /// `member`, or a confirmation's or re-attestation's `operator`.
    Member,
    /// `BE32(leaf_index)`.
    LeafIndex,
    /// `key_state_head`.
    KeyStateHead,
    /// The 64-byte signature.
    Signature,
    /// `BE32(len(e))`.
    EntryLength,
    /// `e`, a chain entry.
    Entry,
    /// A close notice's `BE32(len(i))`.
    ItemLength,
    /// A close notice's item `i`.
    Item,
    /// A close notice's `leaf_key`.
    LeafKey,
    /// A close notice's `BE32(sender_leaf_index)`.
    SenderLeafIndex,
    /// A close notice's `BE32(m)`.
    AssignmentCount,
    /// One of a close notice's assignments.
    Assignment,
}

/// Why a head-route record does not decode, verify, seal or open.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HeadRouteError {
    /// The blob opens under no head-route label.
    #[error("the blob opens under no head-route label")]
    NoLabelOpens,
    /// The blob opens under two or more head-route labels, so no label
    /// names its kind.
    #[error("the blob opens under more than one head-route label")]
    SeveralLabelsOpen,
    /// The opened blob breaks the carrier's form rule.
    #[error("opened blob: {0}")]
    Form(CarrierError),
    /// The seal refused the blob before any label was tried, or failed to
    /// seal.
    #[error("seal: {0}")]
    Seal(JoinKeyError),
    /// The bytes end inside this field.
    #[error("record ends inside {0:?}")]
    Truncated(HeadRouteField),
    /// This many bytes follow the record's last field.
    #[error("{0} bytes follow the record's last field")]
    TrailingBytes(usize),
    /// A fixed-length record of another length.
    #[error("record is {found} bytes, not {expected}")]
    Length {
        /// The record's length.
        expected: usize,
        /// The bytes given.
        found: usize,
    },
    /// `BE32(len(e))` differs from the bytes left after it.
    #[error("len(e) = {0} is not the bytes left")]
    EntryLength(u32),
    /// `e` is not a chain entry.
    #[error("e: {0}")]
    Entry(ChainError),
    /// A close notice names more than `MAX_OPERATORS` assignments.
    #[error("{0} assignments exceed MAX_OPERATORS")]
    TooManyAssignments(u32),
    /// A close notice's assignments are not in strictly ascending byte
    /// order of operators.
    #[error("assignments out of strictly ascending operator order")]
    AssignmentOrder,
    /// An assignment does not decode.
    #[error("assignment: {0}")]
    Assignment(super::host_assignment::HostAssignmentError),
    /// A close notice's item is longer than `MAX_ITEM_BYTES`.
    #[error("item: {0}")]
    ItemTooLong(super::submission::ItemTooLong),
    /// The signer's key could not be read from the key state handed in.
    #[error("signer key: {0}")]
    Key(AnchoredKeyError),
    /// The signature does not verify, or is in high-S form.
    #[error("signature: {0}")]
    Signature(P256Error),
    /// The signing `#active` key is one the signer's log marks
    /// `Compromised`.
    #[error("the signing #active key is marked Compromised from {from}")]
    CompromisedActive {
        /// The position the `Compromised` entry names.
        from: u64,
    },
    /// A record's chain entry names another context.
    #[error("the chain entry names another context")]
    OtherContext,
    /// Fewer than `operator_threshold` distinct operators of the operator
    /// set signed under a host key the record's assignments name.
    #[error("{counted} counted signatures, below the threshold {threshold}")]
    BelowThreshold {
        /// The signatures counted.
        counted: u32,
        /// The operator set's `operator_threshold`.
        threshold: u32,
    },
}

/// Whether the signer's log marks the `#active` key that verified a
/// log-anchored signature `Compromised` anywhere on its chain.
///
/// `09-security-model.md` §9.7.1 accepts such a signature only beside the
/// verifier's own first-seen record of it, which the caller holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActiveKeyStanding {
    /// No event lists the key `Compromised`.
    Uncompromised,
    /// An event lists the key `Compromised{from}`.
    Compromised {
        /// The position the `Compromised` entry names.
        from: u64,
    },
}

/// A head record's fields: everything `head_digest` covers. Its fields are
/// public because every value of them is well formed; `member` is an
/// [`Identifier`], so a 32-byte digest cannot take its place:
///
/// ```compile_fail,E0308
/// use scp_protocol::context::head_route::HeadFields;
/// fn swapped(digest: [u8; 32]) -> HeadFields {
///     HeadFields {
///         genesis_hash: digest,
///         position: 3,
///         entry_digest: digest,
///         last_sent_sequence: 7,
///         member: digest,
///         leaf_index: 1,
///         key_state_head: digest,
///     }
/// }
/// ```
///
/// ```
/// use scp_did::Identifier;
/// use scp_protocol::context::head_route::HeadFields;
/// fn fields(digest: [u8; 32], member: Identifier) -> HeadFields {
///     HeadFields {
///         genesis_hash: digest,
///         position: 3,
///         entry_digest: digest,
///         last_sent_sequence: 7,
///         member,
///         leaf_index: 1,
///         key_state_head: digest,
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeadFields {
    /// The context's `genesis_hash`, which the bytes do not carry.
    pub genesis_hash: [u8; 32],
    /// The position of the member's head.
    pub position: u64,
    /// The `entry_digest` at `position`.
    pub entry_digest: [u8; 32],
    /// The member's last sent `sender_seq`.
    pub last_sent_sequence: u64,
    /// The member's identifier.
    pub member: Identifier,
    /// The member's leaf index.
    pub leaf_index: u32,
    /// The key-state head of the member's log whose `#active` key signs.
    pub key_state_head: [u8; 32],
}

impl HeadFields {
    /// `head_digest`, which the member's `#active` key signs.
    #[must_use]
    pub fn head_digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(HEAD_TAG);
        hasher.update(self.genesis_hash);
        hasher.update(self.position.to_be_bytes());
        hasher.update(self.entry_digest);
        hasher.update(self.last_sent_sequence.to_be_bytes());
        hasher.update(self.member.as_bytes());
        hasher.update(self.leaf_index.to_be_bytes());
        hasher.update(self.key_state_head);
        hasher.finalize().into()
    }
}

/// A head record with its appended chain entry `e`.
///
/// The decoder reads `e` through the chain-entry decoder and compares
/// neither its position nor its digest with the head's: a reader rejects a
/// head record whose `e` names another position or digest (RCTX-048).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadRecord {
    fields: HeadFields,
    signature: [u8; SIGNATURE_LEN],
    entry: ReceivedChainEntry,
}

impl HeadRecord {
    /// A head record of `fields`, signed with `signature`, carrying `entry`.
    #[must_use]
    pub const fn new(
        fields: HeadFields,
        signature: [u8; SIGNATURE_LEN],
        entry: ReceivedChainEntry,
    ) -> Self {
        Self {
            fields,
            signature,
            entry,
        }
    }

    /// Reads a head record posted in the context `genesis_hash`, which the
    /// bytes carry nowhere.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Truncated`] naming the fixed field the bytes end
    /// in; [`HeadRouteError::EntryLength`] when `len(e)` is not the bytes
    /// left after it; and [`HeadRouteError::Entry`] when `e` is not a chain
    /// entry.
    pub fn decode(genesis_hash: [u8; 32], bytes: &[u8]) -> Result<Self, HeadRouteError> {
        let mut reader = Reader::new(bytes);
        let fields = HeadFields {
            genesis_hash,
            position: reader
                .be64()
                .ok_or(HeadRouteError::Truncated(HeadRouteField::Position))?,
            entry_digest: reader
                .array()
                .ok_or(HeadRouteError::Truncated(HeadRouteField::EntryDigest))?,
            last_sent_sequence: reader
                .be64()
                .ok_or(HeadRouteError::Truncated(HeadRouteField::LastSentSequence))?,
            member: Identifier::from_bytes(
                reader
                    .array()
                    .ok_or(HeadRouteError::Truncated(HeadRouteField::Member))?,
            ),
            leaf_index: reader
                .be32()
                .ok_or(HeadRouteError::Truncated(HeadRouteField::LeafIndex))?,
            key_state_head: reader
                .array()
                .ok_or(HeadRouteError::Truncated(HeadRouteField::KeyStateHead))?,
        };
        let signature = reader
            .array()
            .ok_or(HeadRouteError::Truncated(HeadRouteField::Signature))?;
        let entry = read_last_entry(&mut reader)?;
        Ok(Self {
            fields,
            signature,
            entry,
        })
    }

    /// The record's bytes: `head_record ‖ BE32(len(e)) ‖ e`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let entry = self.entry.encode();
        let mut out = Vec::with_capacity(HEAD_RECORD_FIXED_LEN + 4 + entry.len());
        out.extend_from_slice(&self.fields.position.to_be_bytes());
        out.extend_from_slice(&self.fields.entry_digest);
        out.extend_from_slice(&self.fields.last_sent_sequence.to_be_bytes());
        out.extend_from_slice(self.fields.member.as_bytes());
        out.extend_from_slice(&self.fields.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.fields.key_state_head);
        out.extend_from_slice(&self.signature);
        write_entry(&mut out, &entry);
        out
    }

    /// The fields `head_digest` covers.
    #[must_use]
    pub const fn fields(&self) -> &HeadFields {
        &self.fields
    }

    /// The member's signature over `head_digest`.
    #[must_use]
    pub const fn signature(&self) -> &[u8; SIGNATURE_LEN] {
        &self.signature
    }

    /// The appended chain entry `e`.
    #[must_use]
    pub const fn entry(&self) -> &ReceivedChainEntry {
        &self.entry
    }

    /// Verifies the signature as log-anchored evidence (`09-security-model.md`
    /// §9.7.1): the member's `#active` key `Current` at `key_state_head` of
    /// `member_state`, read only when `member_state` is the member's, signs
    /// `head_digest` in low-S form. A later rotation of that key leaves the
    /// signature valid; a `Compromised` mark anywhere on the chain is named
    /// in the result, and the caller refuses it outside its own first-seen
    /// record.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Key`] with [`AnchoredKeyError::IdentityMismatch`]
    /// for another identity's state, before any key is read, or with
    /// [`AnchoredKeyError::HeadNotOnChain`] or
    /// [`AnchoredKeyError::ActiveKey`]; and [`HeadRouteError::Signature`].
    pub fn verify_signature(
        &self,
        member_state: &ResolvedState,
    ) -> Result<ActiveKeyStanding, HeadRouteError> {
        verify_anchored(
            member_state,
            &self.fields.member,
            &self.fields.key_state_head,
            &self.fields.head_digest(),
            &self.signature,
        )
    }
}

/// A divergence post, `BE32(len(e)) ‖ e` (§5.16.7, "Divergence post"):
/// the poster's own chain entry at a position where another chain's entry
/// differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DivergencePost {
    entry: ReceivedChainEntry,
}

impl DivergencePost {
    /// The post of `entry`, the poster's own chain entry with its full
    /// record-signature set.
    #[must_use]
    pub const fn new(entry: ReceivedChainEntry) -> Self {
        Self { entry }
    }

    /// Reads a divergence post.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Truncated`] when the bytes end inside `BE32(len(e))`,
    /// [`HeadRouteError::EntryLength`] when `len(e)` is not the bytes left,
    /// and [`HeadRouteError::Entry`] when `e` is not a chain entry.
    pub fn decode(bytes: &[u8]) -> Result<Self, HeadRouteError> {
        read_last_entry(&mut Reader::new(bytes)).map(Self::new)
    }

    /// The post's bytes, `BE32(len(e)) ‖ e`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let entry = self.entry.encode();
        let mut out = Vec::with_capacity(4 + entry.len());
        write_entry(&mut out, &entry);
        out
    }

    /// The posted chain entry.
    #[must_use]
    pub const fn entry(&self) -> &ReceivedChainEntry {
        &self.entry
    }
}

/// An operator's founding confirmation (§5.16.7, "Founding confirmation").
///
/// Its `#active` key, `Current` at `key_state_head`, signs `founding_digest`
/// over the context's `entry_digest_2`. Its fields are public because every
/// value of them is well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FoundingConfirmation {
    /// The confirming operator.
    pub operator: Identifier,
    /// The key-state head of the operator's log whose `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The `entry_digest` at position 2 the operator confirms.
    pub entry_digest_2: [u8; 32],
    /// The signature over `founding_digest`.
    pub signature: [u8; SIGNATURE_LEN],
}

impl FoundingConfirmation {
    /// Reads a founding confirmation.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Length`] unless `bytes` is exactly
    /// [`FOUNDING_CONFIRMATION_LEN`] bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, HeadRouteError> {
        let bytes: &[u8; FOUNDING_CONFIRMATION_LEN] =
            bytes.try_into().map_err(|_| HeadRouteError::Length {
                expected: FOUNDING_CONFIRMATION_LEN,
                found: bytes.len(),
            })?;
        let (operator, rest) = bytes.split_at(32);
        let (key_state_head, rest) = rest.split_at(32);
        let (entry_digest_2, signature) = rest.split_at(32);
        Ok(Self {
            operator: Identifier::from_bytes(to_array(operator)),
            key_state_head: to_array(key_state_head),
            entry_digest_2: to_array(entry_digest_2),
            signature: to_array(signature),
        })
    }

    /// The confirmation's 160 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; FOUNDING_CONFIRMATION_LEN] {
        let mut out = [0u8; FOUNDING_CONFIRMATION_LEN];
        out[..32].copy_from_slice(self.operator.as_bytes());
        out[32..64].copy_from_slice(&self.key_state_head);
        out[64..96].copy_from_slice(&self.entry_digest_2);
        out[96..].copy_from_slice(&self.signature);
        out
    }

    /// `founding_digest = SHA-256("SCP-CONTEXT-FOUNDING-OK-V1:" ‖
    /// genesis_hash ‖ operator ‖ key_state_head ‖ entry_digest_2)`.
    #[must_use]
    pub fn founding_digest(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(FOUNDING_OK_TAG);
        hasher.update(genesis_hash);
        hasher.update(self.operator.as_bytes());
        hasher.update(self.key_state_head);
        hasher.update(self.entry_digest_2);
        hasher.finalize().into()
    }

    /// Verifies the confirmation as log-anchored evidence for the context
    /// `genesis_hash` (§5.16.6 check 10, `09-security-model.md` §9.7.1):
    /// the operator's `#active` key `Current` at `key_state_head` of
    /// `operator_state`, read only when `operator_state` is the operator's,
    /// signs `founding_digest` in low-S form. A later rotation leaves it
    /// valid; a `Compromised` mark of that key anywhere on the chain refuses
    /// it, because check 10 counts confirmations no verifier first saw.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Key`], [`HeadRouteError::Signature`], and
    /// [`HeadRouteError::CompromisedActive`].
    pub fn verify_log_anchored(
        &self,
        genesis_hash: &[u8; 32],
        operator_state: &ResolvedState,
    ) -> Result<(), HeadRouteError> {
        match verify_anchored(
            operator_state,
            &self.operator,
            &self.key_state_head,
            &self.founding_digest(genesis_hash),
            &self.signature,
        )? {
            ActiveKeyStanding::Uncompromised => Ok(()),
            ActiveKeyStanding::Compromised { from } => {
                Err(HeadRouteError::CompromisedActive { from })
            }
        }
    }
}

/// The `N` bytes of `bytes`, which the caller split at `N`.
fn to_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

/// The one log-anchored check of a head-route record's `#active`
/// signature: the key `Current` at `key_state_head` of `state`, when `state`
/// is `signer`'s, verifies `signature` over `digest` in low-S form.
fn verify_anchored(
    state: &ResolvedState,
    signer: &Identifier,
    key_state_head: &[u8; 32],
    digest: &[u8; 32],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<ActiveKeyStanding, HeadRouteError> {
    let (key, standing) = match active_at(state, signer, key_state_head)
        .map_err(HeadRouteError::Key)?
    {
        AnchoredKey::Uncompromised(key) => (key, ActiveKeyStanding::Uncompromised),
        AnchoredKey::Compromised { key, from } => (key, ActiveKeyStanding::Compromised { from }),
    };
    verify_prehash_strict(&key, digest, signature).map_err(HeadRouteError::Signature)?;
    Ok(standing)
}

/// Reads `BE32(len(e)) ‖ e` where `e` is every byte left.
fn read_last_entry(reader: &mut Reader<'_>) -> Result<ReceivedChainEntry, HeadRouteError> {
    let len = reader
        .be32()
        .ok_or(HeadRouteError::Truncated(HeadRouteField::EntryLength))?;
    if usize::try_from(len).ok() != Some(reader.remaining()) {
        return Err(HeadRouteError::EntryLength(len));
    }
    ReceivedChainEntry::decode(reader.rest()).map_err(HeadRouteError::Entry)
}

/// Appends `BE32(len(e)) ‖ e`. A chain entry holds at most `MAX_OPERATORS`
/// record signatures, 2,684 bytes, so its length fits a `BE32`.
fn write_entry(out: &mut Vec<u8>, entry: &[u8]) {
    out.extend_from_slice(&u32::try_from(entry.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(entry);
}

/// The seal of every record at one context's head route: that context's
/// join-time key and genesis hash.
///
/// Each record kind's posting entry ([`super::record_carrier::CarrierRecord`])
/// fixes its label, so no caller pairs a record with another kind's label.
#[derive(Debug, Clone, Copy)]
pub struct HeadRouteSeal<'a>(JoinKeySeal<'a>);

impl<'a> HeadRouteSeal<'a> {
    /// The seal of the head route of the context whose join-time key is
    /// `key` and whose genesis hash is `genesis_hash`, which every seal
    /// binds as the AEAD additional data.
    #[must_use]
    pub const fn new(key: &'a JoinKey, genesis_hash: [u8; 32]) -> Self {
        Self(JoinKeySeal::new(key, genesis_hash))
    }

    /// The context's `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        self.0.genesis_hash()
    }

    /// Seals `plaintext` under `label` with a fresh salt.
    pub(crate) fn seal_under(
        &self,
        label: SealLabel,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JoinKeyError> {
        self.0.seal(label, plaintext)
    }

    /// Opens `sealed` under `label`.
    #[cfg(test)]
    pub(crate) fn open_under(
        &self,
        label: SealLabel,
        sealed: &[u8],
    ) -> Result<Vec<u8>, JoinKeyError> {
        self.0.open(label, sealed)
    }
}

/// The label of each part of evidence: EVIDENCE at the head route,
/// EVIDENCE-CHUNK per chunk.
pub(crate) const fn evidence_label(part: sealed::Part) -> SealLabel {
    match part {
        sealed::Part::Route => SealLabel::Evidence,
        sealed::Part::Chunk => SealLabel::EvidenceChunk,
    }
}

impl sealed::SealBlobs for HeadRouteSeal<'_> {
    fn seal(
        &self,
        _: sealed::Token,
        part: sealed::Part,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecordSealError> {
        self.0
            .seal(evidence_label(part), plaintext)
            .map_err(|_| RecordSealError)
    }

    fn open(
        &self,
        _: sealed::Token,
        part: sealed::Part,
        sealed: &[u8],
    ) -> Result<Vec<u8>, RecordSealError> {
        self.0
            .open(evidence_label(part), sealed)
            .map_err(|_| RecordSealError)
    }
}

impl RecordSeal<FoundingEvidenceKind> for HeadRouteSeal<'_> {}

#[cfg(test)]
mod tests;
