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
//!                         ‖ key_state_head ‖ signature (4,732) ‖ BE32(len(e)) ‖ e
//! ```
//!
//! Every decoder here compares each count and length with the bytes left
//! before it reads or allocates, accepts one encoding of each value, and
//! `encode` returns the bytes `decode` read. No error carries bytes from the
//! input.

use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositeError};
use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature, SignatureFieldError};
use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::acceptance::OperatorStates;
use super::chain::{ChainError, HostKeyStanding, ReceivedChainEntry};
use super::genesis::OperatorSet;
use super::host_assignment::{
    AssignmentList, AssignmentListError, AssignmentListField, HOST_ASSIGNMENT_LEN, HostAssignment,
    HostAssignmentError,
};
use super::join_key::{HEAD_ROUTE_LABELS, JoinKey, JoinKeyError, JoinKeySeal, SealLabel};
use super::record_carrier::{
    CarrierError, CarrierKind, CloseNoticeKind, EvidenceKind, Form, HeadCheck, HeadRefusal,
    OpenedLabel, OpenedPost, RecordSeal, RecordSealError, read_form, sealed,
};
use super::submission::{ItemBytes, ItemTooLong, check_item_len};
use crate::bytes::Reader;
use crate::crypto::anchored_key::{AnchoredKey, AnchoredKeyError, FreshState, active_at};

/// The domain separator of `head_digest`.
pub const HEAD_TAG: &[u8; 20] = b"SCP-CONTEXT-HEAD-V1:";

/// The domain separator of `founding_digest`.
pub const FOUNDING_OK_TAG: &[u8; 27] = b"SCP-CONTEXT-FOUNDING-OK-V1:";

/// The length of a founding confirmation: `operator`, `key_state_head`,
/// `entry_digest_2` and the 4,732-byte signature.
pub const FOUNDING_CONFIRMATION_LEN: usize = 32 + 32 + 32 + SCP_SIGNATURE_BYTES;

const _: () = assert!(FOUNDING_CONFIRMATION_LEN == 4828);

/// The length of a `reattest_post` (§5.16.5, "Head re-attestation"):
/// `BE64(position)`, `entry_digest`, `operator`, `key_state_head` and the
/// 4,732-byte signature.
pub const REATTEST_POST_LEN: usize = 8 + 32 + 32 + 32 + SCP_SIGNATURE_BYTES;

const _: () = assert!(REATTEST_POST_LEN == 4836);

/// The bytes of a head record before `BE32(len(e))`: `BE64(position)`,
/// `entry_digest`, `BE64(last_sent_sequence)`, `member`, `BE32(leaf_index)`,
/// `key_state_head` and the 4,732-byte signature.
pub const HEAD_RECORD_FIXED_LEN: usize = 8 + 32 + 8 + 32 + 4 + 32 + SCP_SIGNATURE_BYTES;

const _: () = assert!(HEAD_RECORD_FIXED_LEN == 4848);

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
    /// The 4,732-byte signature.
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
    /// The opened blob is a first blob (form 0x01) under the label of a kind
    /// that has no chunked form: a head record, a divergence post, a founding
    /// confirmation, a re-attestation post, a resubmission or a context
    /// misconduct attestation (§5.16.7, "Join-time key").
    #[error("a first blob under the label of a kind that travels in one blob")]
    FirstBlobOfSingleBlobKind,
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
    /// A close notice names no assignment, so no record signature of its
    /// entry can count (§5.16.6 check 11).
    #[error("a close notice names no assignment")]
    NoAssignments,
    /// An assignment does not decode.
    #[error("assignment: {0}")]
    Assignment(HostAssignmentError),
    /// A close notice's item is longer than `MAX_ITEM_BYTES`.
    #[error("item: {0}")]
    ItemTooLong(ItemTooLong),
    /// The signer's key could not be read from the key state handed in.
    #[error("signer key: {0}")]
    Key(AnchoredKeyError),
    /// The composite signature does not verify under the `#active` key's
    /// context string (`09-security-model.md` §9.5).
    #[error("signature: {0}")]
    Signature(CompositeError),
    /// A signature field breaks a rule of §9.5 "The signature field".
    #[error("signature field: {0}")]
    SignatureField(SignatureFieldError),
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
    /// `head_digest`, SHA-256 of [`Self::signed_preimage`].
    #[must_use]
    pub fn head_digest(&self) -> [u8; 32] {
        Sha256::digest(self.signed_preimage()).into()
    }

    /// The preimage of `head_digest`, the bytes the member's `#active` key
    /// signs under `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md` §9.5).
    #[must_use]
    pub fn signed_preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEAD_TAG.len() + 148);
        out.extend_from_slice(HEAD_TAG);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.position.to_be_bytes());
        out.extend_from_slice(&self.entry_digest);
        out.extend_from_slice(&self.last_sent_sequence.to_be_bytes());
        out.extend_from_slice(self.member.as_bytes());
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.key_state_head);
        out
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
    signature: ScpSignature,
    entry: ReceivedChainEntry,
}

impl HeadRecord {
    /// A head record of `fields`, signed with `signature`, carrying `entry`.
    #[must_use]
    pub const fn new(
        fields: HeadFields,
        signature: ScpSignature,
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
        let signature = read_signature(&mut reader)?;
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
        out.extend_from_slice(self.signature.as_bytes());
        write_entry(&mut out, &entry);
        out
    }

    /// The fields `head_digest` covers.
    #[must_use]
    pub const fn fields(&self) -> &HeadFields {
        &self.fields
    }

    /// The member's signature over the preimage of `head_digest`.
    #[must_use]
    pub const fn signature(&self) -> &ScpSignature {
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
    /// the preimage of `head_digest`. A later rotation of that key leaves the
    /// signature valid; a `Compromised` mark anywhere on the chain is named
    /// in the result, and the caller refuses it outside its own first-seen
    /// record.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Key`] with [`AnchoredKeyError::IdentityMismatch`]
    /// for another identity's state, before any key is read, or with
    /// [`AnchoredKeyError::StaleKeyState`] when `member_state` is not fresh
    /// at `now`, [`AnchoredKeyError::HeadNotOnChain`] or
    /// [`AnchoredKeyError::ActiveKey`]; and [`HeadRouteError::Signature`].
    pub fn verify_signature(
        &self,
        member_state: &ResolvedState,
        now: SystemTime,
    ) -> Result<ActiveKeyStanding, HeadRouteError> {
        verify_anchored(
            member_state,
            now,
            &self.fields.member,
            &self.fields.key_state_head,
            &self.fields.signed_preimage(),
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
/// Its `#active` key, `Current` at `key_state_head`, signs the preimage of
/// `founding_digest` over the context's `entry_digest_2`. Its fields are
/// public because every value of them is well formed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FoundingConfirmation {
    /// The confirming operator.
    pub operator: Identifier,
    /// The key-state head of the operator's log whose `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The `entry_digest` at position 2 the operator confirms.
    pub entry_digest_2: [u8; 32],
    /// The signature over the preimage of `founding_digest`.
    pub signature: ScpSignature,
}

impl FoundingConfirmation {
    /// Reads a founding confirmation.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Length`] unless `bytes` is exactly
    /// [`FOUNDING_CONFIRMATION_LEN`] bytes, and
    /// [`HeadRouteError::SignatureField`] for a malformed signature field.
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
            signature: ScpSignature::decode(signature).map_err(HeadRouteError::SignatureField)?,
        })
    }

    /// The confirmation's 4,828 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FOUNDING_CONFIRMATION_LEN);
        out.extend_from_slice(self.operator.as_bytes());
        out.extend_from_slice(&self.key_state_head);
        out.extend_from_slice(&self.entry_digest_2);
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// `founding_digest`, SHA-256 of [`Self::signed_preimage`].
    #[must_use]
    pub fn founding_digest(&self, genesis_hash: &[u8; 32]) -> [u8; 32] {
        Sha256::digest(self.signed_preimage(genesis_hash)).into()
    }

    /// `"SCP-CONTEXT-FOUNDING-OK-V1:" ‖ genesis_hash ‖ operator ‖
    /// key_state_head ‖ entry_digest_2`, the bytes the operator's `#active`
    /// key signs under `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md`
    /// §9.5).
    #[must_use]
    pub fn signed_preimage(&self, genesis_hash: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(FOUNDING_OK_TAG.len() + 128);
        out.extend_from_slice(FOUNDING_OK_TAG);
        out.extend_from_slice(genesis_hash);
        out.extend_from_slice(self.operator.as_bytes());
        out.extend_from_slice(&self.key_state_head);
        out.extend_from_slice(&self.entry_digest_2);
        out
    }

    /// Verifies the confirmation as log-anchored evidence for the context
    /// `genesis_hash` (§5.16.6 check 10, `09-security-model.md` §9.7.1):
    /// the operator's `#active` key `Current` at `key_state_head` of
    /// `operator_state`, read only when `operator_state` is the operator's,
    /// signs the preimage of `founding_digest`. A later rotation leaves it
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
        now: SystemTime,
    ) -> Result<(), HeadRouteError> {
        match verify_anchored(
            operator_state,
            now,
            &self.operator,
            &self.key_state_head,
            &self.signed_preimage(genesis_hash),
            &self.signature,
        )? {
            ActiveKeyStanding::Uncompromised => Ok(()),
            ActiveKeyStanding::Compromised { from } => {
                Err(HeadRouteError::CompromisedActive { from })
            }
        }
    }
}

/// The length of a close notice's `leaf_key`: the 32-byte AES-256-GCM key
/// of the governance leaf block (`07-trust-validation-and-capabilities.md`
/// §7.3.1.1, "Encryption").
pub const CLOSE_NOTICE_LEAF_KEY_LEN: usize = 32;

/// What a close notice is built from (§5.16.7, "Close notice").
pub struct CloseNoticeConfig<'a> {
    /// The closing Commit's chain entry with its full record-signature set.
    pub entry: ReceivedChainEntry,
    /// The closing Commit's item, whose item hash `entry` names.
    pub item: ItemBytes<'a>,
    /// The sending epoch's governance leaf key, which opens only the
    /// closing Commit's leaf block.
    pub leaf_key: Zeroizing<[u8; CLOSE_NOTICE_LEAF_KEY_LEN]>,
    /// The committer's leaf index in the sending epoch.
    pub sender_leaf_index: u32,
    /// The assignment in force at `entry`'s position for each operator that
    /// signed it, in strictly ascending byte order of operators.
    pub assignments: Vec<HostAssignment>,
}

/// A close notice (§5.16.7, "Close notice"):
///
/// ```text
/// close_notice = BE32(len(e)) ‖ e ‖ BE32(len(i)) ‖ i ‖ leaf_key (32) ‖ BE32(sender_leaf_index)
///                ‖ BE32(m) ‖ m × assignment
/// ```
///
/// A sender builds one with [`CloseNotice::new`] and posts it. A reader gets
/// one only from [`CloseNoticeCheck::check`], which takes the
/// [`ReceivedCloseNotice`] read from a blob, so every notice a reader holds
/// has passed the signer count of §5.16.6 check 11. The rest of check 11,
/// the comparison of `i`'s item hash with `e` included, is RCTX-036's. It
/// holds `leaf_key` in a `Zeroizing` buffer, so it has no `Clone`, and its
/// `Debug` prints no key byte.
pub struct CloseNotice {
    entry: ReceivedChainEntry,
    item: Vec<u8>,
    leaf_key: Zeroizing<[u8; CLOSE_NOTICE_LEAF_KEY_LEN]>,
    sender_leaf_index: u32,
    assignments: AssignmentList,
}

impl std::fmt::Debug for CloseNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloseNotice")
            .field("position", &self.entry.fields().position)
            .field("item_len", &self.item.len())
            .field("sender_leaf_index", &self.sender_leaf_index)
            .field("assignments", &self.assignments.as_slice().len())
            .finish_non_exhaustive()
    }
}

impl CloseNotice {
    /// A close notice of `config`.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::NoAssignments`] for no assignment,
    /// [`HeadRouteError::TooManyAssignments`] past `MAX_OPERATORS`
    /// assignments, and [`HeadRouteError::AssignmentOrder`] unless their
    /// operators stand in strictly ascending byte order.
    pub fn new(config: CloseNoticeConfig<'_>) -> Result<Self, HeadRouteError> {
        let assignments = AssignmentList::new(config.assignments).map_err(list_error)?;
        Ok(Self {
            entry: config.entry,
            item: config.item.as_slice().to_vec(),
            leaf_key: config.leaf_key,
            sender_leaf_index: config.sender_leaf_index,
            assignments,
        })
    }

    /// Reads a close notice. Only this crate reads one into a
    /// `CloseNotice`; a caller reads it through [`ReceivedCloseNotice`].
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Truncated`] naming the field the bytes end in, `e`
    /// included when `len(e)` runs past the bytes; [`HeadRouteError::Entry`]
    /// for `e`; [`HeadRouteError::ItemTooLong`] for `len(i)` past
    /// `MAX_ITEM_BYTES`, before any item byte is read;
    /// [`HeadRouteError::NoAssignments`] for `m` of 0 and
    /// [`HeadRouteError::TooManyAssignments`] for `m` past `MAX_OPERATORS`,
    /// each before any assignment byte is read;
    /// [`HeadRouteError::Assignment`]; [`HeadRouteError::AssignmentOrder`];
    /// and [`HeadRouteError::TrailingBytes`].
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, HeadRouteError> {
        let mut reader = Reader::new(bytes);
        let entry_len = reader
            .be32()
            .ok_or(HeadRouteError::Truncated(HeadRouteField::EntryLength))?;
        let entry_bytes = usize::try_from(entry_len)
            .ok()
            .and_then(|len| reader.take(len))
            .ok_or(HeadRouteError::Truncated(HeadRouteField::Entry))?;
        let entry = ReceivedChainEntry::decode(entry_bytes).map_err(HeadRouteError::Entry)?;
        let item_len = reader
            .be32()
            .ok_or(HeadRouteError::Truncated(HeadRouteField::ItemLength))?;
        let item_len = usize::try_from(item_len)
            .map_err(|_| HeadRouteError::ItemTooLong(ItemTooLong(usize::MAX)))?;
        check_item_len(item_len).map_err(HeadRouteError::ItemTooLong)?;
        let item = reader
            .take(item_len)
            .ok_or(HeadRouteError::Truncated(HeadRouteField::Item))?
            .to_vec();
        let leaf_key = Zeroizing::new(
            reader
                .array()
                .ok_or(HeadRouteError::Truncated(HeadRouteField::LeafKey))?,
        );
        let sender_leaf_index = reader
            .be32()
            .ok_or(HeadRouteError::Truncated(HeadRouteField::SenderLeafIndex))?;
        let assignments = AssignmentList::read(&mut reader).map_err(list_error)?;
        if reader.remaining() != 0 {
            return Err(HeadRouteError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            entry,
            item,
            leaf_key,
            sender_leaf_index,
            assignments,
        })
    }

    /// The notice's bytes, in a wiping buffer, because they hold
    /// `leaf_key`.
    #[must_use]
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let entry = self.entry.encode();
        let assignments = self.assignment_field();
        let mut out = Zeroizing::new(Vec::with_capacity(
            4 + entry.len()
                + 4
                + self.item.len()
                + CLOSE_NOTICE_LEAF_KEY_LEN
                + 4
                + assignments.len(),
        ));
        write_entry(&mut out, &entry);
        // `new` and `decode` bound the item by `MAX_ITEM_BYTES`, which fits a `BE32`.
        out.extend_from_slice(
            &u32::try_from(self.item.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        out.extend_from_slice(&self.item);
        out.extend_from_slice(self.leaf_key.as_ref());
        out.extend_from_slice(&self.sender_leaf_index.to_be_bytes());
        out.extend_from_slice(&assignments);
        out
    }

    /// `BE32(m) ‖ m × assignment`, the second field of the notice's `A`.
    pub(crate) fn assignment_field(&self) -> Vec<u8> {
        self.assignments.encode()
    }

    /// The closing Commit's chain entry `e`.
    #[must_use]
    pub const fn entry(&self) -> &ReceivedChainEntry {
        &self.entry
    }

    /// The closing Commit's item `i`.
    #[must_use]
    pub fn item(&self) -> &[u8] {
        &self.item
    }

    /// The sending epoch's governance leaf key.
    #[must_use]
    pub fn leaf_key(&self) -> &[u8; CLOSE_NOTICE_LEAF_KEY_LEN] {
        &self.leaf_key
    }

    /// The committer's leaf index in the sending epoch.
    #[must_use]
    pub const fn sender_leaf_index(&self) -> u32 {
        self.sender_leaf_index
    }

    /// The assignments, in strictly ascending byte order of operators.
    #[must_use]
    pub fn assignments(&self) -> &[HostAssignment] {
        self.assignments.as_slice()
    }
}

/// A close notice read from a blob, in one blob or reassembled from chunks,
/// before its signers are counted.
///
/// No public item on it returns or prints a byte of the notice: its `Debug`
/// prints the type name only, and it has no field accessor and no `encode`.
/// The one way from it to a [`CloseNotice`] is [`CloseNoticeCheck::check`],
/// so the single-blob and the chunked path pass one signer count:
///
/// ```compile_fail,E0599
/// use scp_protocol::context::head_route::ReceivedCloseNotice;
/// fn key(notice: &ReceivedCloseNotice) -> &[u8; 32] {
///     notice.leaf_key()
/// }
/// ```
///
/// ```compile_fail,E0599
/// use scp_protocol::context::head_route::ReceivedCloseNotice;
/// fn bytes(notice: &ReceivedCloseNotice) -> Vec<u8> {
///     notice.encode().to_vec()
/// }
/// ```
///
/// ```
/// use scp_protocol::context::head_route::{
///     CloseNotice, CloseNoticeCheck, HeadRouteError, ReceivedCloseNotice,
/// };
/// fn key(check: &CloseNoticeCheck<'_>, notice: ReceivedCloseNotice) -> Result<[u8; 32], HeadRouteError> {
///     let notice: CloseNotice = check.check(notice)?;
///     Ok(*notice.leaf_key())
/// }
/// ```
pub struct ReceivedCloseNotice(CloseNotice);

impl std::fmt::Debug for ReceivedCloseNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivedCloseNotice")
            .finish_non_exhaustive()
    }
}

impl ReceivedCloseNotice {
    /// Reads a close notice's bytes: the `R` a chunked read's
    /// [`super::record_carrier::AuthorizedHead::finish`] returns. The
    /// head-route reader reads a notice in one blob itself.
    ///
    /// # Errors
    ///
    /// The errors of [`CloseNotice`]'s decoder: [`HeadRouteError::Truncated`],
    /// [`HeadRouteError::Entry`], [`HeadRouteError::ItemTooLong`],
    /// [`HeadRouteError::NoAssignments`],
    /// [`HeadRouteError::TooManyAssignments`],
    /// [`HeadRouteError::Assignment`], [`HeadRouteError::AssignmentOrder`]
    /// and [`HeadRouteError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, HeadRouteError> {
        CloseNotice::decode(bytes).map(Self)
    }
}

/// Maps an assignment-list error into the close notice's own: an
/// operator out of order and an operator twice are one refusal here.
const fn list_error(e: AssignmentListError) -> HeadRouteError {
    match e {
        AssignmentListError::Empty => HeadRouteError::NoAssignments,
        AssignmentListError::TooMany(m) => HeadRouteError::TooManyAssignments(m),
        AssignmentListError::Order | AssignmentListError::DuplicateOperator => {
            HeadRouteError::AssignmentOrder
        }
        AssignmentListError::Truncated(AssignmentListField::Count) => {
            HeadRouteError::Truncated(HeadRouteField::AssignmentCount)
        }
        AssignmentListError::Truncated(AssignmentListField::Assignment) => {
            HeadRouteError::Truncated(HeadRouteField::Assignment)
        }
        AssignmentListError::TrailingBytes(n) => HeadRouteError::TrailingBytes(n),
        AssignmentListError::Assignment(e) => HeadRouteError::Assignment(e),
    }
}

/// The two fields of a close notice's `A`, `e` and `BE32(m) ‖ m ×
/// assignment`, as slices of the reassembled `R`, or `None` when `R` does
/// not frame as a close notice. The carrier compares them with the first
/// blob's `A` without holding `R` twice; the caller decodes `R` after.
pub(crate) fn close_notice_head_fields(record: &[u8]) -> Option<[&[u8]; 2]> {
    let mut reader = Reader::new(record);
    let entry = reader.var()?;
    reader.var()?;
    reader.take(CLOSE_NOTICE_LEAF_KEY_LEN + 4)?;
    let assignments = reader.rest();
    let count = usize::try_from(u32::from_be_bytes(*assignments.first_chunk::<4>()?)).ok()?;
    (assignments.len() == HOST_ASSIGNMENT_LEN.checked_mul(count)?.checked_add(4)?)
        .then_some([entry, assignments])
}

/// A close notice's check on `A` before any chunk.
///
/// Source: §5.16.7, "Records larger than one blob", and §5.16.6 check 11's
/// signature part: `e` names the
/// reader's `genesis_hash`; the assignments stand in strictly ascending
/// byte order of operators; and `e`'s record signatures come from at least
/// `operator_threshold` distinct operators of the reader's baseline
/// `operator_set`, each verifying as log-anchored evidence under the host
/// key the notice's assignment for its operator names. A signature whose
/// host key its operator's log marks `Compromised` is not counted, because
/// the reader did not first see the notice (§5.16.5, "Attribution").
#[derive(Debug, Clone, Copy)]
pub struct CloseNoticeCheck<'a> {
    /// The reader's context's `genesis_hash`.
    pub genesis_hash: [u8; 32],
    /// The reader's baseline operator set.
    pub operator_set: &'a OperatorSet,
    /// The reader's adopted key state of each operator.
    pub operator_states: &'a OperatorStates,
    /// The verifier's current time, at which each operator state must be
    /// fresh (`09-security-model.md` §9.7.1, log-anchored class).
    pub now: SystemTime,
}

impl CloseNoticeCheck<'_> {
    /// Counts a received notice's signers and, when they reach the
    /// threshold, yields the notice: the one way a reader reaches a close
    /// notice's fields (§5.16.6 check 11's signature part). A first blob's
    /// `A` meets the same count through this check's [`HeadCheck`].
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::OtherContext`] and
    /// [`HeadRouteError::BelowThreshold`].
    pub fn check(&self, notice: ReceivedCloseNotice) -> Result<CloseNotice, HeadRouteError> {
        let ReceivedCloseNotice(notice) = notice;
        self.check_signers(notice.entry(), &notice.assignments)?;
        Ok(notice)
    }

    /// The one signer count, on `e` and the notice's assignments, whose
    /// order [`AssignmentList`] holds.
    fn check_signers(
        &self,
        entry: &ReceivedChainEntry,
        assignments: &AssignmentList,
    ) -> Result<(), HeadRouteError> {
        if entry.fields().genesis_hash != self.genesis_hash {
            return Err(HeadRouteError::OtherContext);
        }
        let mut counted: Vec<Identifier> = Vec::new();
        for sig in entry.signatures() {
            if counted.contains(&sig.operator)
                || !self.operator_set.operators().contains(&sig.operator)
            {
                continue;
            }
            let Some(assignment) = assignments
                .as_slice()
                .iter()
                .find(|assignment| assignment.operator == sig.operator)
            else {
                continue;
            };
            let Some(state) = self.operator_states.get(&sig.operator) else {
                continue;
            };
            if assignment.host_key_id == sig.host_key_id
                && sig
                    .verify_log_anchored(entry, state, self.now)
                    .is_ok_and(|counted| counted.standing() == HostKeyStanding::Uncompromised)
            {
                counted.push(sig.operator);
            }
        }
        let count = u32::try_from(counted.len()).unwrap_or(u32::MAX);
        let threshold = self.operator_set.operator_threshold();
        if count < threshold {
            return Err(HeadRouteError::BelowThreshold {
                counted: count,
                threshold,
            });
        }
        Ok(())
    }
}

impl sealed::CheckHead for CloseNoticeCheck<'_> {
    fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
        let [entry, assignments] = head_fields else {
            return Err(HeadRefusal);
        };
        let entry = ReceivedChainEntry::decode(entry).map_err(|_| HeadRefusal)?;
        let assignments = AssignmentList::decode_exact(assignments).map_err(|_| HeadRefusal)?;
        self.check_signers(&entry, &assignments)
            .map_err(|_| HeadRefusal)
    }
}

impl HeadCheck<CloseNoticeKind> for CloseNoticeCheck<'_> {}

/// An operator's `reattest_post` (§5.16.5, "Head re-attestation").
///
/// It carries the operator's signature over the head re-attestation of the
/// entry `entry_digest` at `position`. Its fields are public because every
/// value of them is well formed; RCTX-011 assembles it; RCTX-034 signs it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReattestPost {
    /// The re-attested entry's position.
    pub position: u64,
    /// The re-attested entry's `entry_digest`.
    pub entry_digest: [u8; 32],
    /// The signing operator.
    pub operator: Identifier,
    /// The key-state head of the operator's log whose `#active` key signs.
    pub key_state_head: [u8; 32],
    /// The signature over the preimage of the head re-attestation digest.
    pub signature: ScpSignature,
}

impl ReattestPost {
    /// Reads a `reattest_post`.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::Length`] unless `bytes` is exactly
    /// [`REATTEST_POST_LEN`] bytes, and
    /// [`HeadRouteError::SignatureField`] for a malformed signature field.
    pub fn decode(bytes: &[u8]) -> Result<Self, HeadRouteError> {
        let bytes: &[u8; REATTEST_POST_LEN] =
            bytes.try_into().map_err(|_| HeadRouteError::Length {
                expected: REATTEST_POST_LEN,
                found: bytes.len(),
            })?;
        let (position, rest) = bytes.split_at(8);
        let (entry_digest, rest) = rest.split_at(32);
        let (operator, rest) = rest.split_at(32);
        let (key_state_head, signature) = rest.split_at(32);
        Ok(Self {
            position: u64::from_be_bytes(to_array(position)),
            entry_digest: to_array(entry_digest),
            operator: Identifier::from_bytes(to_array(operator)),
            key_state_head: to_array(key_state_head),
            signature: ScpSignature::decode(signature).map_err(HeadRouteError::SignatureField)?,
        })
    }

    /// The post's 4,836 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REATTEST_POST_LEN);
        out.extend_from_slice(&self.position.to_be_bytes());
        out.extend_from_slice(&self.entry_digest);
        out.extend_from_slice(self.operator.as_bytes());
        out.extend_from_slice(&self.key_state_head);
        out.extend_from_slice(self.signature.as_bytes());
        out
    }
}

/// A blob read at a head route: the record of the one label that opened it.
#[derive(Debug)]
pub enum HeadRouteRecord {
    /// A head record, under `SCP-CONTEXT-HEAD-SEAL-V1`.
    Head(HeadRecord),
    /// A divergence post, under `SCP-CONTEXT-DIVERGENCE-SEAL-V1`.
    Divergence(DivergencePost),
    /// A founding confirmation, under `SCP-CONTEXT-FOUNDING-SEAL-V1`.
    Founding(FoundingConfirmation),
    /// A close notice in one blob, under `SCP-CONTEXT-CLOSE-SEAL-V1`, whose
    /// signers [`CloseNoticeCheck::check`] counts.
    Close(ReceivedCloseNotice),
    /// A close notice's first blob, under `SCP-CONTEXT-CLOSE-SEAL-V1`, which
    /// only `CarrierRead::CloseNotice` reads.
    CloseFirst(OpenedPost),
    /// A `reattest_post`, under `SCP-CONTEXT-REATTEST-SEAL-V1`.
    Reattest(ReattestPost),
    /// The opened `R` of a resubmission post, under
    /// `SCP-CONTEXT-RESUBMIT-SEAL-V1`; RCTX-037 decodes it.
    Resubmission(Vec<u8>),
    /// The opened `R` of a context misconduct attestation, under
    /// `SCP-CONTEXT-MISCONDUCT-SEAL-V1`; RCTX-061 decodes it.
    Misconduct(Vec<u8>),
    /// An opened evidence blob, single or first, under
    /// `SCP-CONTEXT-EVIDENCE-SEAL-V1`, which only `CarrierRead::Evidence`
    /// reads, taking the row from the `tag` that begins it.
    Evidence(OpenedPost),
}

/// The one label under which `open` opens a blob, from all eight
/// head-route labels tried with no early exit, with the plaintext it opened
/// to (§5.16.7, "Join-time key").
///
/// # Errors
///
/// [`HeadRouteError::Seal`] for an open that fails before its tag is
/// checked, [`HeadRouteError::NoLabelOpens`] and
/// [`HeadRouteError::SeveralLabelsOpen`].
fn select_label(
    mut open: impl FnMut(SealLabel) -> Result<Vec<u8>, JoinKeyError>,
) -> Result<(SealLabel, Zeroizing<Vec<u8>>), HeadRouteError> {
    let mut opened: Option<(SealLabel, Zeroizing<Vec<u8>>)> = None;
    let mut count = 0usize;
    let mut refusal = None;
    for label in HEAD_ROUTE_LABELS {
        match open(label) {
            Ok(plaintext) => {
                count += 1;
                opened = Some((label, Zeroizing::new(plaintext)));
            }
            Err(JoinKeyError::Open) => {}
            Err(error) => refusal = refusal.or(Some(error)),
        }
    }
    if let Some(error) = refusal {
        return Err(HeadRouteError::Seal(error));
    }
    match (count, opened) {
        (1, Some(opened)) => Ok(opened),
        (0, _) | (_, None) => Err(HeadRouteError::NoLabelOpens),
        _ => Err(HeadRouteError::SeveralLabelsOpen),
    }
}

/// Reads the plaintext that opened under `label` as that label's kind, by
/// the carrier's form rule: `0x00 ‖ R` for every kind, or a first blob for
/// evidence and a close notice, the two kinds the carrier table names here.
fn read_opened(
    genesis_hash: [u8; 32],
    label: SealLabel,
    opened: Zeroizing<Vec<u8>>,
) -> Result<HeadRouteRecord, HeadRouteError> {
    let form = read_form(&opened).map_err(HeadRouteError::Form)?;
    let record = match (label, form) {
        (SealLabel::Evidence, _) => {
            return Ok(HeadRouteRecord::Evidence(OpenedPost::new(
                OpenedLabel::Evidence,
                opened,
            )));
        }
        (SealLabel::Close, Form::First(_)) => {
            return Ok(HeadRouteRecord::CloseFirst(OpenedPost::new(
                OpenedLabel::Close,
                opened,
            )));
        }
        (_, Form::First(_)) => return Err(HeadRouteError::FirstBlobOfSingleBlobKind),
        (_, Form::Single(record)) => record,
    };
    Ok(match label {
        SealLabel::Head => HeadRouteRecord::Head(HeadRecord::decode(genesis_hash, record)?),
        SealLabel::Divergence => HeadRouteRecord::Divergence(DivergencePost::decode(record)?),
        SealLabel::Founding => HeadRouteRecord::Founding(FoundingConfirmation::decode(record)?),
        SealLabel::Close => HeadRouteRecord::Close(ReceivedCloseNotice::decode(record)?),
        SealLabel::Reattest => HeadRouteRecord::Reattest(ReattestPost::decode(record)?),
        SealLabel::Resubmit => HeadRouteRecord::Resubmission(record.to_vec()),
        SealLabel::Misconduct => HeadRouteRecord::Misconduct(record.to_vec()),
        // `select_label` tries head-route labels only; the evidence label
        // returned above.
        SealLabel::Evidence | SealLabel::EvidenceChunk | SealLabel::CloseChunk => {
            return Err(HeadRouteError::NoLabelOpens);
        }
    })
}

/// The `N` bytes of `bytes`, which the caller split at `N`.
fn to_array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

/// The one log-anchored check of a head-route record's `#active`
/// signature: the composite key `Current` at `key_state_head` of `state`,
/// when `state` is `signer`'s, verifies `signature` over the whole
/// `preimage` under `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md` §9.5).
fn verify_anchored(
    state: &ResolvedState,
    now: SystemTime,
    signer: &Identifier,
    key_state_head: &[u8; 32],
    preimage: &[u8],
    signature: &ScpSignature,
) -> Result<ActiveKeyStanding, HeadRouteError> {
    let (key, standing) = match FreshState::check(state, now)
        .and_then(|fresh| active_at(&fresh, signer, key_state_head))
        .map_err(HeadRouteError::Key)?
    {
        AnchoredKey::Uncompromised(key) => (key, ActiveKeyStanding::Uncompromised),
        AnchoredKey::Compromised { key, from } => (key, ActiveKeyStanding::Compromised { from }),
    };
    composite::verify(
        &key,
        preimage,
        SignatureContext::Active,
        signature.signature(),
    )
    .map_err(HeadRouteError::Signature)?;
    Ok(standing)
}

/// Reads one 4,732-byte signature field.
fn read_signature(reader: &mut Reader<'_>) -> Result<ScpSignature, HeadRouteError> {
    let field = reader
        .take(SCP_SIGNATURE_BYTES)
        .ok_or(HeadRouteError::Truncated(HeadRouteField::Signature))?;
    ScpSignature::decode(field).map_err(HeadRouteError::SignatureField)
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
/// record signatures, at most 38,732 bytes (`09-security-model.md`
/// §9.18.11), so its length fits a `BE32`.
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

    /// Reads a blob found at the context's head route (§5.16.7, "Join-time
    /// key"): it opens `sealed` under all eight head-route labels, keeps the
    /// blob only when exactly one opens it, reads the plaintext's form, and
    /// decodes `R` as that label's kind.
    ///
    /// # Errors
    ///
    /// [`HeadRouteError::NoLabelOpens`] and
    /// [`HeadRouteError::SeveralLabelsOpen`], each a blob the reader
    /// discards; [`HeadRouteError::Seal`] for bytes too short to be sealed;
    /// [`HeadRouteError::Form`] for a plaintext that breaks the form rule;
    /// [`HeadRouteError::FirstBlobOfSingleBlobKind`] for a first blob under
    /// the label of a kind that travels in one blob; and the kind's
    /// decoder's error.
    pub fn open_head_route_blob(&self, sealed: &[u8]) -> Result<HeadRouteRecord, HeadRouteError> {
        let (label, opened) = select_label(|label| self.0.open(label, sealed))?;
        read_opened(*self.genesis_hash(), label, opened)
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

/// The label of each part of a carried kind at the head route: EVIDENCE at
/// the route and EVIDENCE-CHUNK per chunk for evidence of every tag
/// (founding, drop and observation), CLOSE and
/// CLOSE-CHUNK for a close notice. An invitation bundle travels under its
/// own HPKE seal (§5.12.3.1), never under a join-time key.
pub(crate) const fn carried_label(
    kind: CarrierKind,
    part: sealed::Part,
) -> Result<SealLabel, RecordSealError> {
    match (kind, part) {
        (
            CarrierKind::FoundingEvidence
            | CarrierKind::DropEvidence
            | CarrierKind::ObservationEvidence,
            sealed::Part::Route,
        ) => Ok(SealLabel::Evidence),
        (
            CarrierKind::FoundingEvidence
            | CarrierKind::DropEvidence
            | CarrierKind::ObservationEvidence,
            sealed::Part::Chunk,
        ) => Ok(SealLabel::EvidenceChunk),
        (CarrierKind::CloseNotice, sealed::Part::Route) => Ok(SealLabel::Close),
        (CarrierKind::CloseNotice, sealed::Part::Chunk) => Ok(SealLabel::CloseChunk),
        (CarrierKind::InvitationBundle, _) => Err(RecordSealError),
    }
}

impl sealed::SealBlobs for HeadRouteSeal<'_> {
    fn seal(
        &self,
        _: sealed::Token,
        kind: CarrierKind,
        part: sealed::Part,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, RecordSealError> {
        self.0
            .seal(carried_label(kind, part)?, plaintext)
            .map_err(|_| RecordSealError)
    }

    fn open(
        &self,
        _: sealed::Token,
        kind: CarrierKind,
        part: sealed::Part,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, RecordSealError> {
        self.0
            .open(carried_label(kind, part)?, sealed)
            .map(Zeroizing::new)
            .map_err(|_| RecordSealError)
    }
}

impl RecordSeal<EvidenceKind> for HeadRouteSeal<'_> {}
impl RecordSeal<CloseNoticeKind> for HeadRouteSeal<'_> {}

#[cfg(test)]
mod tests;
