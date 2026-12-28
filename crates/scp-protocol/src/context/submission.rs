//! The submission a member client sends its running context, and the
//! 99-byte header `ad` its `MLSMessage` authenticates.
//!
//! Source: `05-contexts.md` §5.16.5 "Submission":
//!
//! ```text
//! ad              = "SCP-SUBMIT-AD-V1:" ‖ BE8(kind) ‖ BE8(class) ‖ BE64(head_position) ‖ head_entry_digest (32)
//!                   ‖ BE64(sender_seq) ‖ side_hash (32)
//! submission      = BE8(1) ‖ BE8(kind) ‖ BE8(class) ‖ genesis_hash (32) ‖ sender (32) ‖ BE32(leaf_index)
//!                   ‖ BE64(sender_seq) ‖ BE32(len(side)) ‖ side ‖ BE32(len(mls)) ‖ mls
//! submission_hash = SHA-256(submission)
//! ```
//!
//! Every decoder in this module compares each length with the bytes left
//! before it reads a field or copies one, so a length prefix larger than its
//! input returns a typed error and allocates nothing. A decoder accepts one
//! byte string per value: a fixed `version`, exact length prefixes and no
//! byte after the last field, so [`Submission::encode`] of a decoded value
//! returns the bytes it decoded. Every error this module returns is a
//! malformed submission, which a running context refuses with reason 11
//! ([`SubmissionError::refusal_reason`]).

use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::ResolvedState;
use sha2::{Digest, Sha256};

use super::genesis::VerifiedGenesis;
use super::refusal_reason::RefusalReason;
use crate::bytes::{Reader, be32_len, put_var};

mod kind;
mod mls_header;
mod side;
mod subscriber;

use kind::SubmissionPairing;
pub use kind::{AdKind, CommitClass, ItemKind, SubmissionKind};
pub use mls_header::{MlsContentType, MlsFraming, MlsHeaderError, MlsMessageHeader, MlsSender};
pub use side::{CommitSide, ReseatRequest, SideError, SideField};
pub use subscriber::{
    SUBSCRIBER_SUBMIT_TAG, SubscriberEnvelope, SubscriberEnvelopeFields, SubscriberSignatureError,
    UnsignedSubscriberEnvelope,
};

/// The longest submission or context-leaf item a running context accepts
/// and a member keeps (`09-security-model.md` §9.18.11; `05-contexts.md`
/// §5.16.5 "Submission").
///
/// `MAX_EVIDENCE_CHUNKS` × `MAX_RECORD_CHUNK_BYTES` less the 155,305 bytes
/// a drop proof carries beside its item: 1,048,291,671 bytes.
pub const MAX_ITEM_BYTES: usize = 1_048_291_671;

/// An item longer than [`MAX_ITEM_BYTES`]; it carries the item's length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("item of {0} bytes exceeds MAX_ITEM_BYTES")]
pub struct ItemTooLong(pub usize);

impl From<ItemTooLong> for SubmissionError {
    fn from(error: ItemTooLong) -> Self {
        Self::TooLong(error.0)
    }
}

/// The one comparison of a length with [`MAX_ITEM_BYTES`]; only
/// [`ItemBytes::new`], `ItemBuf::new`, `ItemBuf::output`, the close-notice
/// decoder, and the context-record decoder's phase-payload and
/// baseline-field length prefixes, each before it reads a byte the length
/// counts, the baseline body's check of its own kind-0x11 item length, and
/// [`submission_len`], call it.
pub(crate) const fn check_item_len(len: usize) -> Result<(), ItemTooLong> {
    if len > MAX_ITEM_BYTES {
        return Err(ItemTooLong(len));
    }
    Ok(())
}

/// The length of the submission whose `side` is `side_len` bytes and whose
/// `mls` is `mls_len` bytes (§5.16.5 "Submission").
///
/// A member client refuses a submission it would build before it builds
/// it. A sum past
/// `usize::MAX` counts as `usize::MAX` bytes.
///
/// # Errors
///
/// [`ItemTooLong`] for a submission longer than [`MAX_ITEM_BYTES`], which
/// a running context refuses with reason 11.
pub const fn submission_len(side_len: usize, mls_len: usize) -> Result<usize, ItemTooLong> {
    let len = match SUBMISSION_FIXED_LEN.checked_add(side_len) {
        Some(with_side) => match with_side.checked_add(mls_len) {
            Some(len) => len,
            None => usize::MAX,
        },
        None => usize::MAX,
    };
    match check_item_len(len) {
        Ok(()) => Ok(len),
        Err(error) => Err(error),
    }
}

/// Bytes no longer than [`MAX_ITEM_BYTES`], the only input an item decoder
/// takes.
///
/// §5.16.5 "Submission": a running context refuses, and every member
/// rejects, a submission or a context leaf's item longer than the bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ItemBytes<'a>(&'a [u8]);

impl<'a> ItemBytes<'a> {
    /// Takes `bytes` as an item.
    ///
    /// # Errors
    ///
    /// [`ItemTooLong`] for bytes longer than [`MAX_ITEM_BYTES`].
    pub const fn new(bytes: &'a [u8]) -> Result<Self, ItemTooLong> {
        match check_item_len(bytes.len()) {
            Ok(()) => Ok(Self(bytes)),
            Err(error) => Err(error),
        }
    }

    /// The item's bytes.
    #[must_use]
    pub const fn as_slice(&self) -> &'a [u8] {
        self.0
    }
}

/// An encoded item no longer than [`MAX_ITEM_BYTES`], the only output an
/// item encoder returns, so no producer builds an item a receiver refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemBuf(Vec<u8>);

impl ItemBuf {
    /// The empty output buffer of an encoder whose item is `parts` long in
    /// total, allocated only after that length passes [`check_item_len`],
    /// so an over-length item is refused before its bytes are copied. A
    /// sum past `usize::MAX` is refused as `usize::MAX` bytes.
    pub(crate) fn output(parts: &[usize]) -> Result<Vec<u8>, ItemTooLong> {
        let len = parts
            .iter()
            .try_fold(0usize, |sum, &part| sum.checked_add(part))
            .unwrap_or(usize::MAX);
        check_item_len(len)?;
        Ok(Vec::with_capacity(len))
    }

    /// Takes `bytes` as an encoded item.
    pub(crate) fn new(bytes: Vec<u8>) -> Result<Self, ItemTooLong> {
        check_item_len(bytes.len())?;
        Ok(Self(bytes))
    }

    /// The item as decoder input.
    #[must_use]
    pub fn as_item(&self) -> ItemBytes<'_> {
        ItemBytes(&self.0)
    }

    /// The item's bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The item's bytes, owned.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

/// The domain separator that opens `ad`.
pub const SUBMIT_AD_TAG: &[u8; 17] = b"SCP-SUBMIT-AD-V1:";

/// The length of `ad`: the 17-byte separator, `kind`, `class`,
/// `head_position`, `head_entry_digest`, `sender_seq` and `side_hash`.
pub const SUBMIT_AD_LEN: usize = 99;

const _: () = assert!(SUBMIT_AD_TAG.len() + 1 + 1 + 8 + 32 + 8 + 32 == SUBMIT_AD_LEN);

/// The `version` byte every submission opens with.
pub const SUBMISSION_VERSION: u8 = 1;

/// The bytes of a submission outside `side` and `mls`: `version`, `kind`,
/// `class`, `genesis_hash`, `sender`, `leaf_index`, `sender_seq` and the
/// two `BE32` lengths.
const SUBMISSION_FIXED_LEN: usize = 1 + 1 + 1 + 32 + 32 + 4 + 8 + 4 + 4;

const _: () = assert!(SUBMISSION_FIXED_LEN == 87);

/// The length of a Commit's governance leaf block.
///
/// `07-trust-validation-and-capabilities.md` §7.3.1.1 "Canonical encoding":
/// magic (4), version (1), nonce (12), `ciphertext_len` (4) and the
/// 32,784-byte ciphertext. The block is the last 32,805 bytes of a
/// member Commit's `authenticated_data`, and the whole of it in a Commit
/// whose committer is its context's context leaf (§7.3.1.1 "Wire
/// placement").
pub const GOVERNANCE_LEAF_BLOCK_LEN: usize = 4 + 1 + 12 + 4 + 32_784;

const _: () = assert!(GOVERNANCE_LEAF_BLOCK_LEN == 32_805);

/// The `authenticated_data` a member Commit carries: `ad ‖ block`.
pub const MEMBER_COMMIT_AAD_LEN: usize = SUBMIT_AD_LEN + GOVERNANCE_LEAF_BLOCK_LEN;

/// The three forms of an `MLSMessage`'s `authenticated_data` (§5.16.5
/// "Submission"; §7.3.1.1 "Wire placement").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AadForm {
    /// A member's Commit (kind 0x01): `ad ‖ block`, 32,904 bytes.
    MemberCommit,
    /// A context leaf's Commit (kind 0x10): the block alone, 32,805 bytes.
    ContextLeafCommit,
    /// A member's message (kind 0x02 or 0x03): `ad` alone, 99 bytes.
    Message,
}

impl AadForm {
    /// The one length `authenticated_data` has in this form.
    #[must_use]
    pub const fn aad_len(self) -> usize {
        match self {
            Self::MemberCommit => MEMBER_COMMIT_AAD_LEN,
            Self::ContextLeafCommit => GOVERNANCE_LEAF_BLOCK_LEN,
            Self::Message => SUBMIT_AD_LEN,
        }
    }
}

/// A member Commit's `authenticated_data` (kind 0x01): its first 99 bytes
/// are `ad` and its last 32,805 the governance leaf block (§5.16.5;
/// §7.3.1.1 "Wire placement").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberCommitAad<'a> {
    /// The submission header.
    pub ad: &'a [u8; SUBMIT_AD_LEN],
    /// The governance leaf block.
    pub block: &'a [u8; GOVERNANCE_LEAF_BLOCK_LEN],
}

impl<'a> MemberCommitAad<'a> {
    /// Splits a member Commit's `authenticated_data`.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::AadLength`] when `aad` is not 32,904 bytes.
    pub fn read(aad: &'a [u8]) -> Result<Self, SubmissionError> {
        let wrong = || SubmissionError::AadLength {
            form: AadForm::MemberCommit,
            len: aad.len(),
        };
        let (ad, block) = aad.split_first_chunk().ok_or_else(wrong)?;
        Ok(Self {
            ad,
            block: block.try_into().map_err(|_| wrong())?,
        })
    }
}

/// A context leaf's Commit's `authenticated_data` (kind 0x10): the
/// governance leaf block alone (§7.3.1.1 "Canonical encoding").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContextLeafCommitAad<'a> {
    /// The governance leaf block.
    pub block: &'a [u8; GOVERNANCE_LEAF_BLOCK_LEN],
}

impl<'a> ContextLeafCommitAad<'a> {
    /// Reads a context leaf's Commit's `authenticated_data`.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::AadLength`] when `aad` is not 32,805 bytes.
    pub fn read(aad: &'a [u8]) -> Result<Self, SubmissionError> {
        Ok(Self {
            block: aad.try_into().map_err(|_| SubmissionError::AadLength {
                form: AadForm::ContextLeafCommit,
                len: aad.len(),
            })?,
        })
    }
}

/// A member message's `authenticated_data` (kind 0x02 or 0x03): `ad`
/// alone (§5.16.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageAad<'a> {
    /// The submission header.
    pub ad: &'a [u8; SUBMIT_AD_LEN],
}

impl<'a> MessageAad<'a> {
    /// Reads a member message's `authenticated_data`.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::AadLength`] when `aad` is not 99 bytes.
    pub fn read(aad: &'a [u8]) -> Result<Self, SubmissionError> {
        Ok(Self {
            ad: aad.try_into().map_err(|_| SubmissionError::AadLength {
                form: AadForm::Message,
                len: aad.len(),
            })?,
        })
    }
}

/// A field of a submission or a subscriber envelope, named in a
/// [`SubmissionError::Truncated`] or [`SubmissionError::FieldTooLong`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubmissionField {
    /// `BE8(1)`.
    Version,
    /// `BE8(kind)`.
    Kind,
    /// `BE8(class)`.
    Class,
    /// `genesis_hash (32)`.
    GenesisHash,
    /// `sender (32)`.
    Sender,
    /// `BE32(leaf_index)`.
    LeafIndex,
    /// `BE64(sender_seq)`.
    SenderSeq,
    /// `BE32(len(side))`.
    SideLength,
    /// `side`.
    Side,
    /// `BE32(len(mls))`.
    MlsLength,
    /// `mls`.
    Mls,
    /// A subscriber envelope's `ad`.
    Ad,
    /// A subscriber envelope's `key_state_head`.
    KeyStateHead,
    /// A subscriber envelope's `signature`.
    Signature,
    /// A subscriber envelope's `BE32(len(payload))`.
    PayloadLength,
    /// A subscriber envelope's `payload`.
    Payload,
}

/// Why bytes are not a well-formed submission, or why a submission's fields
/// do not agree with one another.
///
/// No variant carries bytes from the input: a variant names a field, a
/// count, a kind or a class.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubmissionError {
    /// The submission is longer than [`MAX_ITEM_BYTES`]; it carries its
    /// length.
    #[error("submission of {0} bytes exceeds MAX_ITEM_BYTES")]
    TooLong(usize),
    /// The bytes end before the named field does.
    #[error("submission ends inside {0:?}")]
    Truncated(SubmissionField),
    /// Bytes follow the last field.
    #[error("submission carries {0} bytes after its last field")]
    TrailingBytes(usize),
    /// The version byte is not 1.
    #[error("submission version {0} is not 1")]
    UnsupportedVersion(u8),
    /// A submission's kind byte names no submission kind (§5.16.5 lists
    /// 0x01 to 0x05).
    #[error("kind byte {0:#04x} names no submission kind")]
    UnknownKind(u8),
    /// An item's kind byte names no item kind (§5.16.5 lists 0x10 and 0x11).
    #[error("kind byte {0:#04x} names no item kind")]
    UnknownItemKind(u8),
    /// The class byte is not one its kind allows: 1 to 3 on a Commit of
    /// kind 0x01 or 0x10, and 0 on every other kind.
    #[error("kind {kind:#04x} does not carry class {class}")]
    KindClass {
        /// The kind byte.
        kind: u8,
        /// The class byte.
        class: u8,
    },
    /// A field is too long for its `BE32` length prefix.
    #[error("{0:?} is longer than a BE32 length holds")]
    FieldTooLong(SubmissionField),
    /// `ad` does not open with `"SCP-SUBMIT-AD-V1:"`.
    #[error("ad does not open with SCP-SUBMIT-AD-V1:")]
    AdTag,
    /// `ad` names a kind that carries no `ad` (0x04 or 0x05).
    #[error("ad names kind {0:?}, which carries no ad")]
    KindCarriesNoAd(SubmissionKind),
    /// `authenticated_data` is not the one length its form has.
    #[error("authenticated_data is {len} bytes, which {form:?} does not have")]
    AadLength {
        /// The form the reader expected.
        form: AadForm,
        /// The length the message carried.
        len: usize,
    },
    /// `mls` does not open with an `MLSMessage` header the reader accepts.
    #[error("mls header: {0}")]
    Mls(#[from] MlsHeaderError),
    /// The `MLSMessage`'s `content_type` is not the one the kind pairs with.
    #[error("kind {kind_byte:#04x} does not carry {content_type:?}")]
    ContentType {
        /// The item's kind byte.
        kind_byte: u8,
        /// The content type the `MLSMessage` carries.
        content_type: MlsContentType,
    },
    /// A kind a member sends (0x01, 0x02, 0x03) or the context leaf sends
    /// (0x10) arrives in a `PublicMessage` whose sender is not a member.
    #[error("kind {kind_byte:#04x} arrives from a non-member sender {sender:?}")]
    NonMemberSender {
        /// The kind byte.
        kind_byte: u8,
        /// The public message's sender.
        sender: MlsSender,
    },
    /// A header field differs from the field it must equal: an `ad` field
    /// from the submission's, or a re-seat request's field from the
    /// submission's.
    #[error("{0:?} differs between the submission and the field it must equal")]
    HeaderMismatch(HeaderField),
    /// `sender_seq`, which kinds 0x04 and 0x05 carry as 0, is not 0.
    #[error("{0:?} is not 0")]
    NotZero(HeaderField),
    /// A kind that carries no `MLSMessage` (0x04 or 0x05) carries `mls`.
    #[error("kind {0:?} carries a non-empty mls")]
    MlsNotEmpty(SubmissionKind),
    /// `side` does not take the form its kind gives it.
    #[error("side: {0}")]
    MalformedSide(#[from] SideError),
    /// A resubmission's inner submission is of a kind other than 0x01,
    /// 0x02 or 0x03.
    #[error("a resubmission carries an inner submission of kind {0:?}")]
    InnerKind(SubmissionKind),
    /// A subscriber submission is of a kind other than 0x02.
    #[error("a subscriber submission is kind {0:?}, not 0x02")]
    SubscriberKind(SubmissionKind),
    /// A subscriber envelope's signature does not verify as log-anchored
    /// evidence.
    #[error("subscriber envelope: {0}")]
    SubscriberSignature(#[from] SubscriberSignatureError),
    /// A subscriber submission names a leaf index other than 0.
    #[error("a subscriber submission names leaf index {0}, not 0")]
    SubscriberLeafIndex(u32),
    /// A resubmission's inner submission is malformed.
    #[error("inner submission: {0}")]
    Inner(Box<Self>),
}

/// A field a header check compares, named in
/// [`SubmissionError::HeaderMismatch`] and [`SubmissionError::NotZero`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderField {
    /// `genesis_hash` against its context's held `genesis_hash`.
    GenesisHash,
    /// `kind`, with a Commit's `class`.
    Kind,
    /// `sender_seq`.
    SenderSeq,
    /// `side_hash` against SHA-256(`side`).
    SideHash,
    /// `sender` against a re-seat request's `identifier`.
    Sender,
    /// `leaf_index` against a re-seat request's `lost_leaf_index`.
    LeafIndex,
}

/// A context's `genesis_hash` as its verified genesis record gives it: the
/// value [`Submission::check`] compares a submission's `genesis_hash` with.
///
/// Its field is private and its one production constructor is
/// [`HeldGenesis::from_verified`], which reads a [`VerifiedGenesis`], so a
/// submission's own `genesis_hash` cannot stand in for it. Code outside this
/// crate cannot build one from 32 bytes:
///
/// ```compile_fail,E0603
/// use scp_protocol::context::HeldGenesis;
/// fn forge(genesis_hash: [u8; 32]) -> HeldGenesis {
///     HeldGenesis(genesis_hash)
/// }
/// ```
///
/// The positive control is the integration test
/// `outside_code_verifies_a_record_and_holds_its_values`, which builds one
/// through [`HeldGenesis::from_verified`] from outside this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HeldGenesis([u8; 32]);

impl HeldGenesis {
    /// The `genesis_hash` of a verified genesis record
    /// (`05-contexts.md` §5.16.6 check 4).
    #[must_use]
    pub const fn from_verified(genesis: &VerifiedGenesis) -> Self {
        Self(genesis.genesis_hash())
    }

    /// A held `genesis_hash` for tests and fuzz targets.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn for_testing(genesis_hash: [u8; 32]) -> Self {
        Self(genesis_hash)
    }

    /// The `genesis_hash`.
    #[must_use]
    pub const fn genesis_hash(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The role of the party that sent a submission, which decides its checks.
#[derive(Debug, Clone, Copy)]
pub enum SenderRole<'a> {
    /// A member, over a member or re-seat link: kinds 0x01 to 0x05.
    Member,
    /// A broadcast subscriber, over a subscriber link: kind 0x02 carrying a
    /// subscriber envelope.
    Subscriber {
        /// The subscriber's resolved key state, under which the envelope's
        /// signature is verified at its `key_state_head`.
        key_state: &'a ResolvedState,
        /// The verifier's current time, at which `key_state` must be fresh
        /// (`09-security-model.md` §9.7.1, log-anchored class).
        now: SystemTime,
        /// Whether the caller holds a first-seen record for this item.
        first_seen: FirstSeen,
    },
}

/// Whether the verifier holds `09-security-model.md` §9.7.1's first-seen
/// record for a log-anchored item.
///
/// The items are a subscriber item, an outlet registration
/// (`05-contexts.md` §5.4), and a genesis record with its operator
/// signatures and its standing-pair consent (§5.16.6).
///
/// A record means it verified the item against an adopted chain for the
/// signer that did not list the signing key `Compromised`, and recorded it
/// with that verification, before it adopted the event that lists the key
/// `Compromised`. Holding the bytes earlier is not a record. A check that
/// covers more than one signature, as a genesis record's, a record's
/// signatures, or a head re-attestation's do, reads each signature's
/// standing from the verifier's
/// [`FirstSeenSet`](crate::context::first_seen::FirstSeenSet) by that
/// signature's own mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstSeen {
    /// The caller recorded the item with such a verification.
    Recorded,
    /// The caller holds no such record, as a running context checking a
    /// submission live does not.
    Unrecorded,
}

/// What [`Submission::check`] takes besides the submission.
#[derive(Debug, Clone, Copy)]
pub struct CheckInput<'a> {
    /// The context's held `genesis_hash`.
    pub genesis: &'a HeldGenesis,
    /// The sender's role.
    pub sender_role: SenderRole<'a>,
}

/// What a submission's check read, by kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckedKind {
    /// A member's Commit (kind 0x01).
    Commit {
        /// The `ad` its `authenticated_data` carries.
        ad: SubmitAd,
        /// Its `side`.
        side: CommitSide,
    },
    /// A member's application message or governance message (kind 0x02 or
    /// 0x03).
    Message {
        /// The `ad` its `authenticated_data` carries.
        ad: SubmitAd,
    },
    /// A subscriber's submission (kind 0x02 from a subscriber).
    Subscriber {
        /// The envelope whose signature verified.
        envelope: SubscriberEnvelope,
    },
    /// A re-seat request (kind 0x04).
    Reseat {
        /// The request its `side` carries.
        request: ReseatRequest,
    },
    /// A resubmission (kind 0x05).
    Resubmission {
        /// The inner submission its `side` carries, checked.
        inner: Box<CheckedSubmission>,
    },
}

/// The `submission_hash` a receipt names (§5.16.5 "Receipt and refusal").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReceiptSubject {
    /// The receipt names this hash: a submission's own `submission_hash`
    /// for kinds 0x01 to 0x03 and a subscriber submission, and the inner
    /// submission's for kind 0x05.
    Hash([u8; 32]),
    /// A re-seat request (kind 0x04) has no receipt of its own; the
    /// receipt of the re-seat Commit that seats it answers it.
    ReseatCommit,
}

/// A submission whose checks for its sender's role passed, with what they
/// read. Only [`Submission::check`] builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedSubmission {
    submission: Submission,
    submission_hash: [u8; 32],
    kind: CheckedKind,
}

impl CheckedSubmission {
    /// The submission.
    #[must_use]
    pub const fn submission(&self) -> &Submission {
        &self.submission
    }

    /// What its check read.
    #[must_use]
    pub const fn kind(&self) -> &CheckedKind {
        &self.kind
    }

    /// Its `submission_hash`, SHA-256 of its bytes.
    #[must_use]
    pub const fn submission_hash(&self) -> &[u8; 32] {
        &self.submission_hash
    }

    /// The `submission_hash` its receipt names, or the re-seat Commit's
    /// receipt for kind 0x04.
    #[must_use]
    pub const fn receipt_subject(&self) -> ReceiptSubject {
        match &self.kind {
            CheckedKind::Reseat { .. } => ReceiptSubject::ReseatCommit,
            CheckedKind::Resubmission { inner } => ReceiptSubject::Hash(inner.submission_hash),
            CheckedKind::Commit { .. }
            | CheckedKind::Message { .. }
            | CheckedKind::Subscriber { .. } => ReceiptSubject::Hash(self.submission_hash),
        }
    }
}

/// A context leaf's Commit item whose checks passed, with its `side`.
/// Only [`ContextCommitItem::check`] builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedContextCommit {
    item: ContextCommitItem,
    side: CommitSide,
}

impl CheckedContextCommit {
    /// The item.
    #[must_use]
    pub const fn item(&self) -> &ContextCommitItem {
        &self.item
    }

    /// Its `side`, in the Commit form.
    #[must_use]
    pub const fn side(&self) -> &CommitSide {
        &self.side
    }
}

/// Reads `mls`'s clear header, checks that a public message's sender is a
/// member and that its `content_type` is `expected`, and returns its
/// `authenticated_data`. Every kind that carries an `MLSMessage` (0x01,
/// 0x02, 0x03, 0x10) is sent by a member leaf.
fn read_paired_mls(
    kind_byte: u8,
    mls: &[u8],
    expected: MlsContentType,
) -> Result<&[u8], SubmissionError> {
    let header = MlsMessageHeader::decode(mls)?;
    if let MlsFraming::Public(sender) = header.framing
        && !matches!(sender, MlsSender::Member(_))
    {
        return Err(SubmissionError::NonMemberSender { kind_byte, sender });
    }
    if header.content_type != expected {
        return Err(SubmissionError::ContentType {
            kind_byte,
            content_type: header.content_type,
        });
    }
    Ok(header.authenticated_data)
}

/// The rules a member's Commit (kind 0x01) and a context leaf's Commit
/// (kind 0x10) share: `mls` is an `MLSMessage` of `content_type` whose
/// `authenticated_data` the kind's form reader `read` accepts, and `side`
/// takes the Commit form.
fn check_commit<'a, A>(
    kind_byte: u8,
    mls: &'a [u8],
    content_type: MlsContentType,
    read: fn(&'a [u8]) -> Result<A, SubmissionError>,
    side: &[u8],
) -> Result<(A, CommitSide), SubmissionError> {
    let aad = read(read_paired_mls(kind_byte, mls, content_type)?)?;
    Ok((aad, CommitSide::decode(side)?))
}

impl SubmissionError {
    /// The reason a running context's refusal carries for this error: every
    /// malformed submission is refused with reason 11 (§5.16.5).
    #[must_use]
    pub const fn refusal_reason(&self) -> RefusalReason {
        RefusalReason::Malformed
    }
}

/// The next `BE32(len) ‖ bytes` from `reader`: `cut_prefix` when the
/// prefix itself is cut short, `cut_body` when the prefix names more bytes
/// than remain.
pub(super) fn read_var<'a, E>(
    reader: &mut Reader<'a>,
    cut_prefix: E,
    cut_body: E,
) -> Result<&'a [u8], E> {
    let Some(len) = reader.be32() else {
        return Err(cut_prefix);
    };
    usize::try_from(len)
        .ok()
        .and_then(|len| reader.take(len))
        .ok_or(cut_body)
}

/// The 99-byte header that a kind 0x01, 0x02 or 0x03 submission's
/// `MLSMessage` carries at the start of its `authenticated_data`, and that a
/// subscriber envelope carries first (§5.16.5 "Submission").
///
/// [`Self::new`] computes `side_hash` from the `side` it is given, and
/// [`Self::decode`] reads the five fields from the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubmitAd {
    kind: AdKind,
    head_position: u64,
    head_entry_digest: [u8; 32],
    sender_seq: u64,
    side_hash: [u8; 32],
}

/// The fields [`SubmitAd::new`] builds an `ad` from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubmitAdFields<'a> {
    /// The submission's `kind` (0x01, 0x02 or 0x03), with a Commit's
    /// `class`.
    pub kind: AdKind,
    /// The position of the last chain entry the sender verified.
    pub head_position: u64,
    /// The `entry_digest` at `head_position`.
    pub head_entry_digest: [u8; 32],
    /// The sender's sequence number for this submission.
    pub sender_seq: u64,
    /// The submission's `side`, whose SHA-256 is `side_hash`.
    pub side: &'a [u8],
}

impl SubmitAd {
    /// The `ad` of a submission with `fields`, its `side_hash` SHA-256 of
    /// `fields.side`.
    #[must_use]
    pub fn new(fields: SubmitAdFields<'_>) -> Self {
        Self {
            kind: fields.kind,
            head_position: fields.head_position,
            head_entry_digest: fields.head_entry_digest,
            sender_seq: fields.sender_seq,
            side_hash: Sha256::digest(fields.side).into(),
        }
    }

    /// The submission's `kind`, with a Commit's `class`.
    #[must_use]
    pub const fn kind(&self) -> AdKind {
        self.kind
    }

    /// The position of the last chain entry the sender verified.
    #[must_use]
    pub const fn head_position(&self) -> u64 {
        self.head_position
    }

    /// The `entry_digest` at `head_position`.
    #[must_use]
    pub const fn head_entry_digest(&self) -> &[u8; 32] {
        &self.head_entry_digest
    }

    /// The sender's sequence number for this submission.
    #[must_use]
    pub const fn sender_seq(&self) -> u64 {
        self.sender_seq
    }

    /// SHA-256(`side`).
    #[must_use]
    pub const fn side_hash(&self) -> &[u8; 32] {
        &self.side_hash
    }

    /// The 99 bytes of `ad`.
    #[must_use]
    pub const fn encode(&self) -> [u8; SUBMIT_AD_LEN] {
        let mut out = [0u8; SUBMIT_AD_LEN];
        let (tag, rest) = out.split_at_mut(SUBMIT_AD_TAG.len());
        tag.copy_from_slice(SUBMIT_AD_TAG);
        let (kind, rest) = rest.split_at_mut(1);
        kind[0] = self.kind.kind().byte();
        let (class, rest) = rest.split_at_mut(1);
        class[0] = self.kind.kind().class_byte();
        let (head_position, rest) = rest.split_at_mut(8);
        head_position.copy_from_slice(&self.head_position.to_be_bytes());
        let (head_entry_digest, rest) = rest.split_at_mut(32);
        head_entry_digest.copy_from_slice(&self.head_entry_digest);
        let (sender_seq, side_hash) = rest.split_at_mut(8);
        sender_seq.copy_from_slice(&self.sender_seq.to_be_bytes());
        side_hash.copy_from_slice(&self.side_hash);
        out
    }

    /// Reads `ad` from its 99 bytes.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::AdTag`] when the bytes do not open with the
    /// separator, [`SubmissionError::UnknownKind`] for a kind byte outside
    /// 0x01 to 0x05, [`SubmissionError::KindClass`] for a class its kind
    /// does not carry, and [`SubmissionError::KindCarriesNoAd`] for kind
    /// 0x04 or 0x05.
    pub fn decode(bytes: &[u8; SUBMIT_AD_LEN]) -> Result<Self, SubmissionError> {
        /// `N` bytes as an array; each split below names its own length.
        fn fixed<const N: usize>(bytes: &[u8]) -> [u8; N] {
            let mut out = [0u8; N];
            out.copy_from_slice(bytes);
            out
        }
        let (tag, rest) = bytes.split_at(SUBMIT_AD_TAG.len());
        if tag != SUBMIT_AD_TAG {
            return Err(SubmissionError::AdTag);
        }
        let (kind, rest) = rest.split_at(1);
        let (class, rest) = rest.split_at(1);
        let (head_position, rest) = rest.split_at(8);
        let (head_entry_digest, rest) = rest.split_at(32);
        let (sender_seq, side_hash) = rest.split_at(8);
        Ok(Self {
            kind: AdKind::try_from(SubmissionKind::decode(kind[0], class[0])?)?,
            head_position: u64::from_be_bytes(fixed(head_position)),
            head_entry_digest: fixed(head_entry_digest),
            sender_seq: u64::from_be_bytes(fixed(sender_seq)),
            side_hash: fixed(side_hash),
        })
    }
}

/// A submission as a member client sends it (§5.16.5 "Submission").
///
/// [`Self::decode`] checks the form every kind shares. The rules that read
/// a kind's `mls`, `side` and `ad` are [`Self::check`]'s.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Submission {
    /// The submission's kind, with a Commit's class (§5.16.2 item 1).
    pub kind: SubmissionKind,
    /// The `genesis_hash` of the context it is sent to.
    pub genesis_hash: [u8; 32],
    /// The identifier of the submitting leaf's identity, or of a subscriber.
    pub sender: Identifier,
    /// The submitting leaf's index, or 0 for a subscriber.
    pub leaf_index: u32,
    /// The submitting leaf's sequence number for this submission.
    pub sender_seq: u64,
    /// The kind-specific fields outside MLS.
    pub side: Vec<u8>,
    /// The RFC 9420 `MLSMessage`, a subscriber envelope, or empty.
    pub mls: Vec<u8>,
}

impl Submission {
    /// The submission's bytes.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::FieldTooLong`] when `side` or `mls` is longer than
    /// a `BE32` length holds, and [`SubmissionError::TooLong`] for a
    /// submission longer than [`MAX_ITEM_BYTES`].
    pub fn encode(&self) -> Result<ItemBuf, SubmissionError> {
        check_field_lens(&self.side, &self.mls)?;
        let mut out = ItemBuf::output(&[SUBMISSION_FIXED_LEN, self.side.len(), self.mls.len()])?;
        out.push(SUBMISSION_VERSION);
        out.push(self.kind.byte());
        out.push(self.kind.class_byte());
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(self.sender.as_bytes());
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.sender_seq.to_be_bytes());
        put_var(&mut out, &self.side)
            .ok_or(SubmissionError::FieldTooLong(SubmissionField::Side))?;
        put_var(&mut out, &self.mls).ok_or(SubmissionError::FieldTooLong(SubmissionField::Mls))?;
        Ok(ItemBuf::new(out)?)
    }

    /// Reads a submission. [`ItemBytes`] holds the bytes to
    /// [`MAX_ITEM_BYTES`], so no field is read from a longer input.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::Truncated`] naming the first field the bytes end
    /// inside, [`SubmissionError::UnsupportedVersion`],
    /// [`SubmissionError::UnknownKind`] for a kind byte outside 0x01 to 0x05,
    /// [`SubmissionError::KindClass`] for a class its kind does not carry,
    /// and [`SubmissionError::TrailingBytes`].
    pub fn decode(bytes: ItemBytes<'_>) -> Result<Self, SubmissionError> {
        use SubmissionError::Truncated as Cut;
        use SubmissionField as F;
        let mut reader = Reader::new(bytes.as_slice());
        let version = reader.byte().ok_or(Cut(F::Version))?;
        if version != SUBMISSION_VERSION {
            return Err(SubmissionError::UnsupportedVersion(version));
        }
        let kind = reader.byte().ok_or(Cut(F::Kind))?;
        let class = reader.byte().ok_or(Cut(F::Class))?;
        let kind = SubmissionKind::decode(kind, class)?;
        let genesis_hash = reader.array().ok_or(Cut(F::GenesisHash))?;
        let sender = Identifier::from_bytes(reader.array().ok_or(Cut(F::Sender))?);
        let leaf_index = reader.be32().ok_or(Cut(F::LeafIndex))?;
        let sender_seq = reader.be64().ok_or(Cut(F::SenderSeq))?;
        let side = read_var(&mut reader, Cut(F::SideLength), Cut(F::Side))?;
        let mls = read_var(&mut reader, Cut(F::MlsLength), Cut(F::Mls))?;
        if reader.remaining() != 0 {
            return Err(SubmissionError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            kind,
            genesis_hash,
            sender,
            leaf_index,
            sender_seq,
            side: side.to_vec(),
            mls: mls.to_vec(),
        })
    }

    /// Checks the rules §5.16.5 gives a submission from a sender of
    /// `input.sender_role` that read the submission, its context's held
    /// `genesis_hash` and, for a subscriber, its resolved key state, and
    /// returns the checked submission.
    ///
    /// Every role: `genesis_hash` equals the held one.
    ///
    /// A member:
    /// - Kinds 0x01, 0x02 and 0x03: `mls` is an `MLSMessage` from a member
    ///   sender whose `content_type` is `commit` for kind 0x01 and
    ///   `application` for 0x02 and 0x03; its `authenticated_data` has its
    ///   form's length; the `ad` in it decodes, and its `kind`, `class`,
    ///   `sender_seq` and `side_hash` equal the submission's `kind`,
    ///   `class`, `sender_seq` and SHA-256(`side`); a Commit's `side` takes
    ///   the Commit form.
    /// - Kind 0x04: `sender_seq` is 0, `mls` is empty, `side` is one re-seat
    ///   request, and `sender` and `leaf_index` equal its `identifier` and
    ///   `lost_leaf_index`.
    /// - Kind 0x05: `sender_seq` is 0, `mls` is empty, and `side` is exactly
    ///   one submission of kind 0x01, 0x02 or 0x03 that passes these checks
    ///   with the same held `genesis_hash`.
    ///
    /// A subscriber: kind 0x02, `leaf_index` 0, `mls` one subscriber
    /// envelope whose `ad` equals the submission's header, and whose
    /// signature verifies under `sender`'s `#active` key at its
    /// `key_state_head` (`09-security-model.md` §9.7.1, log-anchored). A key
    /// `sender`'s chain lists `Compromised` passes only with
    /// [`FirstSeen::Recorded`].
    ///
    /// `class` is the one its kind carries by decoding.
    ///
    /// A submission's own `genesis_hash` is not a held one:
    ///
    /// ```compile_fail,E0308
    /// use scp_protocol::context::{CheckInput, SenderRole, Submission};
    /// fn check(submission: Submission) {
    ///     let genesis = submission.genesis_hash;
    ///     let _ = submission.check(CheckInput {
    ///         genesis: &genesis,
    ///         sender_role: SenderRole::Member,
    ///     });
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// The [`SubmissionError`] of the first rule that fails; a running
    /// context refuses each with reason 11.
    pub fn check(self, input: CheckInput<'_>) -> Result<CheckedSubmission, SubmissionError> {
        let submission_hash = self.submission_hash()?;
        self.check_as(input, submission_hash)
    }

    /// [`Self::check`] with the submission's hash already computed: a
    /// resubmission's inner submission takes SHA-256 of the bytes its
    /// `side` carries.
    fn check_as(
        self,
        input: CheckInput<'_>,
        submission_hash: [u8; 32],
    ) -> Result<CheckedSubmission, SubmissionError> {
        if self.genesis_hash != *input.genesis.genesis_hash() {
            return Err(SubmissionError::HeaderMismatch(HeaderField::GenesisHash));
        }
        let kind = match input.sender_role {
            SenderRole::Member => self.check_member(input.genesis)?,
            SenderRole::Subscriber {
                key_state,
                now,
                first_seen,
            } => CheckedKind::Subscriber {
                envelope: self.verify_subscriber(input.genesis, key_state, now, first_seen)?,
            },
        };
        Ok(CheckedSubmission {
            submission: self,
            submission_hash,
            kind,
        })
    }

    /// The member checks of [`Self::check`], after its `genesis_hash`
    /// comparison.
    fn check_member(&self, genesis: &HeldGenesis) -> Result<CheckedKind, SubmissionError> {
        let kind_byte = self.kind.byte();
        match self.kind.pairing() {
            SubmissionPairing::Commit { content_type } => {
                let (aad, side) = check_commit(
                    kind_byte,
                    &self.mls,
                    content_type,
                    MemberCommitAad::read,
                    &self.side,
                )?;
                let ad = self.check_ad(aad.ad)?;
                Ok(CheckedKind::Commit { ad, side })
            }
            SubmissionPairing::Message { content_type } => {
                let aad = MessageAad::read(read_paired_mls(kind_byte, &self.mls, content_type)?)?;
                Ok(CheckedKind::Message {
                    ad: self.check_ad(aad.ad)?,
                })
            }
            SubmissionPairing::NoMls => {
                self.check_zero_sender_seq_and_no_mls()?;
                let request = ReseatRequest::decode(&self.side)?;
                if self.sender != request.identifier {
                    return Err(SubmissionError::HeaderMismatch(HeaderField::Sender));
                }
                if self.leaf_index != request.lost_leaf_index {
                    return Err(SubmissionError::HeaderMismatch(HeaderField::LeafIndex));
                }
                Ok(CheckedKind::Reseat { request })
            }
            SubmissionPairing::Inner => {
                self.check_zero_sender_seq_and_no_mls()?;
                let in_inner = |error| SubmissionError::Inner(Box::new(error));
                let inner = ItemBytes::new(&self.side)
                    .map_err(SubmissionError::from)
                    .and_then(Self::decode)
                    .map_err(in_inner)?;
                if !inner.kind.pairing().carries_ad() {
                    return Err(SubmissionError::InnerKind(inner.kind));
                }
                let input = CheckInput {
                    genesis,
                    sender_role: SenderRole::Member,
                };
                let inner = inner
                    .check_as(input, Sha256::digest(&self.side).into())
                    .map_err(in_inner)?;
                Ok(CheckedKind::Resubmission {
                    inner: Box::new(inner),
                })
            }
        }
    }

    /// Kinds 0x04 and 0x05: `sender_seq` is 0 and `mls` is empty. Their
    /// class is 0 by decoding.
    const fn check_zero_sender_seq_and_no_mls(&self) -> Result<(), SubmissionError> {
        if self.sender_seq != 0 {
            return Err(SubmissionError::NotZero(HeaderField::SenderSeq));
        }
        if !self.mls.is_empty() {
            return Err(SubmissionError::MlsNotEmpty(self.kind));
        }
        Ok(())
    }

    /// Decodes `ad` and compares its `kind`, `class`, `sender_seq` and
    /// `side_hash` with this submission's.
    fn check_ad(&self, ad: &[u8; SUBMIT_AD_LEN]) -> Result<SubmitAd, SubmissionError> {
        let ad = SubmitAd::decode(ad)?;
        self.compare_ad(&ad)?;
        Ok(ad)
    }

    /// The `ad` comparison of §5.16.5, shared with the subscriber envelope.
    pub(crate) fn compare_ad(&self, ad: &SubmitAd) -> Result<(), SubmissionError> {
        if ad.kind.kind() != self.kind {
            return Err(SubmissionError::HeaderMismatch(HeaderField::Kind));
        }
        if ad.sender_seq != self.sender_seq {
            return Err(SubmissionError::HeaderMismatch(HeaderField::SenderSeq));
        }
        if ad.side_hash != <[u8; 32]>::from(Sha256::digest(&self.side)) {
            return Err(SubmissionError::HeaderMismatch(HeaderField::SideHash));
        }
        Ok(())
    }

    /// `submission_hash = SHA-256(submission)`.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::FieldTooLong`] and [`SubmissionError::TooLong`],
    /// as [`Self::encode`] returns them.
    pub fn submission_hash(&self) -> Result<[u8; 32], SubmissionError> {
        Ok(Sha256::digest(self.encode()?.as_slice()).into())
    }
}

/// A context leaf's context Commit item (kind 0x10, §5.16.5):
/// `BE8(class) ‖ BE32(len(side)) ‖ side ‖ BE32(len(mls)) ‖ mls`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContextCommitItem {
    /// The Commit's class (§5.16.2 item 1).
    pub class: CommitClass,
    /// The Commit's `side`.
    pub side: Vec<u8>,
    /// The Commit's `MLSMessage`.
    pub mls: Vec<u8>,
}

/// A context Commit item's bytes besides `side` and `mls`: the class byte
/// and two `BE32` lengths.
const CONTEXT_COMMIT_FIXED_LEN: usize = 1 + 4 + 4;

/// Refuses a `side` or `mls` longer than a `BE32` length holds, before an
/// encoder sizes its output, so that refusal keeps its precedence over
/// [`SubmissionError::TooLong`].
fn check_field_lens(side: &[u8], mls: &[u8]) -> Result<(), SubmissionError> {
    be32_len(side.len()).ok_or(SubmissionError::FieldTooLong(SubmissionField::Side))?;
    be32_len(mls.len()).ok_or(SubmissionError::FieldTooLong(SubmissionField::Mls))?;
    Ok(())
}

impl ContextCommitItem {
    /// The item's bytes.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::FieldTooLong`] when `side` or `mls` is longer than
    /// a `BE32` length holds, and [`SubmissionError::TooLong`] for an item
    /// longer than [`MAX_ITEM_BYTES`].
    pub fn encode(&self) -> Result<ItemBuf, SubmissionError> {
        check_field_lens(&self.side, &self.mls)?;
        let mut out =
            ItemBuf::output(&[CONTEXT_COMMIT_FIXED_LEN, self.side.len(), self.mls.len()])?;
        out.push(self.class.code());
        put_var(&mut out, &self.side)
            .ok_or(SubmissionError::FieldTooLong(SubmissionField::Side))?;
        put_var(&mut out, &self.mls).ok_or(SubmissionError::FieldTooLong(SubmissionField::Mls))?;
        Ok(ItemBuf::new(out)?)
    }

    /// Reads a context Commit item. [`ItemBytes`] holds the bytes to
    /// [`MAX_ITEM_BYTES`].
    ///
    /// # Errors
    ///
    /// [`SubmissionError::Truncated`] naming the field the bytes end inside,
    /// [`SubmissionError::KindClass`] for a class outside 1 to 3, and
    /// [`SubmissionError::TrailingBytes`].
    pub fn decode(bytes: ItemBytes<'_>) -> Result<Self, SubmissionError> {
        use SubmissionError::Truncated as Cut;
        use SubmissionField as F;
        let mut reader = Reader::new(bytes.as_slice());
        let class = reader.byte().ok_or(Cut(F::Class))?;
        let class = CommitClass::from_code(class).ok_or(SubmissionError::KindClass {
            kind: ItemKind::ContextCommit.byte(),
            class,
        })?;
        let side = read_var(&mut reader, Cut(F::SideLength), Cut(F::Side))?;
        let mls = read_var(&mut reader, Cut(F::MlsLength), Cut(F::Mls))?;
        if reader.remaining() != 0 {
            return Err(SubmissionError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            class,
            side: side.to_vec(),
            mls: mls.to_vec(),
        })
    }

    /// Checks the rules §5.16.5 gives kind 0x10 that read the item alone:
    /// `mls` is an `MLSMessage` from a member sender whose `content_type`
    /// is `commit` and whose `authenticated_data` is the 32,805-byte block
    /// alone, and `side` takes the Commit form. Its class is 1 to 3 by
    /// decoding.
    ///
    /// # Errors
    ///
    /// The [`SubmissionError`] of the first rule that fails.
    pub fn check(self) -> Result<CheckedContextCommit, SubmissionError> {
        let (_, side) = check_commit(
            ItemKind::ContextCommit.byte(),
            &self.mls,
            ItemKind::CONTEXT_COMMIT_CONTENT,
            ContextLeafCommitAad::read,
            &self.side,
        )?;
        Ok(CheckedContextCommit { item: self, side })
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod check_tests;

#[cfg(test)]
mod subscriber_tests;

#[cfg(test)]
mod vector_tests;

#[cfg(test)]
mod bound_tests;
