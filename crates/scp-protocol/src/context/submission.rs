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

use scp_did::Identifier;
use sha2::{Digest, Sha256};

use super::refusal_reason::RefusalReason;

mod mls_header;

pub use mls_header::{
    MlsContentType, MlsHeaderError, MlsMessageHeader, MlsWireFormat, read_mls_message_header,
};

/// The domain separator that opens `ad`.
pub const SUBMIT_AD_TAG: &[u8; 17] = b"SCP-SUBMIT-AD-V1:";

/// The length of `ad`: the 17-byte separator, `kind`, `class`,
/// `head_position`, `head_entry_digest`, `sender_seq` and `side_hash`.
pub const SUBMIT_AD_LEN: usize = 99;

const _: () = assert!(SUBMIT_AD_TAG.len() + 1 + 1 + 8 + 32 + 8 + 32 == SUBMIT_AD_LEN);

/// The `version` byte every submission opens with.
pub const SUBMISSION_VERSION: u8 = 1;

/// The kind of a submission a member client sends (§5.16.5 "Submission").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubmissionKind {
    /// 0x01: a member's Commit.
    Commit,
    /// 0x02: an application message, a subscriber's submission included.
    ApplicationMessage,
    /// 0x03: a governance proposal or vote.
    Governance,
    /// 0x04: a recovered device's re-seat request (§5.16.7).
    ReseatRequest,
    /// 0x05: a resubmission of another member's submission (§5.16.7).
    Resubmission,
}

impl SubmissionKind {
    /// The `kind` byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::Commit => 0x01,
            Self::ApplicationMessage => 0x02,
            Self::Governance => 0x03,
            Self::ReseatRequest => 0x04,
            Self::Resubmission => 0x05,
        }
    }
}

impl TryFrom<u8> for SubmissionKind {
    type Error = SubmissionError;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        Ok(match byte {
            0x01 => Self::Commit,
            0x02 => Self::ApplicationMessage,
            0x03 => Self::Governance,
            0x04 => Self::ReseatRequest,
            0x05 => Self::Resubmission,
            other => return Err(SubmissionError::UnknownKind(other)),
        })
    }
}

/// The kind of an item a context leaf authors (§5.16.5 "Submission").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemKind {
    /// 0x10: a context Commit.
    ContextCommit,
    /// 0x11: a context record.
    ContextRecord,
}

impl ItemKind {
    /// The `kind` byte.
    #[must_use]
    pub const fn byte(self) -> u8 {
        match self {
            Self::ContextCommit => 0x10,
            Self::ContextRecord => 0x11,
        }
    }
}

impl TryFrom<u8> for ItemKind {
    type Error = SubmissionError;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        match byte {
            0x10 => Ok(Self::ContextCommit),
            0x11 => Ok(Self::ContextRecord),
            other => Err(SubmissionError::UnknownKind(other)),
        }
    }
}

/// The length of a Commit's governance leaf block
/// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Wire placement"):
/// 4 + 1 + 12 + 4 + 32,784 bytes.
pub const GOVERNANCE_LEAF_BLOCK_LEN: usize = 32_805;

/// The `authenticated_data` a member Commit carries: `ad ‖ block`.
pub const MEMBER_COMMIT_AAD_LEN: usize = SUBMIT_AD_LEN + GOVERNANCE_LEAF_BLOCK_LEN;

/// Which leaf committed a Commit, the fact that decides the form of its
/// `authenticated_data` (§7.3.1.1 "Canonical encoding").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Committer {
    /// The context's context leaf (§5.16.3).
    ContextLeaf,
    /// A member's leaf.
    Member,
}

/// The three forms of an `MLSMessage`'s `authenticated_data` (§5.16.5
/// "Submission"; §7.3.1.1 "Wire placement").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AadForm {
    /// A member's Commit (kind 0x01): `ad ‖ block`, 32,904 bytes.
    MemberCommit,
    /// A context leaf's Commit (kind 0x10): the block alone, 32,805 bytes.
    ContextLeafCommit,
    /// A member's application message or governance message (kind 0x02 or
    /// 0x03): `ad` alone, 99 bytes.
    MemberApplication,
}

impl AadForm {
    /// The one length `authenticated_data` has in this form.
    #[must_use]
    pub const fn aad_len(self) -> usize {
        match self {
            Self::MemberCommit => MEMBER_COMMIT_AAD_LEN,
            Self::ContextLeafCommit => GOVERNANCE_LEAF_BLOCK_LEN,
            Self::MemberApplication => SUBMIT_AD_LEN,
        }
    }

    /// The form of a Commit's `authenticated_data`, for a receiver that
    /// knows only which leaf committed it.
    #[must_use]
    pub const fn for_commit(committer: Committer) -> Self {
        match committer {
            Committer::ContextLeaf => Self::ContextLeafCommit,
            Committer::Member => Self::MemberCommit,
        }
    }
}

impl SubmissionKind {
    /// The form of this kind's `authenticated_data`, or `None` for kinds
    /// 0x04 and 0x05, which carry no `MLSMessage`.
    #[must_use]
    pub const fn aad_form(self) -> Option<AadForm> {
        match self {
            Self::Commit => Some(AadForm::MemberCommit),
            Self::ApplicationMessage | Self::Governance => Some(AadForm::MemberApplication),
            Self::ReseatRequest | Self::Resubmission => None,
        }
    }
}

impl ItemKind {
    /// The form of this kind's `authenticated_data`, or `None` for a
    /// context record, which carries no `MLSMessage`.
    #[must_use]
    pub const fn aad_form(self) -> Option<AadForm> {
        match self {
            Self::ContextCommit => Some(AadForm::ContextLeafCommit),
            Self::ContextRecord => None,
        }
    }
}

/// An `MLSMessage`'s `authenticated_data`, split by its form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AadParts<'a> {
    /// A member Commit's `ad` and the block after it.
    MemberCommit {
        /// The first 99 bytes.
        ad: &'a [u8; SUBMIT_AD_LEN],
        /// The last 32,805 bytes.
        block: &'a [u8; GOVERNANCE_LEAF_BLOCK_LEN],
    },
    /// A context leaf's Commit's block.
    ContextLeafCommit {
        /// All 32,805 bytes.
        block: &'a [u8; GOVERNANCE_LEAF_BLOCK_LEN],
    },
    /// A member's message's `ad`.
    MemberApplication {
        /// All 99 bytes.
        ad: &'a [u8; SUBMIT_AD_LEN],
    },
}

impl<'a> AadParts<'a> {
    /// The `ad` bytes, in the two forms that carry one.
    #[must_use]
    pub const fn ad(&self) -> Option<&'a [u8; SUBMIT_AD_LEN]> {
        match *self {
            Self::MemberCommit { ad, .. } | Self::MemberApplication { ad } => Some(ad),
            Self::ContextLeafCommit { .. } => None,
        }
    }

    /// The governance leaf block, in the two forms that carry one.
    #[must_use]
    pub const fn block(&self) -> Option<&'a [u8; GOVERNANCE_LEAF_BLOCK_LEN]> {
        match *self {
            Self::MemberCommit { block, .. } | Self::ContextLeafCommit { block } => Some(block),
            Self::MemberApplication { .. } => None,
        }
    }
}

/// Splits `aad` in `form` (§5.16.5 "Submission"; §7.3.1.1 "Canonical
/// encoding").
///
/// A member Commit's splits into its first 99 bytes and its last 32,805, a
/// context leaf's Commit's is the block alone, and a member message's is
/// `ad` alone.
///
/// # Errors
///
/// [`SubmissionError::AadLength`] when `aad` is not the one length `form`
/// has.
pub fn split_authenticated_data(
    form: AadForm,
    aad: &[u8],
) -> Result<AadParts<'_>, SubmissionError> {
    let wrong = || SubmissionError::AadLength {
        form,
        len: aad.len(),
    };
    match form {
        AadForm::MemberCommit => {
            let (ad, block) = aad.split_at_checked(SUBMIT_AD_LEN).ok_or_else(wrong)?;
            Ok(AadParts::MemberCommit {
                ad: ad.try_into().map_err(|_| wrong())?,
                block: block.try_into().map_err(|_| wrong())?,
            })
        }
        AadForm::ContextLeafCommit => Ok(AadParts::ContextLeafCommit {
            block: aad.try_into().map_err(|_| wrong())?,
        }),
        AadForm::MemberApplication => Ok(AadParts::MemberApplication {
            ad: aad.try_into().map_err(|_| wrong())?,
        }),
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
}

/// Why bytes are not a well-formed submission, or why a submission's fields
/// do not agree with one another.
///
/// No variant carries bytes from the input: a variant names a field, a
/// count, a kind or a class.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SubmissionError {
    /// The bytes end before the named field does.
    #[error("submission ends inside {0:?}")]
    Truncated(SubmissionField),
    /// Bytes follow the last field.
    #[error("submission carries {0} bytes after its last field")]
    TrailingBytes(usize),
    /// The version byte is not 1.
    #[error("submission version {0} is not 1")]
    UnsupportedVersion(u8),
    /// A kind byte names no kind (§5.16.5 lists 0x01 to 0x05, 0x10 and 0x11).
    #[error("kind byte {0:#04x} names no kind")]
    UnknownKind(u8),
    /// A field is too long for its `BE32` length prefix.
    #[error("{0:?} is longer than a BE32 length holds")]
    FieldTooLong(SubmissionField),
    /// `ad` is not 99 bytes.
    #[error("ad is {0} bytes, expected 99")]
    AdLength(usize),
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
}

impl SubmissionError {
    /// The reason a running context's refusal carries for this error: every
    /// malformed submission is refused with reason 11 (§5.16.5).
    #[must_use]
    pub const fn refusal_reason(&self) -> RefusalReason {
        RefusalReason::Malformed
    }
}

/// A cursor over bytes a peer sent. Every read compares the length it needs
/// with the bytes left before it reads, so no read runs past the input and
/// no length prefix allocates beyond it.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The bytes not yet read.
    pub(crate) const fn remaining(&self) -> usize {
        self.bytes.len()
    }

    /// The next `n` bytes, or `None` when fewer remain.
    pub(crate) const fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.bytes.len() < n {
            return None;
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Some(head)
    }

    /// The next `N` bytes as an array.
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N).and_then(|bytes| bytes.try_into().ok())
    }

    /// The next byte.
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    /// The next `BE32`.
    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    /// The next `BE64`.
    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    /// The next `BE32(len) ‖ bytes`: `Err(true)` when the prefix itself is
    /// cut short, `Err(false)` when the prefix names more bytes than remain.
    pub(crate) fn prefixed(&mut self) -> Result<&'a [u8], bool> {
        let len = self.u32().ok_or(true)?;
        let len = usize::try_from(len).map_err(|_| false)?;
        self.take(len).ok_or(false)
    }
}

/// `BE32(len(field)) ‖ field` appended to `out`.
pub(crate) fn put_prefixed<E>(
    out: &mut Vec<u8>,
    field: &[u8],
    too_long: impl FnOnce() -> E,
) -> Result<(), E> {
    let len = u32::try_from(field.len()).map_err(|_| too_long())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// The 99-byte header that a kind 0x01, 0x02 or 0x03 submission's
/// `MLSMessage` carries at the start of its `authenticated_data`, and that a
/// subscriber envelope carries first (§5.16.5 "Submission").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SubmitAd {
    /// The submission's `kind`: 0x01, 0x02 or 0x03.
    pub kind: SubmissionKind,
    /// The submission's `class` (§5.16.2 item 1).
    pub class: u8,
    /// The position of the last chain entry its sender verified.
    pub head_position: u64,
    /// The `entry_digest` at `head_position`.
    pub head_entry_digest: [u8; 32],
    /// The sender's sequence number for this submission.
    pub sender_seq: u64,
    /// `SHA-256(side)`.
    pub side_hash: [u8; 32],
}

impl SubmitAd {
    /// The 99 bytes of `ad`.
    #[must_use]
    pub const fn encode(&self) -> [u8; SUBMIT_AD_LEN] {
        let mut out = [0u8; SUBMIT_AD_LEN];
        let (tag, rest) = out.split_at_mut(SUBMIT_AD_TAG.len());
        tag.copy_from_slice(SUBMIT_AD_TAG);
        let (kind, rest) = rest.split_at_mut(1);
        kind[0] = self.kind.byte();
        let (class, rest) = rest.split_at_mut(1);
        class[0] = self.class;
        let (head_position, rest) = rest.split_at_mut(8);
        head_position.copy_from_slice(&self.head_position.to_be_bytes());
        let (head_entry_digest, rest) = rest.split_at_mut(32);
        head_entry_digest.copy_from_slice(&self.head_entry_digest);
        let (sender_seq, side_hash) = rest.split_at_mut(8);
        sender_seq.copy_from_slice(&self.sender_seq.to_be_bytes());
        side_hash.copy_from_slice(&self.side_hash);
        out
    }

    /// Reads `ad` from exactly 99 bytes.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::AdLength`] when `bytes` is not 99 bytes,
    /// [`SubmissionError::AdTag`] when it does not open with the separator,
    /// [`SubmissionError::UnknownKind`] for a kind byte outside 0x01 to 0x05,
    /// and [`SubmissionError::KindCarriesNoAd`] for kind 0x04 or 0x05.
    pub fn decode(bytes: &[u8]) -> Result<Self, SubmissionError> {
        if bytes.len() != SUBMIT_AD_LEN {
            return Err(SubmissionError::AdLength(bytes.len()));
        }
        let mut reader = Reader::new(bytes);
        let truncated = SubmissionError::AdLength(bytes.len());
        if reader.take(SUBMIT_AD_TAG.len()) != Some(SUBMIT_AD_TAG.as_slice()) {
            return Err(SubmissionError::AdTag);
        }
        let kind = SubmissionKind::try_from(reader.u8().ok_or_else(|| truncated.clone())?)?;
        if matches!(
            kind,
            SubmissionKind::ReseatRequest | SubmissionKind::Resubmission
        ) {
            return Err(SubmissionError::KindCarriesNoAd(kind));
        }
        Ok(Self {
            kind,
            class: reader.u8().ok_or_else(|| truncated.clone())?,
            head_position: reader.u64().ok_or_else(|| truncated.clone())?,
            head_entry_digest: reader.array().ok_or_else(|| truncated.clone())?,
            sender_seq: reader.u64().ok_or_else(|| truncated.clone())?,
            side_hash: reader.array().ok_or(truncated)?,
        })
    }
}

/// A submission as a member client sends it (§5.16.5 "Submission").
///
/// [`Self::decode`] checks the form every kind shares. The rules that read
/// a kind's `mls`, `side` and `ad` are [`Self::check`]'s.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Submission {
    /// The submission's kind.
    pub kind: SubmissionKind,
    /// The submission's class (§5.16.2 item 1).
    pub class: u8,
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
    /// a `BE32` length holds.
    pub fn encode(&self) -> Result<Vec<u8>, SubmissionError> {
        let mut out = Vec::with_capacity(83 + 8 + self.side.len() + self.mls.len());
        out.push(SUBMISSION_VERSION);
        out.push(self.kind.byte());
        out.push(self.class);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(self.sender.as_bytes());
        out.extend_from_slice(&self.leaf_index.to_be_bytes());
        out.extend_from_slice(&self.sender_seq.to_be_bytes());
        put_prefixed(&mut out, &self.side, || {
            SubmissionError::FieldTooLong(SubmissionField::Side)
        })?;
        put_prefixed(&mut out, &self.mls, || {
            SubmissionError::FieldTooLong(SubmissionField::Mls)
        })?;
        Ok(out)
    }

    /// Reads a submission.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::Truncated`] naming the first field the bytes end
    /// inside, [`SubmissionError::UnsupportedVersion`],
    /// [`SubmissionError::UnknownKind`] for a kind byte outside 0x01 to 0x05,
    /// and [`SubmissionError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, SubmissionError> {
        use SubmissionError::Truncated as Cut;
        use SubmissionField as F;
        let mut reader = Reader::new(bytes);
        let version = reader.u8().ok_or(Cut(F::Version))?;
        if version != SUBMISSION_VERSION {
            return Err(SubmissionError::UnsupportedVersion(version));
        }
        let kind = SubmissionKind::try_from(reader.u8().ok_or(Cut(F::Kind))?)?;
        let class = reader.u8().ok_or(Cut(F::Class))?;
        let genesis_hash = reader.array().ok_or(Cut(F::GenesisHash))?;
        let sender = Identifier::from_bytes(reader.array().ok_or(Cut(F::Sender))?);
        let leaf_index = reader.u32().ok_or(Cut(F::LeafIndex))?;
        let sender_seq = reader.u64().ok_or(Cut(F::SenderSeq))?;
        let side = reader
            .prefixed()
            .map_err(|in_prefix| Cut(if in_prefix { F::SideLength } else { F::Side }))?;
        let mls = reader
            .prefixed()
            .map_err(|in_prefix| Cut(if in_prefix { F::MlsLength } else { F::Mls }))?;
        if reader.remaining() != 0 {
            return Err(SubmissionError::TrailingBytes(reader.remaining()));
        }
        Ok(Self {
            kind,
            class,
            genesis_hash,
            sender,
            leaf_index,
            sender_seq,
            side: side.to_vec(),
            mls: mls.to_vec(),
        })
    }

    /// `submission_hash = SHA-256(submission)`.
    ///
    /// # Errors
    ///
    /// [`SubmissionError::FieldTooLong`], as [`Self::encode`] returns it.
    pub fn submission_hash(&self) -> Result<[u8; 32], SubmissionError> {
        Ok(Sha256::digest(self.encode()?).into())
    }
}

#[cfg(test)]
mod tests;
