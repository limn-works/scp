//! The carrier for records larger than one node blob.
//!
//! Source: `05-contexts.md` §5.16.7, "Records larger than one blob". A
//! publisher posts a record `R` as `0x00 ‖ R` when `len(R)` is at most
//! `MAX_RECORD_CHUNK_BYTES`. Otherwise it splits `R` into `k = ⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`
//! chunks, seals each chunk as the blob `s_i`, posts `s_i` at `chunk_route_i`,
//! and posts the first blob `0x01 ‖ BE32(len(A)) ‖ A ‖ manifest`:
//!
//! ```text
//! A             = k_A × (BE32(len(f)) ‖ f)               // the kind's fields of R, in order
//! manifest      = BE64(len(R)) ‖ BE32(k) ‖ k × SHA-256(s_i)
//! manifest_hash = SHA-256("SCP-RECORD-MANIFEST-V1:" ‖ manifest)
//! chunk_route_i = SHA-256("SCP-RECORD-CHUNK-V1:" ‖ manifest_hash ‖ BE32(i))
//! ```
//!
//! `scp-protocol` holds no I/O, so the reader is a state machine: the caller
//! opens each blob it fetches and hands the bytes in.
//!
//! One predicate, `travels_single`, decides the form for the writer and
//! the reader alike: `R` travels as `0x00 ‖ R` when `len(R)` is at most
//! `MAX_RECORD_CHUNK_BYTES`, and chunked otherwise, so a chunked record has
//! `k ≥ 2`.

use sha2::{Digest, Sha256};

use zeroize::Zeroizing;

use super::evidence::{
    DROP_TAG, DropEvidence, Equivocation, EvidenceError, EvidenceHead, FOUNDING_TAG,
    FoundingEvidence, OBSERVATION_TAG, ObservationEvidence, evidence_head_fields,
};
use super::head_route::{
    CloseNotice, DivergencePost, FoundingConfirmation, HeadRecord, HeadRouteSeal, ReattestPost,
    close_notice_head_fields,
};
use super::join_key::SealLabel;
use crate::bytes::{Reader, be32_len, put_var};

mod evidence_check;

pub use evidence_check::{
    ChainInForce, DropHeadCheck, HeldChain, HeldChainCheck, ObservationHeadCheck,
};

/// One chunk of a record larger than one blob, the longest `R` of the single
/// form, and the room for a first blob before its seal
/// (`09-security-model.md` §9.18.11).
///
/// It is the largest padding bucket less 2,048 bytes, which hold the seal
/// (48 bytes under a join-time key, 1,681 under MLKEM1024-P384 HPKE) and the
/// bucket's 4-byte length suffix.
pub const MAX_RECORD_CHUNK_BYTES: usize = 260_096;

/// The longest `A` a first blob carries: half of a first blob's room
/// (`09-security-model.md` §9.18.11).
pub const MAX_RECORD_HEAD_BYTES: usize = 131_072;

/// The most chunks of evidence (`09-security-model.md` §9.18.11): a first
/// blob with a 131,072-byte `A` holds 1 + 4 + 131,072 + 12 + 32 × 4,031 =
/// 260,081 bytes, within [`MAX_RECORD_CHUNK_BYTES`].
pub const MAX_EVIDENCE_CHUNKS: u32 = 4_031;

/// The most chunks of an invitation bundle (`09-security-model.md` §9.18.11),
/// by the same arithmetic.
pub const MAX_BUNDLE_CHUNKS: u32 = 4_031;

/// The most chunks of a close notice (`09-security-model.md` §9.18.11): the
/// longest notice is 1,048,369,395 bytes, which fits 4,031 chunks.
pub const MAX_CLOSE_NOTICE_CHUNKS: u32 = 4_031;

/// Domain separator of `manifest_hash`.
const MANIFEST_SEPARATOR: &[u8] = b"SCP-RECORD-MANIFEST-V1:";

/// Domain separator of `chunk_route_i`.
const CHUNK_ROUTE_SEPARATOR: &[u8] = b"SCP-RECORD-CHUNK-V1:";

/// The form byte of a record posted in one blob.
const SINGLE_FORM: u8 = 0x00;

/// The form byte of a first blob.
const FIRST_BLOB_FORM: u8 = 0x01;

/// The kinds of record this carrier posts larger than one blob (§5.16.7
/// table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    /// Founding evidence, `09-security-model.md` §9.9.3 step 1, tag 0x04.
    /// `A` is `tag`, `g`, `si`, `se`, `bh`.
    FoundingEvidence,
    /// Drop evidence, `09-security-model.md` §9.9.3 step 1, tag 0x02. `A` is
    /// `tag`, `r`, `e`.
    DropEvidence,
    /// Observation evidence, `09-security-model.md` §9.9.3 step 1, tag 0x03.
    /// `A` is `tag`, `e`.
    ObservationEvidence,
    /// An invitation bundle (§5.12.3.1). `A` is `genesis_record`, the chain
    /// entry of `add_entry`, `address_record`, `metadata_snapshot.structural`.
    InvitationBundle,
    /// A close notice (§5.16.7, "Close notice"). `A` is `e` and
    /// `BE32(m) ‖ m × assignment`.
    CloseNotice,
}

impl CarrierKind {
    /// How many fields `A` holds for this kind.
    #[must_use]
    pub const fn head_field_count(self) -> usize {
        match self {
            Self::FoundingEvidence => 5,
            Self::DropEvidence => 3,
            Self::InvitationBundle => 4,
            Self::ObservationEvidence | Self::CloseNotice => 2,
        }
    }

    /// The kind's most chunks: [`MAX_EVIDENCE_CHUNKS`],
    /// [`MAX_BUNDLE_CHUNKS`] or [`MAX_CLOSE_NOTICE_CHUNKS`].
    #[must_use]
    pub const fn max_chunks(self) -> u32 {
        match self {
            Self::FoundingEvidence | Self::DropEvidence | Self::ObservationEvidence => {
                MAX_EVIDENCE_CHUNKS
            }
            Self::InvitationBundle => MAX_BUNDLE_CHUNKS,
            Self::CloseNotice => MAX_CLOSE_NOTICE_CHUNKS,
        }
    }

    /// The kind's bound on `len(R)`: its most chunks times
    /// [`MAX_RECORD_CHUNK_BYTES`].
    #[must_use]
    pub const fn max_record_len(self) -> u64 {
        self.max_chunks() as u64 * MAX_RECORD_CHUNK_BYTES as u64
    }
}

/// The type-level name of evidence of every tag. It has no value.
///
/// The evidence seal (`SCP-CONTEXT-EVIDENCE-SEAL-V1`, chunks under
/// `SCP-CONTEXT-EVIDENCE-CHUNK-SEAL-V1`) serves it as a [`RecordSeal`].
#[derive(Debug)]
pub enum EvidenceKind {}

/// The type-level name of founding evidence, the row a [`HeadCheck`]
/// serves. It has no value.
#[derive(Debug)]
pub enum FoundingEvidenceKind {}

/// The type-level name of drop evidence, the row a [`HeadCheck`] serves. It
/// has no value.
#[derive(Debug)]
pub enum DropEvidenceKind {}

/// The type-level name of observation evidence, the row a [`HeadCheck`]
/// serves. It has no value.
#[derive(Debug)]
pub enum ObservationEvidenceKind {}

/// The type-level name of an invitation bundle, the record kind a
/// [`RecordSeal`] or [`HeadCheck`] serves. It has no value.
#[derive(Debug)]
pub enum InvitationBundleKind {}

/// The type-level name of a close notice, the record kind a
/// [`RecordSeal`] or [`HeadCheck`] serves. It has no value.
#[derive(Debug)]
pub enum CloseNoticeKind {}

/// Why a seal could not seal or open a blob. It carries nothing, because the
/// operation that failed names itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the record's seal refused a blob")]
pub struct RecordSealError;

/// Why a record kind's check, or an invitee's consent check, refused `A`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the check refused A")]
pub struct HeadRefusal;

/// The private halves of [`RecordSeal`] and [`HeadCheck`]: only this crate
/// can implement them, and only this crate can call a seal, because
/// [`sealed::Token`] has no constructor outside it.
pub(crate) mod sealed {
    use zeroize::Zeroizing;

    use super::{CarrierKind, HeadRefusal, RecordSealError};

    /// The proof that a seal call comes from this crate.
    #[derive(Clone, Copy)]
    pub struct Token(());

    /// The one [`Token`].
    pub(super) const TOKEN: Token = Token(());

    /// Which blob of a record a seal call is for. A kind seals its chunks
    /// apart from the blob at its route, so a chunk never opens as a single
    /// blob or a first blob.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Part {
        /// A single blob or a first blob: the blob at the record's route.
        Route,
        /// A chunk, at a chunk route.
        Chunk,
    }

    /// Seals and opens the blobs of a record kind. The carrier names the
    /// kind on every call, so one seal that serves two kinds seals each
    /// under its own labels.
    pub trait SealBlobs {
        /// Seals one blob's plaintext.
        fn seal(
            &self,
            token: Token,
            kind: CarrierKind,
            part: Part,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, RecordSealError>;

        /// Opens one sealed blob. The plaintext comes back in a wiping
        /// buffer, because a close notice's holds its `leaf_key`.
        fn open(
            &self,
            token: Token,
            kind: CarrierKind,
            part: Part,
            sealed: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, RecordSealError>;
    }

    /// Runs one record kind's check on `A`.
    pub trait CheckHead {
        /// Checks `A`'s fields, in the order the kind names them.
        fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal>;
    }
}

use sealed::{Part, TOKEN};

/// The seal every blob of a `K` record posts under.
///
/// Only `scp-protocol` implements it: evidence's and a close notice's is
/// [`HeadRouteSeal`], and an invitation bundle's HPKE seal (§5.12.3.1) is
/// RCTX-013's. No caller outside the crate can seal or open a blob through
/// it, and no crate outside it can implement it, so no caller can post a
/// record in plaintext. The bypass names the private supertrait, whose
/// module no other crate can reach:
///
/// ```compile_fail,E0603
/// use scp_protocol::context::record_carrier::sealed::{Part, SealBlobs, Token};
/// use scp_protocol::context::record_carrier::{
///     CarrierKind, EvidenceKind, RecordSeal, RecordSealError,
/// };
/// struct Plaintext;
/// impl SealBlobs for Plaintext {
///     fn seal(&self, _: Token, _: CarrierKind, _: Part, pt: &[u8])
///         -> Result<Vec<u8>, RecordSealError> {
///         Ok(pt.to_vec())
///     }
///     fn open(&self, _: Token, _: CarrierKind, _: Part, sealed: &[u8])
///         -> Result<zeroize::Zeroizing<Vec<u8>>, RecordSealError> {
///         Ok(zeroize::Zeroizing::new(sealed.to_vec()))
///     }
/// }
/// impl RecordSeal<EvidenceKind> for Plaintext {}
/// ```
///
/// The open trait beside it, [`ConsentCheck`], is the positive control:
///
/// ```
/// use scp_protocol::context::record_carrier::{ConsentCheck, HeadRefusal};
/// struct Consents;
/// impl ConsentCheck for Consents {
///     fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
///         Ok(())
///     }
/// }
/// ```
pub trait RecordSeal<K>: sealed::SealBlobs {}

/// A `K` record's check on `A` before any chunk (§5.16.7, "Check on `A`
/// before any chunk").
///
/// Only `scp-protocol` implements it: founding
/// evidence's check verifies `g` under §5.16.6 check 3's operator-set
/// conditions and check 4, and `bh`'s record signatures (RCTX-011); drop and
/// observation evidence's are [`DropHeadCheck`] and [`ObservationHeadCheck`];
/// an invitation
/// bundle's verifies `genesis_record`, `address_record` and the chain entry
/// of `add_entry` (RCTX-013). No crate outside it can implement it, so no
/// caller can authorize a first blob under a check that passes everything:
///
/// ```compile_fail,E0603
/// use scp_protocol::context::record_carrier::sealed::CheckHead;
/// use scp_protocol::context::record_carrier::{FoundingEvidenceKind, HeadCheck, HeadRefusal};
/// struct Yes;
/// impl CheckHead for Yes {
///     fn check(&self, _: &[Vec<u8>]) -> Result<(), HeadRefusal> {
///         Ok(())
///     }
/// }
/// impl HeadCheck<FoundingEvidenceKind> for Yes {}
/// ```
pub trait HeadCheck<K>: sealed::CheckHead {}

/// An invitee's consent check (§5.12.3.1 step 3) on an invitation bundle's
/// `metadata_snapshot.structural`. The invitee's decision is the caller's,
/// so this trait is open.
pub trait ConsentCheck {
    /// Accepts or refuses the bundle's structural metadata.
    ///
    /// # Errors
    ///
    /// [`HeadRefusal`] when the invitee does not consent.
    fn accept(&self, structural: &[u8]) -> Result<(), HeadRefusal>;
}

/// Why a record could not be posted or read.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CarrierError {
    /// The blob at the record's route does not open under its kind's seal.
    #[error("the blob does not open under the record's seal")]
    Open,
    /// The opened blob holds no form byte.
    #[error("opened blob is empty")]
    Empty,
    /// The form byte is neither 0x00 nor 0x01, the two forms §5.16.7
    /// defines.
    #[error("opened blob has form {0:#04x}, neither 0x00 nor 0x01")]
    UnknownForm(u8),
    /// A single-blob post carries an `R` longer than
    /// [`MAX_RECORD_CHUNK_BYTES`].
    #[error("single-blob record of {0} bytes is longer than MAX_RECORD_CHUNK_BYTES")]
    SingleTooLarge(usize),
    /// `A` under the evidence seal does not begin with a `tag` field that
    /// is the one byte of a carried row's tag, 0x02, 0x03 or 0x04, from
    /// which the reader takes its row (§5.16.7, "Records larger than one
    /// blob").
    #[error("A's tag names no carried evidence row")]
    TagMismatch,
    /// `A` does not hold exactly the kind's fields.
    #[error("A holds {found} fields where its kind names {expected}")]
    WrongFieldCount {
        /// The kind's field count.
        expected: usize,
        /// The fields `A` holds, counted up to one past `expected`.
        found: usize,
    },
    /// A length prefix or a field runs past the end of the bytes.
    #[error("first blob bytes end early")]
    Truncated,
    /// Bytes follow the manifest's last hash.
    #[error("first blob carries {0} bytes after the manifest")]
    TrailingBytes(usize),
    /// `k` is not `⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`.
    #[error("manifest names {found} chunks where len(R) needs {expected}")]
    ChunkCountMismatch {
        /// `⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`.
        expected: u64,
        /// The manifest's `k`.
        found: u32,
    },
    /// `len(A)` exceeds [`MAX_RECORD_HEAD_BYTES`].
    #[error("A is {0} bytes, over MAX_RECORD_HEAD_BYTES")]
    HeadTooLarge(u64),
    /// `len(R)` exceeds the kind's bound.
    #[error("record is {0} bytes, over its kind's bound")]
    RecordTooLarge(u64),
    /// A first blob's `len(R)` is at most [`MAX_RECORD_CHUNK_BYTES`], so the
    /// record travels in one blob; every first blob whose `k` is below 2
    /// meets this.
    #[error("first blob names a record of {0} bytes, which travels in one blob")]
    RecordFitsOneBlob(u64),
    /// The record's seal refused to seal a blob.
    #[error("the record's seal refused to seal a blob")]
    Seal,
    /// The kind's check on `A` refused it.
    #[error("the record kind's check refused A")]
    HeadCheckFailed,
    /// A chunk index at or past `k`.
    #[error("chunk index {0} is past the manifest's last chunk")]
    ChunkIndex(u32),
    /// SHA-256 of a blob from a chunk route differs from the manifest's hash
    /// at that index. A route may hold other blobs, so the reader keeps
    /// reading the route.
    #[error("blob for chunk {0} does not hash to the manifest's entry")]
    ChunkHashMismatch(u32),
    /// A blob whose hash matches the manifest did not open.
    #[error("chunk {0} does not open under the record's seal")]
    ChunkOpen(u32),
    /// An opened chunk has a length other than its place requires.
    #[error("chunk {index} opened to {found} bytes where {expected} are required")]
    ChunkLength {
        /// The chunk's index.
        index: u32,
        /// The opened length.
        found: usize,
        /// `MAX_RECORD_CHUNK_BYTES`, or `len(R) − (k − 1) × MAX_RECORD_CHUNK_BYTES`
        /// for the last chunk.
        expected: u64,
    },
    /// The reader holds fewer than `k` chunks, so it holds no record.
    #[error("{held} of {total} chunks held; no record")]
    MissingChunks {
        /// Chunks held.
        held: usize,
        /// `k`.
        total: usize,
    },
    /// The record does not encode or decode as its kind.
    #[error("record: {0}")]
    RecordFields(EvidenceError),
    /// The reassembled record decodes as evidence of another tag than the
    /// one `A` begins with.
    #[error("reassembled record is evidence of another tag than A's")]
    OtherEvidenceTag,
    /// The reassembled record does not frame as a close notice.
    #[error("reassembled record is not a close notice")]
    NotCloseNotice,
    /// A field `A` holds differs from that field of the reassembled record.
    #[error("A's field {0} differs from the reassembled record's")]
    FieldMismatch(usize),
    /// A head-route post opened under one label handed to a read of
    /// another.
    #[error("a post opened under {posted:?} handed to a read of {read:?}")]
    OtherLabel {
        /// The label the post opened under.
        posted: OpenedLabel,
        /// The label the read reads.
        read: OpenedLabel,
    },
    /// The reader refuses an invitation bundle's first blob before it names
    /// any chunk route, until the bundle's seal and check exist (RCTX-013).
    #[error("invitation bundles are refused until their seal and check exist")]
    InvitationBundleRefused,
}

/// An opened blob's form (§5.16.7, "Records larger than one blob").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form<'b> {
    /// `0x00 ‖ R`: the record `R`, at most [`MAX_RECORD_CHUNK_BYTES`] long.
    Single(&'b [u8]),
    /// `0x01 ‖ …`: a first blob, the bytes after its form byte.
    First(&'b [u8]),
}

/// The one reading of an opened blob's form byte, which the carrier's reader
/// and the head-route reader share.
///
/// # Errors
///
/// [`CarrierError::Empty`], [`CarrierError::SingleTooLarge`] and
/// [`CarrierError::UnknownForm`].
pub(crate) fn read_form(opened: &[u8]) -> Result<Form<'_>, CarrierError> {
    match opened.split_first() {
        None => Err(CarrierError::Empty),
        Some((&SINGLE_FORM, record)) => {
            if !u64::try_from(record.len()).is_ok_and(travels_single) {
                return Err(CarrierError::SingleTooLarge(record.len()));
            }
            Ok(Form::Single(record))
        }
        Some((&FIRST_BLOB_FORM, after_form)) => Ok(Form::First(after_form)),
        Some((&other, _)) => Err(CarrierError::UnknownForm(other)),
    }
}

/// `0x00 ‖ R`, a record's single-blob form before its seal, in a wiping
/// buffer, because a close notice's `R` holds its `leaf_key`.
#[must_use]
fn encode_single(record: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(1 + record.len()));
    out.push(SINGLE_FORM);
    out.extend_from_slice(record);
    out
}

/// A record's manifest: its length and the SHA-256 of each sealed chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Manifest {
    record_len: u64,
    chunk_hashes: Vec<[u8; 32]>,
}

/// `manifest_hash = SHA-256("SCP-RECORD-MANIFEST-V1:" ‖ manifest)`.
fn manifest_hash(manifest: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MANIFEST_SEPARATOR);
    hasher.update(manifest);
    hasher.finalize().into()
}

/// `chunk_route_i = SHA-256("SCP-RECORD-CHUNK-V1:" ‖ manifest_hash ‖ BE32(i))`.
///
/// Private: only a writer's [`CarrierRecord::post`] and an authorized reader name a chunk
/// route.
fn chunk_route(manifest_hash: &[u8; 32], index: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(CHUNK_ROUTE_SEPARATOR);
    hasher.update(manifest_hash);
    hasher.update(index.to_be_bytes());
    hasher.finalize().into()
}

/// Whether a record of `record_len` bytes travels as `0x00 ‖ R`: its length
/// is at most [`MAX_RECORD_CHUNK_BYTES`] (§5.16.7). The writer and the reader
/// both call this, so they cannot disagree on a form, and a chunked record has
/// `⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉ ≥ 2` chunks.
const fn travels_single(record_len: u64) -> bool {
    record_len <= MAX_RECORD_CHUNK_BYTES as u64
}

/// `⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`.
const fn chunk_count_for(record_len: u64) -> u64 {
    record_len.div_ceil(MAX_RECORD_CHUNK_BYTES as u64)
}

/// One sealed chunk and the route a publisher posts it at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostedChunk {
    /// `chunk_route_i`.
    pub route: [u8; 32],
    /// The sealed chunk `s_i`.
    pub blob: Vec<u8>,
}

/// The blobs a publisher posts for one record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostedRecord {
    /// `0x00 ‖ R`, sealed, posted at the record's route.
    Single {
        /// The sealed blob.
        blob: Vec<u8>,
    },
    /// A sealed first blob, posted at the record's route, and the sealed
    /// chunks, each at its chunk route.
    Chunked {
        /// The sealed first blob.
        first_blob: Vec<u8>,
        /// The sealed chunks in order, `i` from 0.
        chunks: Vec<PostedChunk>,
    },
}

/// A record the carrier posts, with the seal its kind posts under.
///
/// Each variant names its kind once. The kind fixes `A`, the bound on
/// `len(R)` and the seal's labels, and the carrier derives `R` and `A` from
/// the typed record, so `A` is always fields of `R`.
#[derive(Clone, Copy)]
pub enum CarrierRecord<'a> {
    /// Founding evidence (`09-security-model.md` §9.9.3 step 1, tag 0x04),
    /// posted at the old context's head route.
    FoundingEvidence {
        /// The evidence: `R` is its encoding, `A` its `tag`, `g`, `si`,
        /// `se` and `bh`.
        evidence: &'a FoundingEvidence,
        /// The old context's evidence seal.
        seal: &'a dyn RecordSeal<EvidenceKind>,
    },
    /// Drop evidence (`09-security-model.md` §9.9.3 step 1, tag 0x02),
    /// posted at the old context's head route.
    DropEvidence {
        /// The evidence, tail included: `R` is its encoding, `A` its `tag`,
        /// `r` and `e`.
        evidence: &'a DropEvidence,
        /// The old context's evidence seal.
        seal: &'a dyn RecordSeal<EvidenceKind>,
    },
    /// Observation evidence (`09-security-model.md` §9.9.3 step 1, tag
    /// 0x03), posted at the old context's head route.
    ObservationEvidence {
        /// The evidence: `R` is its encoding, `A` its `tag` and `e`.
        evidence: &'a ObservationEvidence,
        /// The old context's evidence seal.
        seal: &'a dyn RecordSeal<EvidenceKind>,
    },
    /// An equivocation (`09-security-model.md` §9.9.3 step 1, tag 0x01),
    /// posted at the old context's head route under the evidence seal in
    /// the single form only: it is at most 11,845 bytes, and a reader
    /// refuses a first blob of tag 0x01.
    Equivocation {
        /// The evidence, tail included: `R` is its encoding.
        evidence: &'a Equivocation,
        /// The old context's evidence seal.
        seal: &'a dyn RecordSeal<EvidenceKind>,
    },
    /// A head record (§5.16.7, "Heads"), posted in one blob under
    /// `SCP-CONTEXT-HEAD-SEAL-V1`.
    HeadRecord {
        /// The head record with its appended chain entry.
        record: &'a HeadRecord,
        /// The member's head-route seal.
        seal: &'a HeadRouteSeal<'a>,
    },
    /// A divergence post (§5.16.7, "Divergence post"), posted in one blob
    /// under `SCP-CONTEXT-DIVERGENCE-SEAL-V1`.
    DivergencePost {
        /// The post of the member's own chain entry.
        post: &'a DivergencePost,
        /// The member's head-route seal.
        seal: &'a HeadRouteSeal<'a>,
    },
    /// An operator's founding confirmation (§5.16.7, "Founding
    /// confirmation"), posted in one blob under
    /// `SCP-CONTEXT-FOUNDING-SEAL-V1`.
    FoundingConfirmation {
        /// The signed confirmation.
        confirmation: &'a FoundingConfirmation,
        /// The operator's head-route seal.
        seal: &'a HeadRouteSeal<'a>,
    },
    /// A close notice (§5.16.7, "Close notice"), posted under
    /// `SCP-CONTEXT-CLOSE-SEAL-V1`, chunked under
    /// `SCP-CONTEXT-CLOSE-CHUNK-SEAL-V1` past one blob, with `A` its `e`
    /// and `BE32(m) ‖ m × assignment`.
    CloseNotice {
        /// The notice.
        notice: &'a CloseNotice,
        /// The member's head-route seal.
        seal: &'a HeadRouteSeal<'a>,
    },
    /// An operator's `reattest_post` (§5.16.5, "Head re-attestation"),
    /// posted in one blob under `SCP-CONTEXT-REATTEST-SEAL-V1`.
    ReattestPost {
        /// The signed post.
        post: &'a ReattestPost,
        /// The operator's head-route seal.
        seal: &'a HeadRouteSeal<'a>,
    },
}

impl CarrierRecord<'_> {
    /// Seals the record for posting: in one blob when `travels_single`
    /// holds for its length, and otherwise as a first blob and at least two
    /// chunks.
    ///
    /// # Errors
    ///
    /// [`CarrierError::RecordFields`] when the record does not encode,
    /// [`CarrierError::HeadTooLarge`] or [`CarrierError::RecordTooLarge`]
    /// past the carrier's bounds, [`CarrierError::SingleTooLarge`] for a kind
    /// the carrier table does not name whose record exceeds
    /// [`MAX_RECORD_CHUNK_BYTES`], and [`CarrierError::Seal`] when the seal
    /// fails.
    pub fn post(&self) -> Result<PostedRecord, CarrierError> {
        match self {
            Self::FoundingEvidence { evidence, seal } => {
                let record = evidence.encode().map_err(CarrierError::RecordFields)?;
                post_record(
                    CarrierKind::FoundingEvidence,
                    &record,
                    &evidence.head_fields(),
                    *seal,
                )
            }
            Self::DropEvidence { evidence, seal } => {
                let record = evidence.encode().map_err(CarrierError::RecordFields)?;
                post_record(
                    CarrierKind::DropEvidence,
                    &record,
                    &evidence.head_fields(),
                    *seal,
                )
            }
            Self::ObservationEvidence { evidence, seal } => {
                let record = evidence.encode().map_err(CarrierError::RecordFields)?;
                post_record(
                    CarrierKind::ObservationEvidence,
                    &record,
                    &evidence.head_fields(),
                    *seal,
                )
            }
            Self::Equivocation { evidence, seal } => {
                let record = evidence.encode().map_err(CarrierError::RecordFields)?;
                post_evidence_single(&record, *seal)
            }
            Self::HeadRecord { record, seal } => {
                post_single(seal, SealLabel::Head, &record.encode())
            }
            Self::DivergencePost { post, seal } => {
                post_single(seal, SealLabel::Divergence, &post.encode())
            }
            Self::FoundingConfirmation { confirmation, seal } => {
                post_single(seal, SealLabel::Founding, &confirmation.encode())
            }
            Self::CloseNotice { notice, seal } => post_record(
                CarrierKind::CloseNotice,
                &notice.encode(),
                &[&notice.entry().encode(), &notice.assignment_field()],
                *seal,
            ),
            Self::ReattestPost { post, seal } => {
                post_single(seal, SealLabel::Reattest, &post.encode())
            }
        }
    }
}

/// Seals `record` of a kind that travels in one blob only, as `0x00 ‖ R`
/// under `label` (§5.16.7, "Join-time key"): its kind has no row in the
/// carrier table, so a record longer than [`MAX_RECORD_CHUNK_BYTES`] is
/// refused.
fn post_single(
    seal: &HeadRouteSeal<'_>,
    label: SealLabel,
    record: &[u8],
) -> Result<PostedRecord, CarrierError> {
    if !u64::try_from(record.len()).is_ok_and(travels_single) {
        return Err(CarrierError::SingleTooLarge(record.len()));
    }
    Ok(PostedRecord::Single {
        blob: seal
            .seal_under(label, &encode_single(record))
            .map_err(|_| CarrierError::Seal)?,
    })
}

/// Seals evidence `record` that travels in the single form only, as
/// `0x00 ‖ R` under the evidence seal, and refuses one longer than
/// [`MAX_RECORD_CHUNK_BYTES`].
fn post_evidence_single(
    record: &[u8],
    seal: &dyn sealed::SealBlobs,
) -> Result<PostedRecord, CarrierError> {
    if !u64::try_from(record.len()).is_ok_and(travels_single) {
        return Err(CarrierError::SingleTooLarge(record.len()));
    }
    Ok(PostedRecord::Single {
        blob: seal
            .seal(
                TOKEN,
                CarrierKind::FoundingEvidence,
                Part::Route,
                &encode_single(record),
            )
            .map_err(|RecordSealError| CarrierError::Seal)?,
    })
}

/// Seals `record` of `kind` with `head_fields` as `A`: the step every
/// [`CarrierRecord`] variant runs once it has derived `R` and `A`.
pub(crate) fn post_record(
    kind: CarrierKind,
    record: &[u8],
    head_fields: &[&[u8]],
    seal: &dyn sealed::SealBlobs,
) -> Result<PostedRecord, CarrierError> {
    let record_len =
        u64::try_from(record.len()).map_err(|_| CarrierError::RecordTooLarge(u64::MAX))?;
    if travels_single(record_len) {
        return Ok(PostedRecord::Single {
            blob: seal
                .seal(TOKEN, kind, Part::Route, &encode_single(record))
                .map_err(|RecordSealError| CarrierError::Seal)?,
        });
    }
    // `len(A)` is bounded before any byte of `A` is framed, so every length
    // prefix below fits a `BE32`.
    let head_len = head_fields
        .iter()
        .try_fold(0usize, |len, field| {
            len.checked_add(4)?.checked_add(field.len())
        })
        .and_then(|len| u64::try_from(len).ok())
        .unwrap_or(u64::MAX);
    if head_len > MAX_RECORD_HEAD_BYTES as u64 {
        return Err(CarrierError::HeadTooLarge(head_len));
    }
    if record_len > kind.max_record_len() {
        return Err(CarrierError::RecordTooLarge(record_len));
    }
    let mut sealed_chunks = Vec::new();
    for chunk in record.chunks(MAX_RECORD_CHUNK_BYTES) {
        sealed_chunks.push(
            seal.seal(TOKEN, kind, Part::Chunk, chunk)
                .map_err(|RecordSealError| CarrierError::Seal)?,
        );
    }
    // `0x01 ‖ BE32(len(A)) ‖ A ‖ manifest`, where
    // `manifest = BE64(len(R)) ‖ BE32(k) ‖ k × SHA-256(s_i)`.
    let too_large = CarrierError::HeadTooLarge(head_len);
    let mut first = Vec::new();
    first.push(FIRST_BLOB_FORM);
    first.extend_from_slice(
        &be32_len(usize::try_from(head_len).map_err(|_| too_large)?).ok_or(too_large)?,
    );
    for field in head_fields {
        put_var(&mut first, field).ok_or(too_large)?;
    }
    let manifest_start = first.len();
    first.extend_from_slice(&record_len.to_be_bytes());
    first.extend_from_slice(
        &be32_len(sealed_chunks.len()).ok_or(CarrierError::RecordTooLarge(record_len))?,
    );
    for blob in &sealed_chunks {
        first.extend_from_slice(&Sha256::digest(blob));
    }
    let hash = manifest_hash(&first[manifest_start..]);
    let mut chunks = Vec::with_capacity(sealed_chunks.len());
    for (index, blob) in (0u32..).zip(sealed_chunks) {
        chunks.push(PostedChunk {
            route: chunk_route(&hash, index),
            blob,
        });
    }
    Ok(PostedRecord::Chunked {
        first_blob: seal
            .seal(TOKEN, kind, Part::Route, &first)
            .map_err(|RecordSealError| CarrierError::Seal)?,
        chunks,
    })
}

/// A read of a record found at a head route, evidence or a close notice:
/// the label it opened under, named once, with the checks and the seal that
/// label's rows need.
///
/// An evidence read holds a check for each carried row, founding, drop and
/// observation, because the reader takes the row from the `tag` that begins
/// `A` (§5.16.7, "Records larger than one blob"). The reader keeps this
/// value for the whole read, so every chunk of one record opens under one
/// seal and the first blob's `A` meets its own row's check. A seal or a
/// check of another kind does not compile in a variant,
/// and an invitation bundle, which a head route never holds, has its own
/// read, [`InvitationBundleRead`]:
///
/// ```compile_fail,E0277
/// use scp_protocol::context::head_route::HeadRouteSeal;
/// use scp_protocol::context::record_carrier::{
///     ConsentCheck, HeadCheck, InvitationBundleKind, InvitationBundleRead,
/// };
/// fn bundle<'a>(
///     check: &'a dyn HeadCheck<InvitationBundleKind>,
///     consent: &'a dyn ConsentCheck,
///     seal: &'a HeadRouteSeal<'a>,
/// ) -> InvitationBundleRead<'a> {
///     InvitationBundleRead { check, consent, seal }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::head_route::HeadRouteSeal;
/// use scp_protocol::context::record_carrier::{
///     CarrierRead, DropEvidenceKind, FoundingEvidenceKind, HeadCheck, ObservationEvidenceKind,
/// };
/// fn evidence<'a>(
///     founding: &'a dyn HeadCheck<FoundingEvidenceKind>,
///     drop: &'a dyn HeadCheck<DropEvidenceKind>,
///     observation: &'a dyn HeadCheck<ObservationEvidenceKind>,
///     seal: &'a HeadRouteSeal<'a>,
/// ) -> CarrierRead<'a> {
///     CarrierRead::Evidence { founding, drop, observation, seal }
/// }
/// ```
///
/// It reads only an [`OpenedPost`], the blob
/// [`HeadRouteSeal::open_head_route_blob`] opened under exactly one of the
/// eight head-route labels (§5.16.7, "Join-time key"), so no read of these
/// kinds opens a blob under its own label alone. No method takes the sealed
/// bytes:
///
/// ```compile_fail,E0599
/// use scp_protocol::context::record_carrier::{CarrierError, CarrierRead, ReadPost};
/// fn read<'a>(read: CarrierRead<'a>, sealed: &[u8]) -> Result<ReadPost<'a>, CarrierError> {
///     read.read(sealed)
/// }
/// ```
#[derive(Clone, Copy)]
pub enum CarrierRead<'a> {
    /// Evidence at an old context's head route, under
    /// `SCP-CONTEXT-EVIDENCE-SEAL-V1`.
    Evidence {
        /// Founding evidence's check on `A` (tag 0x04).
        founding: &'a dyn HeadCheck<FoundingEvidenceKind>,
        /// Drop evidence's check on `A` (tag 0x02).
        drop: &'a dyn HeadCheck<DropEvidenceKind>,
        /// Observation evidence's check on `A` (tag 0x03).
        observation: &'a dyn HeadCheck<ObservationEvidenceKind>,
        /// The old context's evidence seal, which opens its chunks.
        seal: &'a dyn RecordSeal<EvidenceKind>,
    },
    /// A close notice at a context's head route.
    CloseNotice {
        /// A close notice's check on `A`.
        check: &'a dyn HeadCheck<CloseNoticeKind>,
        /// The context's head-route seal, which opens its chunks.
        seal: &'a dyn RecordSeal<CloseNoticeKind>,
    },
}

impl std::fmt::Debug for CarrierRead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CarrierRead::{:?}", self.label())
    }
}

impl<'a> CarrierRead<'a> {
    /// The head-route label whose posts this read reads.
    #[must_use]
    pub const fn label(&self) -> OpenedLabel {
        match self {
            Self::Evidence { .. } => OpenedLabel::Evidence,
            Self::CloseNotice { .. } => OpenedLabel::Close,
        }
    }

    /// Reads a blob the head-route reader opened
    /// ([`HeadRouteSeal::open_head_route_blob`]), so a blob at a head route
    /// opens once, under the one label that opens it.
    ///
    /// # Errors
    ///
    /// [`CarrierError::OtherLabel`] when the post opened under another
    /// label than this read reads, and otherwise the [`CarrierError`] of the
    /// first rule the opened bytes break.
    pub fn read_opened_post(self, post: OpenedPost) -> Result<ReadPost<'a>, CarrierError> {
        let OpenedPost { label, opened } = post;
        if label != self.label() {
            return Err(CarrierError::OtherLabel {
                posted: label,
                read: self.label(),
            });
        }
        read_opened(ReadOf::HeadRoute(self), &opened)
    }
}

/// A read of an invitation bundle at an invitee's invitations route
/// (§5.12.3.1), which opens under the bundle's own seal and never at a head
/// route.
#[derive(Clone, Copy)]
pub struct InvitationBundleRead<'a> {
    /// The bundle's check on `A`.
    pub check: &'a dyn HeadCheck<InvitationBundleKind>,
    /// The invitee's consent check.
    pub consent: &'a dyn ConsentCheck,
    /// The bundle's seal to the invitee.
    pub seal: &'a dyn RecordSeal<InvitationBundleKind>,
}

impl std::fmt::Debug for InvitationBundleRead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InvitationBundleRead")
    }
}

impl<'a> InvitationBundleRead<'a> {
    /// Opens a blob from the bundle's route under the bundle's seal and
    /// reads it.
    ///
    /// # Errors
    ///
    /// [`CarrierError::Open`] for a blob that does not open, and otherwise
    /// the [`CarrierError`] of the first rule the opened bytes break.
    pub fn read(self, sealed: &[u8]) -> Result<ReadPost<'a>, CarrierError> {
        let opened = self
            .seal
            .open(TOKEN, CarrierKind::InvitationBundle, Part::Route, sealed)
            .map_err(|RecordSealError| CarrierError::Open)?;
        read_opened(ReadOf::InvitationBundle, &opened)
    }
}

/// The read a first blob was parsed under.
#[derive(Debug, Clone, Copy)]
enum ReadOf<'a> {
    /// A kind found at a head route.
    HeadRoute(CarrierRead<'a>),
    /// An invitation bundle, whose first blob `authorize` refuses until its
    /// seal and check exist (RCTX-013), so the read keeps no check.
    InvitationBundle,
}

impl ReadOf<'_> {
    /// The row of a first blob whose `A` is `head`: a close notice's or a
    /// bundle's own, and for evidence the row the `tag` that begins `A`
    /// names (§5.16.7, "Records larger than one blob").
    fn row(&self, head: &[u8]) -> Result<CarrierKind, CarrierError> {
        match self {
            Self::HeadRoute(CarrierRead::Evidence { .. }) => {
                match Reader::new(head).var().ok_or(CarrierError::Truncated)? {
                    [FOUNDING_TAG] => Ok(CarrierKind::FoundingEvidence),
                    [DROP_TAG] => Ok(CarrierKind::DropEvidence),
                    [OBSERVATION_TAG] => Ok(CarrierKind::ObservationEvidence),
                    _ => Err(CarrierError::TagMismatch),
                }
            }
            Self::HeadRoute(CarrierRead::CloseNotice { .. }) => Ok(CarrierKind::CloseNotice),
            Self::InvitationBundle => Ok(CarrierKind::InvitationBundle),
        }
    }
}

/// Reads an opened blob under `read`.
fn read_opened<'a>(read: ReadOf<'a>, opened: &[u8]) -> Result<ReadPost<'a>, CarrierError> {
    match read_form(opened)? {
        Form::Single(record) => Ok(ReadPost::Single(Zeroizing::new(record.to_vec()))),
        Form::First(after_form) => FirstBlob::parse(read, after_form).map(ReadPost::First),
    }
}

/// The head-route label a carried record's blob opened under (§5.16.7,
/// "Join-time key").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenedLabel {
    /// `SCP-CONTEXT-EVIDENCE-SEAL-V1`: evidence of any tag.
    Evidence,
    /// `SCP-CONTEXT-CLOSE-SEAL-V1`: a close notice.
    Close,
}

/// A blob opened at a head route under the label of a kind the carrier reads.
///
/// It holds the opened bytes with their form byte, which only
/// [`CarrierRead::read_opened_post`] reads. Its fields are private, so no
/// caller hands a read bytes that did not open under that kind's label:
///
/// ```compile_fail,E0451
/// use scp_protocol::context::record_carrier::{OpenedLabel, OpenedPost};
/// fn forged() -> OpenedPost {
///     OpenedPost {
///         label: OpenedLabel::Evidence,
///         opened: zeroize::Zeroizing::new(vec![0x00]),
///     }
/// }
/// ```
///
/// ```
/// use scp_protocol::context::record_carrier::{CarrierError, CarrierRead, OpenedPost, ReadPost};
/// fn read<'a>(read: CarrierRead<'a>, post: OpenedPost) -> Result<ReadPost<'a>, CarrierError> {
///     read.read_opened_post(post)
/// }
/// ```
pub struct OpenedPost {
    label: OpenedLabel,
    opened: Zeroizing<Vec<u8>>,
}

impl OpenedPost {
    /// The blob opened under `label`, form byte included.
    pub(crate) const fn new(label: OpenedLabel, opened: Zeroizing<Vec<u8>>) -> Self {
        Self { label, opened }
    }

    /// The label that opened the blob.
    #[must_use]
    pub const fn label(&self) -> OpenedLabel {
        self.label
    }
}

impl std::fmt::Debug for OpenedPost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedPost")
            .field("label", &self.label)
            .field("len", &self.opened.len())
            .finish()
    }
}

/// What a blob at a record's route holds. Its `Debug` prints a single
/// record's length and no byte of it, since a close notice's `R` holds
/// `leaf_key`.
pub enum ReadPost<'a> {
    /// The whole record `R`, posted in one blob, in a wiping buffer.
    Single(Zeroizing<Vec<u8>>),
    /// A first blob; its chunks follow once its head is authorized.
    First(FirstBlob<'a>),
}

impl std::fmt::Debug for ReadPost<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Single(record) => f
                .debug_struct("Single")
                .field("len", &record.len())
                .finish(),
            Self::First(first) => f.debug_tuple("First").field(first).finish(),
        }
    }
}

/// A parsed first blob. It exposes `A` and the record's length, and no chunk
/// route.
#[derive(Debug)]
pub struct FirstBlob<'a> {
    read: ReadOf<'a>,
    kind: CarrierKind,
    head_fields: Vec<Vec<u8>>,
    manifest: Manifest,
    manifest_hash: [u8; 32],
}

impl<'a> FirstBlob<'a> {
    /// Parses an opened first blob after its form byte,
    /// `BE32(len(A)) ‖ A ‖ manifest`.
    ///
    /// # Errors
    ///
    /// The [`CarrierError`] of the first rule the bytes break.
    fn parse(read: ReadOf<'a>, after_form: &[u8]) -> Result<Self, CarrierError> {
        let mut reader = Reader::new(after_form);
        let head_len = reader.be32().ok_or(CarrierError::Truncated)?;
        let head_len = usize::try_from(head_len)
            .ok()
            .filter(|len| *len <= MAX_RECORD_HEAD_BYTES)
            .ok_or_else(|| CarrierError::HeadTooLarge(u64::from(head_len)))?;
        let head = reader.take(head_len).ok_or(CarrierError::Truncated)?;
        // An evidence row is the one its `tag` names, read before any other
        // field, so `A` splits by that row's fields.
        let kind = read.row(head)?;
        let head_fields = split_head(kind, head)?;
        let manifest = reader.rest();
        let record_len = reader.be64().ok_or(CarrierError::Truncated)?;
        let k = reader.be32().ok_or(CarrierError::Truncated)?;
        if record_len > kind.max_record_len() {
            return Err(CarrierError::RecordTooLarge(record_len));
        }
        // With len(R) bounded, k equal to ⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉ is
        // at most the kind's chunk bound, so the hash list below is bounded.
        let expected = chunk_count_for(record_len);
        if u64::from(k) != expected {
            return Err(CarrierError::ChunkCountMismatch { expected, found: k });
        }
        if travels_single(record_len) {
            return Err(CarrierError::RecordFitsOneBlob(record_len));
        }
        let hashes_len = usize::try_from(k)
            .ok()
            .and_then(|k| k.checked_mul(32))
            .ok_or(CarrierError::Truncated)?;
        match reader.remaining().cmp(&hashes_len) {
            std::cmp::Ordering::Less => return Err(CarrierError::Truncated),
            std::cmp::Ordering::Greater => {
                return Err(CarrierError::TrailingBytes(reader.remaining() - hashes_len));
            }
            std::cmp::Ordering::Equal => {}
        }
        // The manifest's bytes are exactly the rest of the blob from `len(R)`
        // on, so its hash is taken over them as read.
        Ok(Self {
            read,
            kind,
            head_fields,
            manifest: Manifest {
                record_len,
                chunk_hashes: reader.rest().as_chunks::<32>().0.to_vec(),
            },
            manifest_hash: manifest_hash(manifest),
        })
    }

    /// The record kind this first blob was read as: for evidence, the row
    /// its `tag` names.
    #[must_use]
    pub const fn kind(&self) -> CarrierKind {
        self.kind
    }

    /// `A`'s fields, in the order the kind names them.
    #[must_use]
    pub fn head_fields(&self) -> &[Vec<u8>] {
        &self.head_fields
    }

    /// `len(R)`, as the manifest states it.
    #[must_use]
    pub const fn record_len(&self) -> u64 {
        self.manifest.record_len
    }

    /// `k`, the number of chunks.
    #[must_use]
    pub const fn chunk_count(&self) -> usize {
        self.manifest.chunk_hashes.len()
    }
}

impl<'a> FirstBlob<'a> {
    /// Runs the kind's check on `A`, then yields the chunk-naming head.
    ///
    /// Only the [`AuthorizedHead`] it returns names chunk routes. `FirstBlob`
    /// itself has no method that names a chunk route:
    ///
    /// ```compile_fail,E0599
    /// use scp_protocol::context::record_carrier::FirstBlob;
    /// fn routes(first: &FirstBlob<'_>) -> Vec<[u8; 32]> {
    ///     first.chunk_routes()
    /// }
    /// ```
    ///
    /// ```
    /// use scp_protocol::context::record_carrier::AuthorizedHead;
    /// fn routes(head: &AuthorizedHead<'_>) -> Vec<[u8; 32]> {
    ///     head.chunk_routes()
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`CarrierError::HeadCheckFailed`] when the row's check refuses `A`,
    /// and [`CarrierError::InvitationBundleRefused`] for an invitation
    /// bundle, before its check or the invitee's consent runs.
    pub fn authorize(self) -> Result<AuthorizedHead<'a>, CarrierError> {
        let seal: &'a dyn sealed::SealBlobs = match self.read {
            ReadOf::HeadRoute(CarrierRead::Evidence {
                founding,
                drop,
                observation,
                seal,
            }) => {
                // `parse` took the row from `A`'s `tag`, so an evidence read
                // holds one of the three evidence kinds.
                let check: &dyn sealed::CheckHead = match self.kind {
                    CarrierKind::DropEvidence => drop,
                    CarrierKind::ObservationEvidence => observation,
                    CarrierKind::FoundingEvidence => founding,
                    CarrierKind::InvitationBundle | CarrierKind::CloseNotice => {
                        return Err(CarrierError::TagMismatch);
                    }
                };
                check
                    .check(&self.head_fields)
                    .map_err(|HeadRefusal| CarrierError::HeadCheckFailed)?;
                seal
            }
            ReadOf::HeadRoute(CarrierRead::CloseNotice { check, seal }) => {
                check
                    .check(&self.head_fields)
                    .map_err(|HeadRefusal| CarrierError::HeadCheckFailed)?;
                seal
            }
            // Stub — see RCTX-013: the bundle's per-blob HPKE seal
            // (§5.12.3.1) and its check on `A` are built by the part that
            // builds the bundle. Until then a bundle is refused here, before
            // its check, the invitee's consent, or any chunk route.
            ReadOf::InvitationBundle => {
                return Err(CarrierError::InvitationBundleRefused);
            }
        };
        let chunks = vec![None; self.manifest.chunk_hashes.len()];
        Ok(AuthorizedHead {
            kind: self.kind,
            seal,
            head_fields: self.head_fields,
            manifest: self.manifest,
            manifest_hash: self.manifest_hash,
            chunks,
        })
    }
}

/// How many of a record's chunks a reader holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkProgress {
    /// Chunks held.
    pub held: usize,
    /// `k`.
    pub total: usize,
}

/// A first blob whose `A` passed its kind's check.
///
/// Only this type names chunk routes and accepts chunks, and it opens each chunk under
/// the seal its first blob was read under. It holds each opened chunk in a
/// wiping buffer.
pub struct AuthorizedHead<'a> {
    kind: CarrierKind,
    seal: &'a dyn sealed::SealBlobs,
    head_fields: Vec<Vec<u8>>,
    manifest: Manifest,
    manifest_hash: [u8; 32],
    chunks: Vec<Option<Zeroizing<Vec<u8>>>>,
}

impl std::fmt::Debug for AuthorizedHead<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizedHead")
            .field("record_len", &self.manifest.record_len)
            .field("progress", &self.progress())
            .finish_non_exhaustive()
    }
}

impl AuthorizedHead<'_> {
    /// `chunk_route_i` for each `i` from 0 to `k − 1`: the routes to fetch.
    #[must_use]
    pub fn chunk_routes(&self) -> Vec<[u8; 32]> {
        (0u32..)
            .zip(&self.manifest.chunk_hashes)
            .map(|(index, _)| chunk_route(&self.manifest_hash, index))
            .collect()
    }

    /// Hands in one blob fetched from `chunk_route_i`.
    ///
    /// The blob's SHA-256 is compared with the manifest's hash at `index`
    /// before the chunk seal opens it, and the opened chunk must be
    /// `MAX_RECORD_CHUNK_BYTES` long, or the remainder for the last chunk.
    ///
    /// # Errors
    ///
    /// [`CarrierError::ChunkIndex`] for an index at or past `k`,
    /// [`CarrierError::ChunkHashMismatch`] for another blob on the route,
    /// which leaves the reader's state unchanged, and
    /// [`CarrierError::ChunkOpen`] or [`CarrierError::ChunkLength`] for a
    /// blob whose hash matches but whose content fails.
    pub fn accept_chunk(
        &mut self,
        index: u32,
        sealed: &[u8],
    ) -> Result<ChunkProgress, CarrierError> {
        let slot = usize::try_from(index).map_err(|_| CarrierError::ChunkIndex(index))?;
        let expected_hash = self
            .manifest
            .chunk_hashes
            .get(slot)
            .ok_or(CarrierError::ChunkIndex(index))?;
        if <[u8; 32]>::from(Sha256::digest(sealed)) != *expected_hash {
            return Err(CarrierError::ChunkHashMismatch(index));
        }
        if self.chunks[slot].is_none() {
            let opened = self
                .seal
                .open(TOKEN, self.kind, Part::Chunk, sealed)
                .map_err(|RecordSealError| CarrierError::ChunkOpen(index))?;
            let expected_len = self.chunk_len(slot);
            if u64::try_from(opened.len()).ok() != Some(expected_len) {
                return Err(CarrierError::ChunkLength {
                    index,
                    found: opened.len(),
                    expected: expected_len,
                });
            }
            self.chunks[slot] = Some(opened);
        }
        Ok(self.progress())
    }

    /// The length the chunk at `slot` opens to.
    fn chunk_len(&self, slot: usize) -> u64 {
        let full = MAX_RECORD_CHUNK_BYTES as u64;
        if slot + 1 < self.chunks.len() {
            full
        } else {
            let before = u64::try_from(slot).map_or(u64::MAX, |s| s.saturating_mul(full));
            self.manifest.record_len.saturating_sub(before)
        }
    }

    fn progress(&self) -> ChunkProgress {
        ChunkProgress {
            held: self.chunks.iter().filter(|c| c.is_some()).count(),
            total: self.chunks.len(),
        }
    }

    /// Reassembles `R` and compares its fields with `A`'s.
    ///
    /// It concatenates the `k` chunks in order into `R`, in a wiping buffer,
    /// reads `R`'s fields as its kind names them (founding evidence's
    /// `tag`, `g`, `si`, `se` and `bh`; drop evidence's `tag`, `r` and
    /// `e`; observation evidence's `tag` and `e`; a close notice's `e` and
    /// `BE32(m) ‖ m × assignment`), and compares each with the same field of
    /// `A`.
    ///
    /// # Errors
    ///
    /// [`CarrierError::MissingChunks`] while any chunk is missing,
    /// [`CarrierError::RecordFields`] or
    /// [`CarrierError::OtherEvidenceTag`] when evidence's `R` is not evidence
    /// of `A`'s tag, [`CarrierError::NotCloseNotice`] when a close
    /// notice's `R` does not frame as one, and
    /// [`CarrierError::FieldMismatch`] when a field differs.
    pub fn finish(self) -> Result<Zeroizing<Vec<u8>>, CarrierError> {
        let progress = self.progress();
        if progress.held != progress.total {
            return Err(CarrierError::MissingChunks {
                held: progress.held,
                total: progress.total,
            });
        }
        // `len(R)` is reserved once, bounded by the kind in `parse`, and each
        // chunk is dropped once copied, so `R` is never held twice.
        let record_len = self.manifest.record_len;
        let mut record = Zeroizing::new(Vec::with_capacity(
            usize::try_from(record_len).map_err(|_| CarrierError::RecordTooLarge(record_len))?,
        ));
        for chunk in self.chunks.into_iter().flatten() {
            record.extend_from_slice(&chunk);
        }
        match self.kind {
            CarrierKind::FoundingEvidence
            | CarrierKind::DropEvidence
            | CarrierKind::ObservationEvidence => {
                let head = evidence_head_fields(&record).map_err(CarrierError::RecordFields)?;
                let from_record: &[&[u8]] = match (self.kind, &head) {
                    (CarrierKind::FoundingEvidence, EvidenceHead::Founding(fields)) => fields,
                    (CarrierKind::DropEvidence, EvidenceHead::Drop(fields)) => fields,
                    (CarrierKind::ObservationEvidence, EvidenceHead::Observation(fields)) => fields,
                    _ => return Err(CarrierError::OtherEvidenceTag),
                };
                compare_head(from_record, &self.head_fields)?;
            }
            CarrierKind::CloseNotice => {
                let from_record =
                    close_notice_head_fields(&record).ok_or(CarrierError::NotCloseNotice)?;
                compare_head(&from_record, &self.head_fields)?;
            }
            // `authorize` refuses a bundle before any `AuthorizedHead` exists.
            CarrierKind::InvitationBundle => return Err(CarrierError::InvitationBundleRefused),
        }
        Ok(record)
    }
}

/// Compares each field read from `R` with the same field of `A`.
fn compare_head(from_record: &[&[u8]], head_fields: &[Vec<u8>]) -> Result<(), CarrierError> {
    for (index, (from_r, from_a)) in from_record.iter().zip(head_fields).enumerate() {
        if *from_r != from_a.as_slice() {
            return Err(CarrierError::FieldMismatch(index));
        }
    }
    Ok(())
}

/// Test doubles for the sealed traits.
///
/// They serve this crate's tests, the fuzz targets and integration tests.
/// Compiled only under `cfg(test)` or the
/// `testing` feature, which no shipped build enables
/// (`scripts/check-shipped-feature-graph.sh`).
#[cfg(any(test, feature = "testing"))]
pub mod testing {
    use zeroize::Zeroizing;

    use super::{
        CarrierKind, CloseNoticeKind, DropEvidenceKind, EvidenceKind, FoundingEvidenceKind,
        HeadCheck, HeadRefusal, InvitationBundleKind, ObservationEvidenceKind, OpenedLabel,
        OpenedPost, RecordSeal, RecordSealError, sealed,
    };

    /// A seal whose blob is its plaintext, so a test can place any bytes on
    /// a route.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct PlainSeal;

    impl sealed::SealBlobs for PlainSeal {
        fn seal(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: sealed::Part,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, RecordSealError> {
            Ok(plaintext.to_vec())
        }

        fn open(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: sealed::Part,
            sealed: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, RecordSealError> {
            Ok(Zeroizing::new(sealed.to_vec()))
        }
    }

    /// The [`OpenedPost`] under `label` that a [`PlainSeal`] blob stands
    /// for: the blob is its own plaintext, so a test or fuzz target reads any
    /// bytes as a post that opened under `label`.
    #[must_use]
    pub fn plain_opened_post(label: OpenedLabel, blob: &[u8]) -> OpenedPost {
        OpenedPost::new(label, Zeroizing::new(blob.to_vec()))
    }

    impl RecordSeal<EvidenceKind> for PlainSeal {}
    impl RecordSeal<InvitationBundleKind> for PlainSeal {}
    impl RecordSeal<CloseNoticeKind> for PlainSeal {}

    /// A check that passes every `A`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct PassingCheck;

    impl sealed::CheckHead for PassingCheck {
        fn check(&self, _head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
            Ok(())
        }
    }

    impl HeadCheck<FoundingEvidenceKind> for PassingCheck {}
    impl HeadCheck<DropEvidenceKind> for PassingCheck {}
    impl HeadCheck<ObservationEvidenceKind> for PassingCheck {}
    impl HeadCheck<InvitationBundleKind> for PassingCheck {}
    impl HeadCheck<CloseNoticeKind> for PassingCheck {}
}

/// Splits `A` into exactly the kind's fields, refusing a different count.
fn split_head(kind: CarrierKind, head: &[u8]) -> Result<Vec<Vec<u8>>, CarrierError> {
    let expected = kind.head_field_count();
    let mut reader = Reader::new(head);
    let mut fields = Vec::with_capacity(expected);
    while reader.remaining() != 0 {
        if fields.len() == expected {
            return Err(CarrierError::WrongFieldCount {
                expected,
                found: expected + 1,
            });
        }
        fields.push(reader.var().ok_or(CarrierError::Truncated)?.to_vec());
    }
    if fields.len() != expected {
        return Err(CarrierError::WrongFieldCount {
            expected,
            found: fields.len(),
        });
    }
    Ok(fields)
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use zeroize::Zeroizing;

    use super::testing::{PassingCheck, PlainSeal, plain_opened_post};
    use super::*;
    use crate::context::evidence::{FoundingCondition, FoundingEvidenceFields};
    use crate::context::head_route::{HeadRouteError, HeadRouteRecord, carried_label};
    use crate::context::join_key::{JoinKey, JoinKeySeal};
    use crate::context::test_fixtures::{
        fixture, fixture_key, spec_block, spec_bytes, vector_101_genesis_hash,
    };
    use crate::test_kel::TestResult;

    fn evidence_seal(key: &JoinKey) -> HeadRouteSeal<'_> {
        HeadRouteSeal::new(key, fixture("carrier genesis"))
    }

    /// A read of evidence whose every row's check passes every `A`.
    fn evidence_read(seal: &dyn RecordSeal<EvidenceKind>) -> CarrierRead<'_> {
        CarrierRead::Evidence {
            founding: &PassingCheck,
            drop: &PassingCheck,
            observation: &PassingCheck,
            seal,
        }
    }

    /// Every kind the carrier names.
    const ALL_KINDS: [CarrierKind; 5] = [
        CarrierKind::FoundingEvidence,
        CarrierKind::DropEvidence,
        CarrierKind::ObservationEvidence,
        CarrierKind::InvitationBundle,
        CarrierKind::CloseNotice,
    ];

    /// The `tag` an evidence row's `A` begins with, `None` for a kind that
    /// is not evidence.
    const fn row_tag(kind: CarrierKind) -> Option<u8> {
        match kind {
            CarrierKind::FoundingEvidence => Some(FOUNDING_TAG),
            CarrierKind::DropEvidence => Some(DROP_TAG),
            CarrierKind::ObservationEvidence => Some(OBSERVATION_TAG),
            CarrierKind::InvitationBundle | CarrierKind::CloseNotice => None,
        }
    }

    /// Reads `opened` as a blob of `kind` posted under [`PlainSeal`], whose
    /// blob is its plaintext.
    fn read_plain(kind: CarrierKind, opened: &[u8]) -> Result<ReadPost<'static>, CarrierError> {
        match kind {
            CarrierKind::FoundingEvidence
            | CarrierKind::DropEvidence
            | CarrierKind::ObservationEvidence => {
                read_plain_post(evidence_read(&PlainSeal), opened)
            }
            CarrierKind::InvitationBundle => InvitationBundleRead {
                check: &PassingCheck,
                consent: &Consenting,
                seal: &PlainSeal,
            }
            .read(opened),
            CarrierKind::CloseNotice => read_plain_post(
                CarrierRead::CloseNotice {
                    check: &PassingCheck,
                    seal: &PlainSeal,
                },
                opened,
            ),
        }
    }

    /// Reads `blob`, posted under a seal whose blob is its plaintext, as
    /// the post the head-route reader opened for `read`'s kind.
    fn read_plain_post<'a>(
        read: CarrierRead<'a>,
        blob: &[u8],
    ) -> Result<ReadPost<'a>, CarrierError> {
        read.read_opened_post(plain_opened_post(read.label(), blob))
    }

    /// Reads `blob`, sealed at the head route of `seal`, as a reader does:
    /// the head-route reader opens it under exactly one label, and `read`
    /// reads the opened post.
    fn read_sealed<'a>(
        read: CarrierRead<'a>,
        seal: &HeadRouteSeal<'_>,
        blob: &[u8],
    ) -> TestResult<ReadPost<'a>> {
        let (HeadRouteRecord::Evidence(post) | HeadRouteRecord::CloseFirst(post)) =
            seal.open_head_route_blob(blob)?
        else {
            return Err("the blob read as a record the carrier does not read".into());
        };
        Ok(read.read_opened_post(post)?)
    }

    /// Founding evidence's `A`: its tag, then [`evidence_head`]'s fields
    /// other than `c`, which `A` does not carry.
    fn tagged_head() -> Vec<Vec<u8>> {
        let [g, _c, si, se, bh] = evidence_head();
        vec![vec![FOUNDING_TAG], g, si, se, bh]
    }

    /// A consent check that accepts every bundle.
    struct Consenting;

    impl ConsentCheck for Consenting {
        fn accept(&self, _structural: &[u8]) -> Result<(), HeadRefusal> {
            Ok(())
        }
    }

    /// The bytes of `SE`: a chain entry at position 1 with no record
    /// signature, the shortest `se` the evidence codec decodes.
    const SE_LEN: usize = 108;

    /// The bytes of `bh`: a baseline hash form with no record signature.
    const BH_LEN: usize = crate::context::BASELINE_HASH_FORM_HEAD_LEN + 4;

    /// Vector 120's `bh`: the hash form at `p_add` 2 of the fixtures
    /// "carrier baseline entry" and "carrier baseline field 0" to "carrier
    /// baseline field 8", with no record signature.
    fn carrier_bh() -> Vec<u8> {
        let mut bh = 2u64.to_be_bytes().to_vec();
        bh.extend_from_slice(&fixture("carrier baseline entry"));
        bh.extend_from_slice(&9u32.to_be_bytes());
        for index in 0..9 {
            bh.extend_from_slice(&fixture(&format!("carrier baseline field {index}")));
        }
        bh.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(bh.len(), BH_LEN);
        bh
    }

    /// Founding evidence's `g`, `c`, `si`, `se` and `bh`: three 32-byte
    /// fixtures, as `se` a [`SE_LEN`]-byte chain entry whose fields are
    /// fixtures, and [`carrier_bh`]. The carrier reads them as opaque
    /// fields.
    fn evidence_head() -> [Vec<u8>; 5] {
        let mut se = fixture("carrier genesis record").to_vec();
        se.extend_from_slice(&1u64.to_be_bytes());
        se.extend_from_slice(&fixture("carrier start item"));
        se.extend_from_slice(&fixture("carrier start entry"));
        se.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(se.len(), SE_LEN);
        [
            fixture("carrier genesis record").to_vec(),
            fixture("carrier params").to_vec(),
            fixture("carrier start item").to_vec(),
            se,
            carrier_bh(),
        ]
    }

    fn head_refs(head: &[Vec<u8>; 5]) -> [&[u8]; 5] {
        head.each_ref().map(Vec::as_slice)
    }

    /// Founding evidence of `head`'s fields and a `v` holding fields 1 and 7
    /// (the fixtures "carrier governance state" and "carrier host
    /// assignments") and field 8 of `filler` bytes 0x6f. With
    /// [`evidence_head`]'s fields it is [`EVIDENCE_FIXED`] + `filler` bytes,
    /// so a `filler` of [`ONE_PAST_A_CHUNK`] makes it 261,121 bytes, one past
    /// one chunk; Vector 120 builds its record here too.
    /// The bytes of [`evidence`] over [`evidence_head`] other than `filler`:
    /// the tag, five length-prefixed head fields, and `v` with its own
    /// framing and two 32-byte fields.
    const EVIDENCE_FIXED: usize = 1 + 5 * 4 + 3 * 32 + SE_LEN + BH_LEN + 4 + 4 + 2 * (8 + 32) + 8;

    /// The `filler` that makes [`evidence`] over [`evidence_head`]
    /// `MAX_RECORD_CHUNK_BYTES` + 1 bytes.
    const ONE_PAST_A_CHUNK: usize = MAX_RECORD_CHUNK_BYTES + 1 - EVIDENCE_FIXED;

    fn evidence(head: &[&[u8]; 5], filler: usize) -> TestResult<FoundingEvidence> {
        Ok(FoundingEvidence::new(FoundingEvidenceFields {
            g: head[0].to_vec(),
            c: head[1].to_vec(),
            si: head[2].to_vec(),
            se: head[3].to_vec(),
            bh: head[4].to_vec(),
            condition: FoundingCondition::OperatorSet {
                governance_state: fixture("carrier governance state").to_vec(),
                host_assignments: fixture("carrier host assignments").to_vec(),
                operator_set: vec![0x6f; filler],
            },
        })?)
    }

    fn evidence_record(head: &[&[u8]; 5], filler: usize) -> TestResult<Vec<u8>> {
        Ok(evidence(head, filler)?.encode()?)
    }

    /// Posts the founding evidence of `evidence_head` and `filler` under
    /// `seal` and reads its first blob back under `read`.
    fn evidence_posted<'a>(
        seal: &dyn RecordSeal<EvidenceKind>,
        read: CarrierRead<'a>,
    ) -> TestResult<(FirstBlob<'a>, Vec<PostedChunk>)> {
        let evidence = evidence(&head_refs(&evidence_head()), ONE_PAST_A_CHUNK)?;
        let PostedRecord::Chunked { first_blob, chunks } = CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal,
        }
        .post()?
        else {
            return Err("a record past one blob was posted whole".into());
        };
        let ReadPost::First(first) = read_plain_post(read, &first_blob)? else {
            return Err("first blob read as a single blob".into());
        };
        Ok((first, chunks))
    }

    #[test]
    fn single_blob_round_trips() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let evidence = evidence(&head_refs(&evidence_head()), 100)?;
        let record = evidence.encode()?;
        let PostedRecord::Single { blob } = CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &seal,
        }
        .post()?
        else {
            return Err("a record within one chunk was chunked".into());
        };
        let opened = seal.open_under(SealLabel::Evidence, &blob)?;
        assert_eq!(opened[0], 0x00);
        assert_eq!(opened[1..], record[..]);
        assert!(matches!(
            read_sealed(evidence_read(&seal), &seal, &blob)?,
            ReadPost::Single(read) if *read == record
        ));
        Ok(())
    }

    #[test]
    fn first_blob_round_trips() -> TestResult {
        for kind in ALL_KINDS {
            // An evidence row's first field is its tag, from which the read
            // takes the row.
            let fields: Vec<Vec<u8>> = (0..kind.head_field_count())
                .map(|i| match (row_tag(kind), i) {
                    (Some(tag), 0) => vec![tag],
                    _ => vec![0x61 + u8::try_from(i).unwrap_or(0); i + 1],
                })
                .collect();
            let field_refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            let record = vec![0x72; 2 * MAX_RECORD_CHUNK_BYTES + 5];
            let PostedRecord::Chunked { first_blob, chunks } =
                post_record(kind, &record, &field_refs, &PlainSeal)?
            else {
                return Err("a record past one blob was posted whole".into());
            };
            assert_eq!(chunks.len(), 3);
            let ReadPost::First(first) = read_plain(kind, &first_blob)? else {
                return Err("first blob read as a single blob".into());
            };
            assert_eq!(first.kind(), kind);
            assert_eq!(first.head_fields(), &fields[..]);
            assert_eq!(first.record_len(), 2 * 260_096 + 5);
            assert_eq!(first.chunk_count(), 3);
            for (i, chunk) in (0u32..).zip(&chunks) {
                assert_eq!(
                    first.manifest.chunk_hashes[usize::try_from(i)?],
                    <[u8; 32]>::from(Sha256::digest(&chunk.blob))
                );
                assert_eq!(chunk.route, chunk_route(&first.manifest_hash, i));
            }
            let joined: Vec<u8> = chunks.iter().flat_map(|c| c.blob.clone()).collect();
            assert_eq!(joined, record);
        }
        Ok(())
    }

    /// A first blob with `head` as `A`'s bytes, `len(R)`, `k`, and `hashes`
    /// 32-byte hashes, built by hand from §5.16.7's layout.
    fn first_blob_bytes(head: &[u8], record_len: u64, k: u32, hashes: usize) -> Vec<u8> {
        let mut out = vec![0x01];
        out.extend_from_slice(&u32::try_from(head.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(head);
        out.extend_from_slice(&record_len.to_be_bytes());
        out.extend_from_slice(&k.to_be_bytes());
        out.extend(std::iter::repeat_n(0x68, 32 * hashes));
        out
    }

    /// `A` of `count` one-byte fields, the first 0x04, founding evidence's
    /// tag, so a first blob of founding evidence passes its tag check.
    fn head_of(count: usize) -> Vec<u8> {
        tagged_head_of(FOUNDING_TAG, count)
    }

    /// `A` of `count` one-byte fields, the first `tag`.
    fn tagged_head_of(tag: u8, count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for index in 0..count {
            let byte = if index == 0 { tag } else { 0x66 };
            out.extend_from_slice(&[0, 0, 0, 1, byte]);
        }
        out
    }

    /// The `A` of `count` one-byte fields that `kind`'s read takes: an
    /// evidence row's begins with its tag.
    fn kind_head_of(kind: CarrierKind, count: usize) -> Vec<u8> {
        row_tag(kind).map_or_else(
            || tagged_head_of(0x66, count),
            |tag| tagged_head_of(tag, count),
        )
    }

    /// The record length of two chunks, the shortest a first blob carries.
    const TWO_CHUNKS: u64 = 260_097;

    /// The error reading `bytes` as a first blob of founding evidence gives,
    /// or `None` when it reads.
    fn evidence_refusal(bytes: &[u8]) -> Option<CarrierError> {
        read_plain(CarrierKind::FoundingEvidence, bytes).err()
    }

    #[test]
    fn first_blob_accepts_the_shortest_chunked_record() -> TestResult {
        let ReadPost::First(first) = read_plain(
            CarrierKind::FoundingEvidence,
            &first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 2),
        )?
        else {
            return Err("first blob read as a single blob".into());
        };
        assert_eq!(first.chunk_count(), 2);
        assert_eq!(first.head_fields().len(), 5);
        Ok(())
    }

    #[test]
    fn first_blob_rejects_a_wrong_field_count() {
        for (kind, count) in [
            (CarrierKind::FoundingEvidence, 4),
            (CarrierKind::FoundingEvidence, 6),
            (CarrierKind::DropEvidence, 2),
            (CarrierKind::DropEvidence, 4),
            (CarrierKind::ObservationEvidence, 1),
            (CarrierKind::ObservationEvidence, 3),
            (CarrierKind::InvitationBundle, 5),
            (CarrierKind::CloseNotice, 1),
            (CarrierKind::CloseNotice, 3),
        ] {
            assert_eq!(
                read_plain(
                    kind,
                    &first_blob_bytes(&kind_head_of(kind, count), TWO_CHUNKS, 2, 2)
                )
                .err(),
                Some(CarrierError::WrongFieldCount {
                    expected: kind.head_field_count(),
                    found: count.min(kind.head_field_count() + 1),
                }),
                "{kind:?} with {count} fields"
            );
        }
    }

    #[test]
    fn first_blob_rejects_bytes_that_end_early() {
        let mut bytes = first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 2);
        bytes.pop();
        assert_eq!(evidence_refusal(&bytes), Some(CarrierError::Truncated));
        let mut field_cut = head_of(5);
        field_cut.pop();
        assert_eq!(
            evidence_refusal(&first_blob_bytes(&field_cut, TWO_CHUNKS, 2, 2)),
            Some(CarrierError::Truncated)
        );
    }

    #[test]
    fn first_blob_rejects_bytes_after_the_manifest() {
        let mut bytes = first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 2);
        bytes.push(0);
        assert_eq!(
            evidence_refusal(&bytes),
            Some(CarrierError::TrailingBytes(1))
        );
    }

    /// The reader at each kind's record bound: one byte under and at the
    /// bound read, one byte over is refused. The writer's side is
    /// `post_refuses_a_record_over_its_kinds_bound`; posting a 1.06 GB record
    /// at the bound is left to the reader rows, whose bytes the writer would
    /// produce.
    /// PQ-007 criterion 5: one chunk is 260,096 bytes (§9.18.11), and a
    /// first blob of the longest `A` and the most chunks fits it.
    #[test]
    fn max_record_chunk_bytes_is_260096() {
        assert_eq!(MAX_RECORD_CHUNK_BYTES, 260_096);
        let manifest = 8 + 4 + 32 * usize::try_from(MAX_EVIDENCE_CHUNKS).unwrap_or(usize::MAX);
        assert_eq!(1 + 4 + MAX_RECORD_HEAD_BYTES + manifest, 260_081);
        assert!(1 + 4 + MAX_RECORD_HEAD_BYTES + manifest + 32 > MAX_RECORD_CHUNK_BYTES);
    }

    #[test]
    fn first_blob_rejects_a_record_over_its_kinds_bound() {
        for (kind, chunks) in [
            (CarrierKind::FoundingEvidence, 4_031),
            (CarrierKind::DropEvidence, 4_031),
            (CarrierKind::ObservationEvidence, 4_031),
            (CarrierKind::InvitationBundle, 4_031),
            (CarrierKind::CloseNotice, 4_031),
        ] {
            let bound = chunks * 260_096;
            assert_eq!(kind.max_record_len(), bound);
            let head = kind_head_of(kind, kind.head_field_count());
            for (len, k, refusal) in [
                (bound - 1, u32::try_from(chunks).unwrap_or(0), None),
                (bound, u32::try_from(chunks).unwrap_or(0), None),
                (
                    bound + 1,
                    u32::try_from(chunks + 1).unwrap_or(0),
                    Some(CarrierError::RecordTooLarge(bound + 1)),
                ),
            ] {
                let bytes = first_blob_bytes(&head, len, k, usize::try_from(k).unwrap_or(0));
                assert_eq!(read_plain(kind, &bytes).err(), refusal, "{kind:?} at {len}");
            }
        }
    }

    /// A head of `len` bytes, five fields: four one-byte fields, the tag
    /// first, and a fifth that fills the rest.
    fn head_of_len(len: usize) -> Vec<u8> {
        let mut head = head_of(4);
        let last = len - head.len() - 4;
        head.extend_from_slice(&u32::try_from(last).unwrap_or(0).to_be_bytes());
        head.extend(std::iter::repeat_n(0x66, last));
        head
    }

    /// The writer and the reader at `MAX_RECORD_HEAD_BYTES`: founding
    /// evidence whose `A` is one byte under or at the bound posts, reads,
    /// authorizes and comes back whole; one byte over, the writer refuses it
    /// and the reader refuses a first blob carrying it.
    #[test]
    fn head_bound_round_trips_at_each_side() -> TestResult {
        // A is five 4-byte length prefixes, the one-byte tag, `g`, the
        // 32-byte `si`, `se` and `bh`; `c` is not in `A`.
        let others = 4 * 5 + 1 + 32 + SE_LEN + BH_LEN;
        let head = evidence_head();
        for head_len in [
            MAX_RECORD_HEAD_BYTES - 1,
            MAX_RECORD_HEAD_BYTES,
            MAX_RECORD_HEAD_BYTES + 1,
        ] {
            let g = vec![0x61; head_len - others];
            let evidence = evidence(
                &[&g, &head[1], &head[2], &head[3], &head[4]],
                MAX_RECORD_CHUNK_BYTES,
            )?;
            let posted = CarrierRecord::FoundingEvidence {
                evidence: &evidence,
                seal: &PlainSeal,
            }
            .post();
            if head_len > MAX_RECORD_HEAD_BYTES {
                assert_eq!(posted.map(|_| ()), Err(CarrierError::HeadTooLarge(131_073)));
                assert_eq!(
                    evidence_refusal(&first_blob_bytes(&head_of_len(head_len), TWO_CHUNKS, 2, 2)),
                    Some(CarrierError::HeadTooLarge(131_073))
                );
                continue;
            }
            let PostedRecord::Chunked { first_blob, chunks } = posted? else {
                return Err(format!("{head_len}: a record past one blob was posted whole").into());
            };
            let ReadPost::First(first) = read_plain_post(evidence_read(&PlainSeal), &first_blob)?
            else {
                return Err(format!("{head_len}: first blob read as a single blob").into());
            };
            let mut authorized = first.authorize()?;
            for (index, chunk) in (0u32..).zip(&chunks) {
                authorized.accept_chunk(index, &chunk.blob)?;
            }
            assert_eq!(*authorized.finish()?, evidence.encode()?, "{head_len}");
            assert_eq!(
                evidence_refusal(&first_blob_bytes(&head_of_len(head_len), TWO_CHUNKS, 2, 2)),
                None,
                "{head_len}"
            );
        }
        Ok(())
    }

    #[test]
    fn first_blob_rejects_a_chunk_count_other_than_the_ceiling() {
        assert_eq!(
            evidence_refusal(&first_blob_bytes(&head_of(5), TWO_CHUNKS, 3, 3)),
            Some(CarrierError::ChunkCountMismatch {
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn first_blob_rejects_a_record_that_travels_in_one_blob() {
        assert_eq!(
            evidence_refusal(&first_blob_bytes(&head_of(5), 260_096, 1, 1)),
            Some(CarrierError::RecordFitsOneBlob(260_096))
        );
        assert_eq!(
            evidence_refusal(&first_blob_bytes(&head_of(5), 0, 0, 0)),
            Some(CarrierError::RecordFitsOneBlob(0))
        );
    }

    /// The writer and the reader at each chunk boundary: founding evidence
    /// of each length posts, reads, authorizes, takes its chunks and comes
    /// back whole, in the form and chunk count the length fixes.
    #[test]
    fn post_then_read_round_trips_at_each_chunk_boundary() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let max = MAX_RECORD_CHUNK_BYTES;
        for (len, chunks) in [
            (max - 1, 0),
            (max, 0),
            (max + 1, 2),
            (2 * max, 2),
            (2 * max + 1, 3),
        ] {
            let evidence = evidence(&head_refs(&evidence_head()), len - EVIDENCE_FIXED)?;
            let record = evidence.encode()?;
            assert_eq!(record.len(), len);
            let posted = CarrierRecord::FoundingEvidence {
                evidence: &evidence,
                seal: &seal,
            }
            .post()?;
            match posted {
                PostedRecord::Single { blob } => {
                    assert_eq!(chunks, 0, "{len} bytes went in one blob");
                    assert!(
                        matches!(
                            read_sealed(evidence_read(&seal), &seal, &blob)?,
                            ReadPost::Single(read) if *read == record
                        ),
                        "{len}"
                    );
                }
                PostedRecord::Chunked {
                    first_blob,
                    chunks: posted,
                } => {
                    assert_eq!(posted.len(), chunks, "{len} bytes chunked");
                    let ReadPost::First(first) =
                        read_sealed(evidence_read(&seal), &seal, &first_blob)?
                    else {
                        return Err(format!("{len}: first blob read as a single blob").into());
                    };
                    let mut authorized = first.authorize()?;
                    for (index, chunk) in (0u32..).zip(&posted) {
                        authorized.accept_chunk(index, &chunk.blob)?;
                    }
                    assert_eq!(*authorized.finish()?, record, "{len}");
                }
            }
        }
        Ok(())
    }

    /// A chain entry of the carrier genesis at position 7 with no record
    /// signature, the shortest `e` the evidence codec reads.
    fn carrier_entry() -> Vec<u8> {
        let mut e = fixture("carrier genesis record").to_vec();
        e.extend_from_slice(&7u64.to_be_bytes());
        e.extend_from_slice(&fixture("carrier drop item"));
        e.extend_from_slice(&fixture("carrier drop previous"));
        e.extend_from_slice(&0u32.to_be_bytes());
        e
    }

    /// A Receipt frame body at position 7 naming another submission than
    /// [`carrier_entry`]'s item, with no record signature.
    fn carrier_receipt() -> Vec<u8> {
        let mut r = 7u64.to_be_bytes().to_vec();
        r.extend_from_slice(&fixture("carrier receipted submission"));
        r.extend_from_slice(&0u32.to_be_bytes());
        r
    }

    /// Drop evidence of [`carrier_receipt`] and [`carrier_entry`] with no
    /// assignment, whose `s` of bytes 0x73 makes `R` exactly `len` bytes.
    fn drop_of_len(len: usize) -> TestResult<DropEvidence> {
        let fixed = DropEvidence::new(carrier_receipt(), carrier_entry(), Vec::new(), Vec::new())?
            .encode()?
            .len();
        let evidence = DropEvidence::new(
            carrier_receipt(),
            carrier_entry(),
            vec![0x73; len - fixed],
            Vec::new(),
        )?;
        assert_eq!(evidence.encode()?.len(), len);
        Ok(evidence)
    }

    /// Observation evidence of [`carrier_entry`] whose `i` of bytes 0x69
    /// makes `R` exactly `len` bytes.
    fn observation_of_len(len: usize) -> TestResult<ObservationEvidence> {
        let fixed = ObservationEvidence::new(carrier_entry(), Vec::new())?
            .encode()?
            .len();
        let evidence = ObservationEvidence::new(carrier_entry(), vec![0x69; len - fixed])?;
        assert_eq!(evidence.encode()?.len(), len);
        Ok(evidence)
    }

    /// Reads `posted`, sealed under `seal`'s evidence seal, back as `kind`:
    /// a single blob opens to `record`; a first blob reads as `kind` with
    /// `head` as `A`, authorizes, and its chunks reassemble `record`.
    fn assert_carried(
        seal: &HeadRouteSeal<'_>,
        kind: CarrierKind,
        head: &[Vec<u8>],
        record: &[u8],
        posted: PostedRecord,
    ) -> TestResult<usize> {
        match posted {
            PostedRecord::Single { blob } => {
                assert!(matches!(
                    read_sealed(evidence_read(seal), seal, &blob)?,
                    ReadPost::Single(read) if *read == *record
                ));
                Ok(0)
            }
            PostedRecord::Chunked { first_blob, chunks } => {
                let ReadPost::First(first) = read_sealed(evidence_read(seal), seal, &first_blob)?
                else {
                    return Err("first blob read as a single blob".into());
                };
                assert_eq!(first.kind(), kind);
                assert_eq!(first.head_fields(), head);
                let mut authorized = first.authorize()?;
                for (index, chunk) in (0u32..).zip(&chunks) {
                    authorized.accept_chunk(index, &chunk.blob)?;
                }
                assert_eq!(*authorized.finish()?, *record);
                Ok(chunks.len())
            }
        }
    }

    /// Drop evidence past one blob travels under the evidence seal as a
    /// first blob whose `A` is `tag`, `r`, `e`, read as the drop row, and
    /// its three chunks reassemble `R`.
    #[test]
    fn drop_evidence_chunked_round_trips() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let evidence = drop_of_len(2 * MAX_RECORD_CHUNK_BYTES + 5)?;
        let head = vec![vec![DROP_TAG], carrier_receipt(), carrier_entry()];
        assert_eq!(
            evidence.head_fields(),
            [&head[0][..], evidence.r(), evidence.e()]
        );
        let posted = CarrierRecord::DropEvidence {
            evidence: &evidence,
            seal: &seal,
        }
        .post()?;
        let chunks = assert_carried(
            &seal,
            CarrierKind::DropEvidence,
            &head,
            &evidence.encode()?,
            posted,
        )?;
        assert_eq!(chunks, 3);
        Ok(())
    }

    /// Observation evidence past one blob travels under the evidence seal
    /// as a first blob whose `A` is `tag`, `e`, read as the observation row,
    /// and its three chunks reassemble `R`.
    #[test]
    fn observation_evidence_chunked_round_trips() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let evidence = observation_of_len(2 * MAX_RECORD_CHUNK_BYTES + 5)?;
        let head = vec![vec![OBSERVATION_TAG], carrier_entry()];
        assert_eq!(evidence.head_fields(), [&head[0][..], evidence.e()]);
        let posted = CarrierRecord::ObservationEvidence {
            evidence: &evidence,
            seal: &seal,
        }
        .post()?;
        let chunks = assert_carried(
            &seal,
            CarrierKind::ObservationEvidence,
            &head,
            &evidence.encode()?,
            posted,
        )?;
        assert_eq!(chunks, 3);
        Ok(())
    }

    /// The `len(R)` of each boundary row: `MAX_RECORD_CHUNK_BYTES` − 1 and
    /// `MAX_RECORD_CHUNK_BYTES` travel in one blob, and one byte more in two
    /// chunks.
    const BOUNDARY: [(usize, usize); 3] = [
        (MAX_RECORD_CHUNK_BYTES - 1, 0),
        (MAX_RECORD_CHUNK_BYTES, 0),
        (MAX_RECORD_CHUNK_BYTES + 1, 2),
    ];

    /// Drop evidence at the single form's bound: at
    /// `MAX_RECORD_CHUNK_BYTES` − 1 and at the bound it travels as
    /// `0x00 ‖ R`, one byte over as a first blob and two chunks, and each
    /// reads back whole.
    #[test]
    fn drop_evidence_boundary_table() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let head = vec![vec![DROP_TAG], carrier_receipt(), carrier_entry()];
        for (len, chunks) in BOUNDARY {
            let evidence = drop_of_len(len)?;
            let posted = CarrierRecord::DropEvidence {
                evidence: &evidence,
                seal: &seal,
            }
            .post()?;
            let carried = assert_carried(
                &seal,
                CarrierKind::DropEvidence,
                &head,
                &evidence.encode()?,
                posted,
            )?;
            assert_eq!(carried, chunks, "{len}");
        }
        Ok(())
    }

    /// Observation evidence at the single form's bound, as
    /// [`drop_evidence_boundary_table`] states for a drop.
    #[test]
    fn observation_evidence_boundary_table() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let head = vec![vec![OBSERVATION_TAG], carrier_entry()];
        for (len, chunks) in BOUNDARY {
            let evidence = observation_of_len(len)?;
            let posted = CarrierRecord::ObservationEvidence {
                evidence: &evidence,
                seal: &seal,
            }
            .post()?;
            let carried = assert_carried(
                &seal,
                CarrierKind::ObservationEvidence,
                &head,
                &evidence.encode()?,
                posted,
            )?;
            assert_eq!(carried, chunks, "{len}");
        }
        Ok(())
    }

    /// `A` whose first field is `tag` and whose `rest` other fields are one
    /// byte each.
    fn head_with_tag(tag: &[u8], rest: usize) -> TestResult<Vec<u8>> {
        let mut head = u32::try_from(tag.len())?.to_be_bytes().to_vec();
        head.extend_from_slice(tag);
        for _ in 0..rest {
            head.extend_from_slice(&[0, 0, 0, 1, 0x66]);
        }
        Ok(head)
    }

    /// A first blob under the evidence seal takes its row from the `tag`
    /// that begins `A`: with its row's field count, a drop's and an
    /// observation's tag read as that row, and the same `A` beginning with a
    /// tag no carrier row takes (an equivocation's 0x01, 0x05, an empty tag,
    /// the row's tag twice) is refused with `TagMismatch` before any check
    /// or chunk.
    #[test]
    fn first_blob_tag_mismatch_rejected() -> TestResult {
        for (kind, tag) in [
            (CarrierKind::DropEvidence, DROP_TAG),
            (CarrierKind::ObservationEvidence, OBSERVATION_TAG),
        ] {
            let rest = kind.head_field_count() - 1;
            let ReadPost::First(first) = read_plain(
                kind,
                &first_blob_bytes(&head_with_tag(&[tag], rest)?, TWO_CHUNKS, 2, 2),
            )?
            else {
                return Err("first blob read as a single blob".into());
            };
            assert_eq!(first.kind(), kind);
            for other in [&[0x01][..], &[0x05], &[], &[tag, tag]] {
                assert_eq!(
                    read_plain(
                        kind,
                        &first_blob_bytes(&head_with_tag(other, rest)?, TWO_CHUNKS, 2, 2)
                    )
                    .err(),
                    Some(CarrierError::TagMismatch),
                    "{kind:?} under tag {other:02x?}"
                );
            }
        }
        Ok(())
    }

    /// A row's kind, `R`, `A`, and how often each of the founding, drop
    /// and observation checks runs on its first blob.
    type RowCase = (CarrierKind, Vec<u8>, Vec<Vec<u8>>, [usize; 3]);

    /// An evidence read runs only the check of the row its `A`'s tag
    /// names, on `A` as the first blob carries it: a drop's first blob
    /// reaches the drop check alone, an observation's the observation
    /// check alone.
    #[test]
    fn evidence_read_runs_the_check_its_tag_names() -> TestResult {
        let drop = drop_of_len(MAX_RECORD_CHUNK_BYTES + 1)?;
        let observation = observation_of_len(MAX_RECORD_CHUNK_BYTES + 1)?;
        let cases: [RowCase; 2] = [
            (
                CarrierKind::DropEvidence,
                drop.encode()?,
                drop.head_fields().map(<[u8]>::to_vec).to_vec(),
                [0, 1, 0],
            ),
            (
                CarrierKind::ObservationEvidence,
                observation.encode()?,
                observation.head_fields().map(<[u8]>::to_vec).to_vec(),
                [0, 0, 1],
            ),
        ];
        for (kind, record, head, runs) in cases {
            let checks = [
                RecordingCheck::new(true),
                RecordingCheck::new(true),
                RecordingCheck::new(true),
            ];
            let refs: Vec<&[u8]> = head.iter().map(Vec::as_slice).collect();
            let PostedRecord::Chunked { first_blob, .. } =
                post_record(kind, &record, &refs, &PlainSeal)?
            else {
                return Err("a record past one blob was posted whole".into());
            };
            let read = CarrierRead::Evidence {
                founding: &checks[0],
                drop: &checks[1],
                observation: &checks[2],
                seal: &PlainSeal,
            };
            let ReadPost::First(first) = read_plain_post(read, &first_blob)? else {
                return Err("first blob read as a single blob".into());
            };
            first.authorize()?;
            for (check, expected) in checks.iter().zip(runs) {
                let seen = check.seen.borrow();
                assert_eq!(seen.len(), expected, "{kind:?}");
                if expected == 1 {
                    assert_eq!(seen[0], head, "{kind:?}");
                }
            }
        }
        Ok(())
    }

    /// The writer at each kind's record bound, without writing the record:
    /// under `RefusingSeal`, a record one byte under or at the bound passes
    /// the bound and fails at its first chunk's seal, so no byte of the zeroed
    /// allocation is read; one byte over, the bound refuses it before it
    /// reads any byte of the record.
    #[test]
    fn post_refuses_a_record_over_its_kinds_bound() -> TestResult {
        let record = vec![0u8; 4_031 * 260_096 + 1];
        for kind in ALL_KINDS {
            let bound = usize::try_from(kind.max_record_len())?;
            let fields = vec![b"field".as_slice(); kind.head_field_count()];
            for (len, expected) in [
                (bound - 1, CarrierError::Seal),
                (bound, CarrierError::Seal),
                (
                    bound + 1,
                    CarrierError::RecordTooLarge(kind.max_record_len() + 1),
                ),
            ] {
                assert_eq!(
                    post_record(kind, &record[..len], &fields, &RefusingSeal).map(|_| ()),
                    Err(expected),
                    "{kind:?} at {len}"
                );
            }
        }
        Ok(())
    }

    /// A head check that records each `A` it reads and passes or refuses.
    struct RecordingCheck {
        pass: bool,
        seen: RefCell<Vec<Vec<Vec<u8>>>>,
    }

    impl RecordingCheck {
        fn new(pass: bool) -> Self {
            Self {
                pass,
                seen: RefCell::new(Vec::new()),
            }
        }
    }

    impl sealed::CheckHead for RecordingCheck {
        fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
            self.seen.borrow_mut().push(head_fields.to_vec());
            if self.pass { Ok(()) } else { Err(HeadRefusal) }
        }
    }

    impl HeadCheck<FoundingEvidenceKind> for RecordingCheck {}
    impl HeadCheck<DropEvidenceKind> for RecordingCheck {}
    impl HeadCheck<ObservationEvidenceKind> for RecordingCheck {}
    impl HeadCheck<InvitationBundleKind> for RecordingCheck {}

    /// A consent check that records the structural metadata it reads.
    struct RecordingConsent {
        pass: bool,
        seen: RefCell<Vec<Vec<u8>>>,
    }

    impl RecordingConsent {
        fn new(pass: bool) -> Self {
            Self {
                pass,
                seen: RefCell::new(Vec::new()),
            }
        }
    }

    impl ConsentCheck for RecordingConsent {
        fn accept(&self, structural: &[u8]) -> Result<(), HeadRefusal> {
            self.seen.borrow_mut().push(structural.to_vec());
            if self.pass { Ok(()) } else { Err(HeadRefusal) }
        }
    }

    #[test]
    fn no_chunk_route_before_check_passes() -> TestResult {
        let refusing = RecordingCheck::new(false);
        let (first, _) = evidence_posted(
            &PlainSeal,
            CarrierRead::Evidence {
                founding: &refusing,
                drop: &PassingCheck,
                observation: &PassingCheck,
                seal: &PlainSeal,
            },
        )?;
        assert_eq!(
            first.authorize().map(|head| head.chunk_routes()).err(),
            Some(CarrierError::HeadCheckFailed)
        );
        assert_eq!(*refusing.seen.borrow(), vec![tagged_head()]);

        let (first, chunks) = evidence_posted(&PlainSeal, evidence_read(&PlainSeal))?;
        let routes = first.authorize()?.chunk_routes();
        let posted_routes: Vec<[u8; 32]> = chunks.iter().map(|c| c.route).collect();
        assert_eq!(routes, posted_routes);
        Ok(())
    }

    /// An invitation bundle's first blob of fixture fields, read under
    /// `check` and `consent`.
    fn bundle_first<'a>(
        check: &'a dyn HeadCheck<InvitationBundleKind>,
        consent: &'a dyn ConsentCheck,
    ) -> TestResult<(FirstBlob<'a>, Vec<PostedChunk>)> {
        let head: [&[u8]; 4] = [b"genesis record", b"add entry", b"address", b"structural"];
        let record = vec![0x62; MAX_RECORD_CHUNK_BYTES + 1];
        let PostedRecord::Chunked { first_blob, chunks } =
            post_record(CarrierKind::InvitationBundle, &record, &head, &PlainSeal)?
        else {
            return Err("a bundle past one blob was posted whole".into());
        };
        let ReadPost::First(first) = InvitationBundleRead {
            check,
            consent,
            seal: &PlainSeal,
        }
        .read(&first_blob)?
        else {
            return Err("first blob read as a single blob".into());
        };
        Ok((first, chunks))
    }

    /// Until the bundle's seal and check exist, `authorize` refuses a
    /// bundle's first blob before its check or the invitee's consent runs,
    /// so no chunk route is named.
    #[test]
    fn invitation_bundle_is_refused_before_any_chunk_route() -> TestResult {
        let check = RecordingCheck::new(true);
        let consent = RecordingConsent::new(true);
        let (first, _) = bundle_first(&check, &consent)?;
        assert_eq!(first.head_fields()[3], b"structural");
        assert_eq!(
            first.authorize().map(|h| h.chunk_routes()).err(),
            Some(CarrierError::InvitationBundleRefused)
        );
        assert!(check.seen.borrow().is_empty(), "the bundle check ran");
        assert!(consent.seen.borrow().is_empty(), "consent was asked");
        Ok(())
    }

    /// A seal whose blob is its plaintext and that counts the blobs it
    /// opens.
    #[derive(Default)]
    struct CountingSeal {
        opened: Cell<usize>,
    }

    impl sealed::SealBlobs for CountingSeal {
        fn seal(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: Part,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, RecordSealError> {
            Ok(plaintext.to_vec())
        }

        fn open(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: Part,
            sealed: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, RecordSealError> {
            self.opened.set(self.opened.get() + 1);
            Ok(Zeroizing::new(sealed.to_vec()))
        }
    }

    impl RecordSeal<EvidenceKind> for CountingSeal {}

    fn authorized(
        seal: &dyn RecordSeal<EvidenceKind>,
    ) -> TestResult<(AuthorizedHead<'_>, Vec<PostedChunk>)> {
        let (first, chunks) = evidence_posted(seal, evidence_read(seal))?;
        Ok((first.authorize()?, chunks))
    }

    #[test]
    fn chunk_hash_checked_before_open() -> TestResult {
        let seal = CountingSeal::default();
        let (mut head, chunks) = authorized(&seal)?;
        let opened_before = seal.opened.get();
        let mut foreign = chunks[0].blob.clone();
        foreign[0] ^= 0x01;
        assert_eq!(
            head.accept_chunk(0, &foreign),
            Err(CarrierError::ChunkHashMismatch(0))
        );
        assert_eq!(
            seal.opened.get(),
            opened_before,
            "a mismatched blob was opened"
        );
        assert_eq!(
            head.accept_chunk(0, &chunks[0].blob)?,
            ChunkProgress { held: 1, total: 2 }
        );
        assert_eq!(seal.opened.get(), opened_before + 1);
        Ok(())
    }

    #[test]
    fn other_blobs_on_route_ignored() -> TestResult {
        let (mut head, chunks) = authorized(&PlainSeal)?;
        assert_eq!(
            head.accept_chunk(1, b"another record's blob"),
            Err(CarrierError::ChunkHashMismatch(1))
        );
        assert_eq!(
            head.accept_chunk(1, &chunks[0].blob),
            Err(CarrierError::ChunkHashMismatch(1))
        );
        head.accept_chunk(1, &chunks[1].blob)?;
        head.accept_chunk(0, &chunks[0].blob)?;
        let record = evidence_record(&head_refs(&evidence_head()), ONE_PAST_A_CHUNK)?;
        assert_eq!(*head.finish()?, record);
        Ok(())
    }

    #[test]
    fn accept_chunk_refuses_an_index_past_k() -> TestResult {
        let (mut head, chunks) = authorized(&PlainSeal)?;
        assert_eq!(
            head.accept_chunk(2, &chunks[1].blob),
            Err(CarrierError::ChunkIndex(2))
        );
        Ok(())
    }

    /// An authorized head over a hand-built manifest whose two hashes are
    /// SHA-256 of `blob_0` and `blob_1`, for a record of `TWO_CHUNKS` bytes,
    /// read under `seal`.
    fn head_over<'a>(
        seal: &'a dyn RecordSeal<EvidenceKind>,
        blob_0: &[u8],
        blob_1: &[u8],
    ) -> TestResult<AuthorizedHead<'a>> {
        let mut bytes = first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 0);
        bytes.extend_from_slice(&Sha256::digest(blob_0));
        bytes.extend_from_slice(&Sha256::digest(blob_1));
        let ReadPost::First(first) = read_plain_post(evidence_read(seal), &bytes)? else {
            return Err("first blob read as a single blob".into());
        };
        Ok(first.authorize()?)
    }

    #[test]
    fn short_chunk_rejected() -> TestResult {
        let short = vec![0x73; MAX_RECORD_CHUNK_BYTES - 1];
        let mut head = head_over(&PlainSeal, &short, b"l")?;
        assert_eq!(
            head.accept_chunk(0, &short),
            Err(CarrierError::ChunkLength {
                index: 0,
                found: 260_095,
                expected: 260_096
            })
        );
        assert_eq!(
            head.accept_chunk(1, b"l")?,
            ChunkProgress { held: 1, total: 2 }
        );
        Ok(())
    }

    #[test]
    fn last_chunk_length_checked() -> TestResult {
        let full = vec![0x73; MAX_RECORD_CHUNK_BYTES];
        let mut head = head_over(&PlainSeal, &full, b"ll")?;
        assert_eq!(
            head.accept_chunk(1, b"ll"),
            Err(CarrierError::ChunkLength {
                index: 1,
                found: 2,
                expected: 1
            })
        );
        assert_eq!(
            head.accept_chunk(0, &full)?,
            ChunkProgress { held: 1, total: 2 }
        );
        Ok(())
    }

    #[test]
    fn missing_chunk_holds_no_record() -> TestResult {
        let (mut head, chunks) = authorized(&PlainSeal)?;
        head.accept_chunk(0, &chunks[0].blob)?;
        assert_eq!(
            head.finish(),
            Err(CarrierError::MissingChunks { held: 1, total: 2 })
        );
        Ok(())
    }

    /// Posts `record` of founding evidence with `head` as `A` under
    /// [`PlainSeal`], reads it, and hands in every chunk.
    fn reassembled(record: &[u8], head: &[&[u8]]) -> TestResult<AuthorizedHead<'static>> {
        let PostedRecord::Chunked { first_blob, chunks } =
            post_record(CarrierKind::FoundingEvidence, record, head, &PlainSeal)?
        else {
            return Err("a record past one blob was posted whole".into());
        };
        let ReadPost::First(first) = read_plain_post(evidence_read(&PlainSeal), &first_blob)?
        else {
            return Err("first blob read as a single blob".into());
        };
        let mut authorized = first.authorize()?;
        for (index, chunk) in (0u32..).zip(&chunks) {
            authorized.accept_chunk(index, &chunk.blob)?;
        }
        Ok(authorized)
    }

    #[test]
    fn a_differs_from_r_rejected() -> TestResult {
        let record = evidence_record(&head_refs(&evidence_head()), ONE_PAST_A_CHUNK)?;
        // Field 0, the tag, is refused when the first blob is read
        // (`founding_first_blob_tag_mismatch_rejected`), before `finish`.
        for differing in 1..5 {
            let mut head = tagged_head();
            head[differing][0] ^= 0x01;
            let refs: Vec<&[u8]> = head.iter().map(Vec::as_slice).collect();
            assert_eq!(
                reassembled(&record, &refs)?.finish(),
                Err(CarrierError::FieldMismatch(differing)),
                "field {differing}"
            );
        }
        Ok(())
    }

    /// A record reassembled under founding evidence's `A` that is valid
    /// observation evidence is refused with `OtherEvidenceTag`.
    #[test]
    fn finish_refuses_evidence_of_another_tag() -> TestResult {
        let head = tagged_head();
        let refs: Vec<&[u8]> = head.iter().map(Vec::as_slice).collect();
        let observation = observation_of_len(MAX_RECORD_CHUNK_BYTES + 1)?.encode()?;
        assert_eq!(
            reassembled(&observation, &refs)?.finish(),
            Err(CarrierError::OtherEvidenceTag)
        );
        Ok(())
    }

    /// Founding evidence's seal, EVIDENCE-CHUNK for each chunk and EVIDENCE
    /// for the first blob, under salts fixed in the order a post seals: every
    /// chunk, then the first blob.
    struct FixedSaltSeal<'a> {
        seal: JoinKeySeal<'a>,
        salts: RefCell<std::collections::VecDeque<[u8; 32]>>,
    }

    impl sealed::SealBlobs for FixedSaltSeal<'_> {
        fn seal(
            &self,
            _: sealed::Token,
            kind: CarrierKind,
            part: Part,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, RecordSealError> {
            let salt = self.salts.borrow_mut().pop_front().ok_or(RecordSealError)?;
            self.seal
                .seal_with_fixed_salt(carried_label(kind, part)?, &salt, plaintext)
                .map_err(|_| RecordSealError)
        }

        fn open(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: Part,
            _sealed: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, RecordSealError> {
            Err(RecordSealError)
        }
    }

    impl RecordSeal<EvidenceKind> for FixedSaltSeal<'_> {}

    /// Vector 120's founding evidence: `g` Vector 101's genesis record,
    /// whose SHA-256 Vector 120 prints, and `c` Vector 111's.
    fn vector_120_evidence() -> TestResult<FoundingEvidence> {
        let g = crate::context::test_fixtures::vector_101_genesis_record()?
            .encode()
            .to_vec();
        assert_eq!(
            Sha256::digest(g.as_slice()).to_vec(),
            spec_bytes("genesis record (g): 9782 bytes, SHA-256")?
        );
        let c = spec_block("c (2206 bytes):")?.into_bytes();
        assert_eq!((g.len(), c.len()), (9782, 2206));
        let fixtures = evidence_head();
        evidence(&[&g, &c, &fixtures[2], &[], &fixtures[4]], 247_624)
    }

    /// Spec 25 Vector 120: founding evidence one byte past one chunk, posted
    /// under fixed salts, read back through every carrier step under the
    /// production [`HeadRouteSeal`].
    #[test]
    fn carrier_matches_vector_120() -> TestResult {
        let evidence = vector_120_evidence()?;
        let record = evidence.encode()?;
        assert_eq!(record.len(), MAX_RECORD_CHUNK_BYTES + 1);
        assert_eq!(record.len(), 260_097);

        let key = fixture_key();
        let genesis_hash = vector_101_genesis_hash()?;
        let fixed = FixedSaltSeal {
            seal: JoinKeySeal::new(&key, genesis_hash),
            salts: RefCell::new(
                [
                    fixture("carrier chunk 0 salt"),
                    fixture("carrier chunk 1 salt"),
                    fixture("carrier first blob salt"),
                ]
                .into(),
            ),
        };
        let PostedRecord::Chunked { first_blob, chunks } = CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &fixed,
        }
        .post()?
        else {
            return Err("Vector 120's record was posted whole".into());
        };
        // `A` is `tag`, `g`, `si`, `se`, `bh`, each after its `BE32`
        // length: 1 + 9,782 + 32 + 0 + 336 + 5 × 4 = 10,171 bytes; `c` is in
        // `R` only. The first blob is `0x01 ‖ BE32(len(A)) ‖ A ‖ manifest`
        // (5 + 10,171 + 76 = 10,252 bytes) sealed under the evidence seal.
        let a_len = 5 * 4 + 1 + evidence.g().len() + evidence.si().len() + evidence.bh().len();
        assert_eq!(a_len, 10_171);
        assert_eq!(first_blob.len(), 10_252 + 48);
        assert_eq!(
            Sha256::digest(first_blob.as_slice()).to_vec(),
            spec_bytes("sealed first blob: 10300 bytes, SHA-256")?
        );
        // Each chunk is its plaintext under the 48-byte join-key seal: a
        // full chunk, then the one byte past it.
        assert_eq!(
            chunks.iter().map(|c| c.blob.len()).collect::<Vec<_>>(),
            [MAX_RECORD_CHUNK_BYTES + 48, 1 + 48]
        );

        let seal = HeadRouteSeal::new(&key, genesis_hash);
        let opened = seal.open_under(SealLabel::Evidence, &first_blob)?;
        assert_eq!(opened.len(), 10_252);
        assert_eq!(
            Sha256::digest(opened.as_slice()).to_vec(),
            spec_bytes("first blob 0x01 ‖ BE32(len A) ‖ A ‖ manifest: 10252 bytes, SHA-256")?
        );
        assert_eq!(u32::from_be_bytes(opened[1..5].try_into()?), 10_171);
        assert_eq!(opened[5..10], [0, 0, 0, 1, FOUNDING_TAG]);
        let ReadPost::First(first) = read_sealed(evidence_read(&seal), &seal, &first_blob)? else {
            return Err("Vector 120's first blob read as a single blob".into());
        };
        // manifest = BE64(260,097) ‖ BE32(2) ‖ SHA-256(s_0) ‖ SHA-256(s_1),
        // the bytes Vector 120 prints, and each chunk sits at the route
        // Vector 120 prints under the manifest's hash.
        let mut manifest = 260_097u64.to_be_bytes().to_vec();
        manifest.extend_from_slice(&2u32.to_be_bytes());
        for chunk in &chunks {
            manifest.extend_from_slice(&Sha256::digest(&chunk.blob));
        }
        assert_eq!(&opened[opened.len() - 76..], manifest.as_slice());
        assert_eq!(manifest, spec_bytes("manifest (76 bytes):")?);
        assert_eq!(first.manifest_hash.to_vec(), spec_bytes("manifest_hash:")?);
        let mut hashed = MANIFEST_SEPARATOR.to_vec();
        hashed.extend_from_slice(&manifest);
        assert_eq!(
            first.manifest_hash,
            <[u8; 32]>::from(Sha256::digest(&hashed))
        );
        for (i, chunk) in (0u32..).zip(&chunks) {
            assert_eq!(chunk.route, chunk_route(&first.manifest_hash, i));
            assert_eq!(
                chunk.route.to_vec(),
                spec_bytes(&format!("chunk_route_{i}:"))?
            );
        }
        let head: Vec<Vec<u8>> = evidence.head_fields().iter().map(|f| f.to_vec()).collect();
        assert_eq!(first.head_fields(), head.as_slice());
        let mut authorized = first.authorize()?;
        for (index, chunk) in (0u32..).zip(&chunks) {
            authorized.accept_chunk(index, &chunk.blob)?;
        }
        assert_eq!(*authorized.finish()?, record);
        Ok(())
    }

    /// A founding-evidence first blob's `A` carries `tag` as its first
    /// field, the one byte 0x04, as spec 05's carrier row lists it, and its
    /// field count is five: `tag`, `g`, `si`, `se`, `bh`.
    #[test]
    fn founding_first_blob_carries_tag() -> TestResult {
        assert_eq!(CarrierKind::FoundingEvidence.head_field_count(), 5);
        let (first, _) = evidence_posted(&PlainSeal, evidence_read(&PlainSeal))?;
        assert_eq!(first.head_fields(), &tagged_head()[..]);
        assert_eq!(first.head_fields()[0], [FOUNDING_TAG]);
        Ok(())
    }

    /// A first blob under the evidence seal whose `A` begins with tag 0x01
    /// is refused with `TagMismatch` before any chunk: an equivocation
    /// travels in the single form only (`09-security-model.md` §9.9.3 step
    /// 1), and the same `A` with tag 0x04 reads.
    #[test]
    fn equivocation_first_blob_rejected() -> TestResult {
        let first_blob = |tag: u8| -> TestResult<Vec<u8>> {
            let mut head = Vec::new();
            for field in
                std::iter::once(&[tag][..]).chain(tagged_head().iter().skip(1).map(Vec::as_slice))
            {
                head.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
                head.extend_from_slice(field);
            }
            Ok(first_blob_bytes(&head, TWO_CHUNKS, 2, 2))
        };
        assert_eq!(
            evidence_refusal(&first_blob(0x01)?),
            Some(CarrierError::TagMismatch)
        );
        assert_eq!(evidence_refusal(&first_blob(FOUNDING_TAG)?), None);
        Ok(())
    }

    /// A founding-evidence first blob whose `A` names a tag no evidence row
    /// takes, or a tag of another length, is refused with `TagMismatch`
    /// before any check or chunk; with the drop or observation tag the read
    /// takes that row and refuses its five fields; the tag 0x04 reads.
    #[test]
    fn founding_first_blob_tag_mismatch_rejected() -> TestResult {
        let with_tag = |tag: &[u8]| -> TestResult<Vec<u8>> {
            let mut head = Vec::new();
            for field in std::iter::once(tag).chain(tagged_head().iter().skip(1).map(Vec::as_slice))
            {
                head.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
                head.extend_from_slice(field);
            }
            Ok(first_blob_bytes(&head, TWO_CHUNKS, 2, 2))
        };
        for tag in [&[0x01][..], &[0x05], &[], &[0x04, 0x04]] {
            assert_eq!(
                evidence_refusal(&with_tag(tag)?),
                Some(CarrierError::TagMismatch),
                "tag {tag:02x?}"
            );
        }
        for (tag, expected) in [(DROP_TAG, 3), (OBSERVATION_TAG, 2)] {
            assert_eq!(
                evidence_refusal(&with_tag(&[tag])?),
                Some(CarrierError::WrongFieldCount {
                    expected,
                    found: expected + 1
                }),
                "tag {tag:02x}"
            );
        }
        assert_eq!(evidence_refusal(&with_tag(&[FOUNDING_TAG])?), None);
        Ok(())
    }

    /// A single record's `Debug` names its length and no byte of it.
    #[test]
    fn read_post_debug_prints_no_record_byte() -> TestResult {
        let debug = format!(
            "{:?}",
            read_plain(CarrierKind::CloseNotice, &[0x00, 0xa7, 0xa7, 0xa7])?
        );
        assert_eq!(debug, "Single { len: 3 }");
        Ok(())
    }

    #[test]
    fn read_rejects_an_unknown_form() {
        assert_eq!(
            evidence_refusal(&[0x02, 0x00]),
            Some(CarrierError::UnknownForm(0x02))
        );
        assert_eq!(evidence_refusal(&[]), Some(CarrierError::Empty));
    }

    #[test]
    fn read_rejects_a_single_blob_over_max_record_chunk_bytes() {
        let mut blob = vec![0x62; MAX_RECORD_CHUNK_BYTES + 2];
        blob[0] = 0x00;
        assert_eq!(
            evidence_refusal(&blob),
            Some(CarrierError::SingleTooLarge(260_097))
        );
        blob.pop();
        assert!(matches!(
            read_plain(CarrierKind::FoundingEvidence, &blob),
            Ok(ReadPost::Single(record)) if record.len() == 260_096
        ));
    }

    #[test]
    fn read_rejects_a_blob_that_does_not_open() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let other = JoinKey::from_secret(Zeroizing::new(fixture("another join key")));
        let evidence = evidence(&head_refs(&evidence_head()), 0)?;
        let PostedRecord::Single { blob } = CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &evidence_seal(&other),
        }
        .post()?
        else {
            return Err("a short record was chunked".into());
        };
        assert_eq!(
            seal.open_head_route_blob(&blob).err(),
            Some(HeadRouteError::NoLabelOpens)
        );
        Ok(())
    }

    /// A chunk sealed under EVIDENCE-CHUNK opens under no head-route label:
    /// handed to the reader as the blob at the head route, it is refused, and
    /// the first blob handed in as a chunk fails the chunk seal.
    #[test]
    fn a_chunk_does_not_open_as_the_blob_at_the_route() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let evidence = evidence(&head_refs(&evidence_head()), ONE_PAST_A_CHUNK)?;
        let PostedRecord::Chunked { first_blob, chunks } = CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &seal,
        }
        .post()?
        else {
            return Err("a record past one blob was posted whole".into());
        };
        for chunk in &chunks {
            assert_eq!(
                seal.open_head_route_blob(&chunk.blob).err(),
                Some(HeadRouteError::NoLabelOpens)
            );
        }
        let opened = seal.open_under(SealLabel::EvidenceChunk, &chunks[1].blob)?;
        assert_eq!(opened.len(), 1);
        assert!(
            seal.open_under(SealLabel::EvidenceChunk, &first_blob)
                .is_err()
        );
        Ok(())
    }

    /// A chunk of founding evidence found at the head route opens under none
    /// of its eight labels and is discarded; the first blob opens once,
    /// through the head-route reader, and the evidence read reads it.
    #[test]
    fn evidence_chunk_at_head_route_discarded() -> TestResult {
        use crate::context::head_route::{HeadRouteError, HeadRouteRecord};
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let evidence = evidence(&head_refs(&evidence_head()), ONE_PAST_A_CHUNK)?;
        let PostedRecord::Chunked { first_blob, chunks } = CarrierRecord::FoundingEvidence {
            evidence: &evidence,
            seal: &seal,
        }
        .post()?
        else {
            return Err("a record past one blob was posted whole".into());
        };
        for chunk in &chunks {
            assert_eq!(
                seal.open_head_route_blob(&chunk.blob).err(),
                Some(HeadRouteError::NoLabelOpens)
            );
        }
        let HeadRouteRecord::Evidence(post) = seal.open_head_route_blob(&first_blob)? else {
            return Err("evidence read as another kind".into());
        };
        let ReadPost::First(first) = evidence_read(&seal).read_opened_post(post)? else {
            return Err("a first blob read as a single blob".into());
        };
        assert_eq!(first.head_fields(), &tagged_head()[..]);
        Ok(())
    }

    /// A seal that refuses to seal or open anything.
    struct RefusingSeal;

    impl sealed::SealBlobs for RefusingSeal {
        fn seal(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: Part,
            _plaintext: &[u8],
        ) -> Result<Vec<u8>, RecordSealError> {
            Err(RecordSealError)
        }

        fn open(
            &self,
            _: sealed::Token,
            _: CarrierKind,
            _: Part,
            _sealed: &[u8],
        ) -> Result<Zeroizing<Vec<u8>>, RecordSealError> {
            Err(RecordSealError)
        }
    }

    impl RecordSeal<EvidenceKind> for RefusingSeal {}

    #[test]
    fn post_reports_a_seal_that_refuses() -> TestResult {
        let evidence = evidence(&head_refs(&evidence_head()), 0)?;
        assert_eq!(
            CarrierRecord::FoundingEvidence {
                evidence: &evidence,
                seal: &RefusingSeal,
            }
            .post()
            .map(|_| ()),
            Err(CarrierError::Seal)
        );
        Ok(())
    }

    #[test]
    fn accept_chunk_refuses_a_matching_blob_that_does_not_open() -> TestResult {
        let full = vec![0x73; MAX_RECORD_CHUNK_BYTES];
        let mut head = head_over(&RefusingSeal, &full, b"l")?;
        assert_eq!(head.accept_chunk(0, &full), Err(CarrierError::ChunkOpen(0)));
        let mut head = head_over(&PlainSeal, &full, b"l")?;
        assert_eq!(
            head.accept_chunk(0, &full)?,
            ChunkProgress { held: 1, total: 2 }
        );
        Ok(())
    }

    #[test]
    fn finish_refuses_a_record_that_does_not_decode() -> TestResult {
        let full = vec![0x62; MAX_RECORD_CHUNK_BYTES];
        let mut head = head_over(&PlainSeal, &full, b"b")?;
        head.accept_chunk(0, &full)?;
        head.accept_chunk(1, b"b")?;
        assert_eq!(
            head.finish(),
            Err(CarrierError::RecordFields(EvidenceError::UnknownTag(0x62)))
        );
        Ok(())
    }
}
