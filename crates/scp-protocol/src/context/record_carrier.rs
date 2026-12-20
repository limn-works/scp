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
//! One predicate, [`travels_single`], decides the form for the writer and
//! the reader alike: `R` travels as `0x00 ‖ R` when `len(R)` is at most
//! `MAX_RECORD_CHUNK_BYTES`, and chunked otherwise, so a chunked record has
//! `k ≥ 2`.

use sha2::{Digest, Sha256};

use super::evidence::{Evidence, EvidenceError};
use super::join_key::{self, JoinKeySeal};

/// One chunk of a record larger than one blob, and the room for a first blob
/// before its seal (`09-security-model.md` §9.18.11).
pub const MAX_RECORD_CHUNK_BYTES: usize = 261_120;

/// The longest `A` a first blob carries: half of a first blob's room
/// (`09-security-model.md` §9.18.11).
pub const MAX_RECORD_HEAD_BYTES: usize = 131_072;

/// The most chunks of founding evidence (`09-security-model.md` §9.18.11).
pub const MAX_EVIDENCE_CHUNKS: u32 = 4_063;

/// The most chunks of an invitation bundle (`09-security-model.md` §9.18.11).
pub const MAX_BUNDLE_CHUNKS: u32 = 4_063;

/// Domain separator of `manifest_hash`.
const MANIFEST_SEPARATOR: &[u8] = b"SCP-RECORD-MANIFEST-V1:";

/// Domain separator of `chunk_route_i`.
const CHUNK_ROUTE_SEPARATOR: &[u8] = b"SCP-RECORD-CHUNK-V1:";

/// The form byte of a record posted in one blob.
const SINGLE_FORM: u8 = 0x00;

/// The form byte of a first blob.
const FIRST_BLOB_FORM: u8 = 0x01;

/// The two kinds of record that can exceed one blob (§5.16.7 table).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    /// Founding evidence, `09-security-model.md` §9.9.3 step 1, tag 0x04.
    /// `A` is `g`, `c`, `si`, `se`, `bh`.
    FoundingEvidence,
    /// An invitation bundle (§5.12.3.1). `A` is `genesis_record`, the chain
    /// entry of `add_entry`, `address_record`, `metadata_snapshot.structural`.
    InvitationBundle,
}

impl CarrierKind {
    /// How many fields `A` holds for this kind.
    #[must_use]
    pub const fn head_field_count(self) -> usize {
        match self {
            Self::FoundingEvidence => 5,
            Self::InvitationBundle => 4,
        }
    }

    /// The kind's most chunks: [`MAX_EVIDENCE_CHUNKS`] or
    /// [`MAX_BUNDLE_CHUNKS`].
    #[must_use]
    pub const fn max_chunks(self) -> u32 {
        match self {
            Self::FoundingEvidence => MAX_EVIDENCE_CHUNKS,
            Self::InvitationBundle => MAX_BUNDLE_CHUNKS,
        }
    }

    /// The kind's bound on `len(R)`: its most chunks times
    /// [`MAX_RECORD_CHUNK_BYTES`].
    #[must_use]
    pub const fn max_record_len(self) -> u64 {
        self.max_chunks() as u64 * MAX_RECORD_CHUNK_BYTES as u64
    }
}

/// Why a seal could not seal or open a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordSealError {
    /// The seal refused to seal the plaintext.
    #[error("the record's seal refused to seal a blob")]
    Seal,
    /// The blob did not open under the seal.
    #[error("a blob did not open under the record's seal")]
    Open,
}

/// The seal a record kind posts under. Founding evidence uses the join-time
/// key seal with label `SCP-CONTEXT-EVIDENCE-SEAL-V1` ([`JoinKeySeal`]); an
/// invitation bundle uses HPKE per blob (§5.12.3.1).
pub trait RecordSeal {
    /// Seals one blob's plaintext.
    ///
    /// # Errors
    ///
    /// [`RecordSealError::Seal`] when the seal cannot seal it.
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, RecordSealError>;

    /// Opens one sealed blob.
    ///
    /// # Errors
    ///
    /// [`RecordSealError::Open`] when the blob does not open.
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, RecordSealError>;
}

impl RecordSeal for JoinKeySeal<'_> {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, RecordSealError> {
        join_key::seal(self.key, self.label, &self.genesis_hash, plaintext)
            .map_err(|_| RecordSealError::Seal)
    }

    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, RecordSealError> {
        join_key::open(self.key, self.label, &self.genesis_hash, sealed)
            .map_err(|_| RecordSealError::Open)
    }
}

/// Why a record could not be posted or read.
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CarrierError {
    /// The opened blob holds no form byte.
    #[error("opened blob is empty")]
    Empty,
    /// The form byte is neither 0x00 nor 0x01.
    #[error("opened blob has form {0:#04x}, neither 0x00 nor 0x01")]
    UnknownForm(u8),
    /// A single-blob post carries an `R` longer than
    /// [`MAX_RECORD_CHUNK_BYTES`].
    #[error("single-blob record of {0} bytes is longer than MAX_RECORD_CHUNK_BYTES")]
    SingleTooLarge(usize),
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
    /// A field or a record is longer than its length prefix can state.
    #[error("a field or record is longer than its length prefix can state")]
    FieldTooLong,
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
    /// The record's seal failed.
    #[error("record seal: {0}")]
    Seal(#[from] RecordSealError),
    /// The head check passed to [`FirstBlob::authorize`] checks another kind.
    #[error("the head check is for another record kind")]
    CheckKindMismatch,
    /// The kind's check on `A` refused it.
    #[error("the record kind's check refused A")]
    HeadCheckFailed,
    /// An invitation bundle's first blob was authorized without a consent
    /// check.
    #[error("an invitation bundle needs the invitee's consent check")]
    ConsentMissing,
    /// A consent check was passed for a kind that has none.
    #[error("founding evidence takes no consent check")]
    ConsentNotApplicable,
    /// The invitee's consent check refused `metadata_snapshot.structural`.
    #[error("the invitee's consent check refused the bundle")]
    ConsentRefused,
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
    /// The reassembled founding evidence does not decode.
    #[error("reassembled record: {0}")]
    RecordFields(EvidenceError),
    /// The reassembled record decodes as evidence of another tag.
    #[error("reassembled record is not founding evidence")]
    NotFoundingEvidence,
    /// A field `A` holds differs from that field of the reassembled record.
    #[error("A's field {0} differs from the reassembled record's")]
    FieldMismatch(usize),
    /// The reader cannot yet split an invitation bundle into its fields, so
    /// it holds no reassembled bundle.
    #[error("the invitation bundle's field check is not implemented")]
    KindCheckNotImplemented,
}

/// `0x00 ‖ R`, a record's single-blob form before its seal.
#[must_use]
fn encode_single(record: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + record.len());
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

impl Manifest {
    /// `BE64(len(R)) ‖ BE32(k) ‖ k × SHA-256(s_i)`.
    fn encode(&self) -> Result<Vec<u8>, CarrierError> {
        let k = u32::try_from(self.chunk_hashes.len()).map_err(|_| CarrierError::FieldTooLong)?;
        let mut out = Vec::with_capacity(12 + 32 * self.chunk_hashes.len());
        out.extend_from_slice(&self.record_len.to_be_bytes());
        out.extend_from_slice(&k.to_be_bytes());
        for hash in &self.chunk_hashes {
            out.extend_from_slice(hash);
        }
        Ok(out)
    }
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
/// Private: only a writer's [`post`] and an authorized reader name a chunk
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

/// Seals `record` for posting.
///
/// The record goes in one blob when [`travels_single`] holds for its length,
/// and otherwise as a first blob and at least two chunks. `head_fields` are `A`'s fields,
/// the kind's fields of `record` in the order the §5.16.7 table lists.
///
/// # Errors
///
/// [`CarrierError::WrongFieldCount`] when `head_fields` does not hold the
/// kind's field count, [`CarrierError::FieldTooLong`] when a length overflows
/// its prefix, and [`CarrierError::Seal`] when the seal fails.
pub fn post(
    kind: CarrierKind,
    record: &[u8],
    head_fields: &[&[u8]],
    seal: &dyn RecordSeal,
) -> Result<PostedRecord, CarrierError> {
    let record_len = u64::try_from(record.len()).map_err(|_| CarrierError::FieldTooLong)?;
    if travels_single(record_len) {
        return Ok(PostedRecord::Single {
            blob: seal.seal(&encode_single(record))?,
        });
    }
    if head_fields.len() != kind.head_field_count() {
        return Err(CarrierError::WrongFieldCount {
            expected: kind.head_field_count(),
            found: head_fields.len(),
        });
    }
    let mut head = Vec::new();
    for field in head_fields {
        head.extend_from_slice(&be32(field.len())?);
        head.extend_from_slice(field);
    }
    if head.len() > MAX_RECORD_HEAD_BYTES {
        return Err(CarrierError::HeadTooLarge(
            u64::try_from(head.len()).map_err(|_| CarrierError::FieldTooLong)?,
        ));
    }
    if record_len > kind.max_record_len() {
        return Err(CarrierError::RecordTooLarge(record_len));
    }
    let mut sealed_chunks = Vec::new();
    for chunk in record.chunks(MAX_RECORD_CHUNK_BYTES) {
        sealed_chunks.push(seal.seal(chunk)?);
    }
    let manifest = Manifest {
        record_len,
        chunk_hashes: sealed_chunks
            .iter()
            .map(|blob| Sha256::digest(blob).into())
            .collect(),
    }
    .encode()?;
    let hash = manifest_hash(&manifest);
    let mut first = Vec::with_capacity(5 + head.len() + manifest.len());
    first.push(FIRST_BLOB_FORM);
    first.extend_from_slice(&be32(head.len())?);
    first.extend_from_slice(&head);
    first.extend_from_slice(&manifest);
    let mut chunks = Vec::with_capacity(sealed_chunks.len());
    for (index, blob) in (0u32..).zip(sealed_chunks) {
        chunks.push(PostedChunk {
            route: chunk_route(&hash, index),
            blob,
        });
    }
    Ok(PostedRecord::Chunked {
        first_blob: seal.seal(&first)?,
        chunks,
    })
}

fn be32(len: usize) -> Result<[u8; 4], CarrierError> {
    u32::try_from(len)
        .map(u32::to_be_bytes)
        .map_err(|_| CarrierError::FieldTooLong)
}

/// What an opened blob at a record's route holds.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadPost {
    /// The whole record `R`, posted in one blob.
    Single(Vec<u8>),
    /// A first blob; its chunks follow once its head is authorized.
    First(FirstBlob),
}

/// Reads an opened blob from a record's route.
///
/// # Errors
///
/// The [`CarrierError`] of the first rule the bytes break.
pub fn read_post(kind: CarrierKind, opened: &[u8]) -> Result<ReadPost, CarrierError> {
    match opened.first() {
        None => Err(CarrierError::Empty),
        Some(&SINGLE_FORM) => {
            let record = &opened[1..];
            if !u64::try_from(record.len()).is_ok_and(travels_single) {
                return Err(CarrierError::SingleTooLarge(record.len()));
            }
            Ok(ReadPost::Single(record.to_vec()))
        }
        Some(&FIRST_BLOB_FORM) => FirstBlob::parse(kind, opened).map(ReadPost::First),
        Some(&other) => Err(CarrierError::UnknownForm(other)),
    }
}

/// A parsed first blob. It exposes `A` and the record's length, and no chunk
/// route.
#[derive(Debug, PartialEq, Eq)]
pub struct FirstBlob {
    kind: CarrierKind,
    head_fields: Vec<Vec<u8>>,
    manifest: Manifest,
    manifest_hash: [u8; 32],
}

impl FirstBlob {
    /// Parses an opened first blob, `0x01 ‖ BE32(len(A)) ‖ A ‖ manifest`.
    ///
    /// # Errors
    ///
    /// The [`CarrierError`] of the first rule the bytes break.
    fn parse(kind: CarrierKind, opened: &[u8]) -> Result<Self, CarrierError> {
        let rest = match opened.split_first() {
            Some((&FIRST_BLOB_FORM, rest)) => rest,
            Some((&other, _)) => return Err(CarrierError::UnknownForm(other)),
            None => return Err(CarrierError::Empty),
        };
        let mut reader = Reader { bytes: rest };
        let head_len = reader.be32()?;
        if usize::try_from(head_len).map_or(true, |len| len > MAX_RECORD_HEAD_BYTES) {
            return Err(CarrierError::HeadTooLarge(u64::from(head_len)));
        }
        let head = reader.bytes_of(head_len)?;
        let head_fields = split_head(kind, head)?;
        let record_len = reader.be64()?;
        let k = reader.be32()?;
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
        match reader.bytes.len().cmp(&hashes_len) {
            std::cmp::Ordering::Less => return Err(CarrierError::Truncated),
            std::cmp::Ordering::Greater => {
                return Err(CarrierError::TrailingBytes(reader.bytes.len() - hashes_len));
            }
            std::cmp::Ordering::Equal => {}
        }
        let chunk_hashes: Vec<[u8; 32]> = reader
            .bytes
            .as_chunks::<32>()
            .0
            .iter()
            .map(|hash| {
                let mut out = [0u8; 32];
                out.copy_from_slice(hash);
                out
            })
            .collect();
        let manifest = Manifest {
            record_len,
            chunk_hashes,
        };
        let manifest_hash = manifest_hash(&manifest.encode()?);
        Ok(Self {
            kind,
            head_fields,
            manifest,
            manifest_hash,
        })
    }

    /// The record kind this first blob was parsed as.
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

/// Why a record kind's check, or an invitee's consent check, refused `A`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the check refused A")]
pub struct HeadRefusal;

/// A record kind's check on `A` before any chunk.
///
/// §5.16.7's table names each check under "Check on `A` before any chunk".
/// Founding evidence's check verifies `g` under
/// §5.16.6 checks 3 and 4, `c` against `params_hash`, and `bh`'s record
/// signatures; an invitation bundle's verifies `genesis_record`,
/// `address_record` and the chain entry of `add_entry`.
pub trait HeadCheck {
    /// The kind this check reads.
    fn kind(&self) -> CarrierKind;

    /// Checks `A`'s fields, in the order the kind names them.
    ///
    /// # Errors
    ///
    /// [`HeadRefusal`] when `A` fails the check.
    fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal>;
}

/// An invitee's consent check (§5.12.3.1 step 3) on an invitation bundle's
/// `metadata_snapshot.structural`.
pub trait ConsentCheck {
    /// Accepts or refuses the bundle's structural metadata.
    ///
    /// # Errors
    ///
    /// [`HeadRefusal`] when the invitee does not consent.
    fn accept(&self, structural: &[u8]) -> Result<(), HeadRefusal>;
}

/// The index of `metadata_snapshot.structural` in an invitation bundle's `A`.
const BUNDLE_STRUCTURAL_FIELD: usize = 3;

impl FirstBlob {
    /// Runs the kind's check on `A`, then yields the chunk-naming head.
    ///
    /// For an invitation bundle it also runs the invitee's consent check.
    /// Only the [`AuthorizedHead`] it returns names chunk routes. `FirstBlob`
    /// itself has no method that names a
    /// chunk route:
    ///
    /// ```compile_fail,E0599
    /// use scp_protocol::context::record_carrier::FirstBlob;
    /// fn routes(first: &FirstBlob) -> Vec<[u8; 32]> {
    ///     first.chunk_routes()
    /// }
    /// ```
    ///
    /// ```
    /// use scp_protocol::context::record_carrier::AuthorizedHead;
    /// fn routes(head: &AuthorizedHead) -> Vec<[u8; 32]> {
    ///     head.chunk_routes()
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`CarrierError::CheckKindMismatch`] when `check` reads another kind,
    /// [`CarrierError::HeadCheckFailed`] when it refuses `A`,
    /// [`CarrierError::ConsentMissing`] or [`CarrierError::ConsentRefused`]
    /// for a bundle without consent, and
    /// [`CarrierError::ConsentNotApplicable`] for founding evidence passed a
    /// consent check.
    pub fn authorize(
        self,
        check: &dyn HeadCheck,
        consent: Option<&dyn ConsentCheck>,
    ) -> Result<AuthorizedHead, CarrierError> {
        if check.kind() != self.kind {
            return Err(CarrierError::CheckKindMismatch);
        }
        check
            .check(&self.head_fields)
            .map_err(|HeadRefusal| CarrierError::HeadCheckFailed)?;
        match (self.kind, consent) {
            (CarrierKind::InvitationBundle, None) => return Err(CarrierError::ConsentMissing),
            (CarrierKind::InvitationBundle, Some(consent)) => consent
                .accept(&self.head_fields[BUNDLE_STRUCTURAL_FIELD])
                .map_err(|HeadRefusal| CarrierError::ConsentRefused)?,
            (CarrierKind::FoundingEvidence, Some(_)) => {
                return Err(CarrierError::ConsentNotApplicable);
            }
            (CarrierKind::FoundingEvidence, None) => {}
        }
        let chunks = vec![None; self.manifest.chunk_hashes.len()];
        Ok(AuthorizedHead { head: self, chunks })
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
/// For a bundle, `A` also passed the consent check. Only this type names chunk routes and accepts chunks.
#[derive(Debug)]
pub struct AuthorizedHead {
    head: FirstBlob,
    chunks: Vec<Option<Vec<u8>>>,
}

impl AuthorizedHead {
    /// `chunk_route_i` for each `i` from 0 to `k − 1`: the routes to fetch.
    #[must_use]
    pub fn chunk_routes(&self) -> Vec<[u8; 32]> {
        (0u32..)
            .zip(&self.head.manifest.chunk_hashes)
            .map(|(index, _)| chunk_route(&self.head.manifest_hash, index))
            .collect()
    }

    /// Hands in one blob fetched from `chunk_route_i`.
    ///
    /// The blob's SHA-256 is
    /// compared with the manifest's hash at `index` before `seal` opens it,
    /// and the opened chunk must be `MAX_RECORD_CHUNK_BYTES` long, or the
    /// remainder for the last chunk.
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
        seal: &dyn RecordSeal,
    ) -> Result<ChunkProgress, CarrierError> {
        let slot = usize::try_from(index).map_err(|_| CarrierError::ChunkIndex(index))?;
        let expected_hash = self
            .head
            .manifest
            .chunk_hashes
            .get(slot)
            .ok_or(CarrierError::ChunkIndex(index))?;
        if <[u8; 32]>::from(Sha256::digest(sealed)) != *expected_hash {
            return Err(CarrierError::ChunkHashMismatch(index));
        }
        if self.chunks[slot].is_none() {
            let opened = seal
                .open(sealed)
                .map_err(|_| CarrierError::ChunkOpen(index))?;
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
            self.head.manifest.record_len.saturating_sub(before)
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
    /// It concatenates the `k` chunks in order into `R`, splits `R` into its
    /// kind's fields, and compares each with the same field of `A`.
    ///
    /// # Errors
    ///
    /// [`CarrierError::MissingChunks`] while any chunk is missing,
    /// [`CarrierError::RecordFields`] or
    /// [`CarrierError::NotFoundingEvidence`] when `R` does not split into its
    /// kind's fields, [`CarrierError::FieldMismatch`] when a field differs,
    /// and [`CarrierError::KindCheckNotImplemented`] for an invitation bundle.
    pub fn finish(self) -> Result<Vec<u8>, CarrierError> {
        let progress = self.progress();
        if progress.held != progress.total {
            return Err(CarrierError::MissingChunks {
                held: progress.held,
                total: progress.total,
            });
        }
        let record: Vec<u8> = self.chunks.into_iter().flatten().flatten().collect();
        match self.head.kind {
            CarrierKind::FoundingEvidence => {
                let Evidence::Founding(founding) =
                    Evidence::decode(&record).map_err(CarrierError::RecordFields)?
                else {
                    return Err(CarrierError::NotFoundingEvidence);
                };
                for (index, (from_r, from_a)) in founding
                    .head_fields()
                    .into_iter()
                    .zip(&self.head.head_fields)
                    .enumerate()
                {
                    if from_r != from_a.as_slice() {
                        return Err(CarrierError::FieldMismatch(index));
                    }
                }
            }
            // Stub — see RCTX-010: the spec `InvitationBundle` decoder that
            // splits a bundle into A's four fields is RCTX-010's. Until it
            // lands, a reassembled bundle is refused, never returned unchecked.
            CarrierKind::InvitationBundle => return Err(CarrierError::KindCheckNotImplemented),
        }
        Ok(record)
    }
}

/// Splits `A` into exactly the kind's fields, refusing a different count.
fn split_head(kind: CarrierKind, head: &[u8]) -> Result<Vec<Vec<u8>>, CarrierError> {
    let expected = kind.head_field_count();
    let mut reader = Reader { bytes: head };
    let mut fields = Vec::with_capacity(expected);
    while !reader.bytes.is_empty() {
        if fields.len() == expected {
            return Err(CarrierError::WrongFieldCount {
                expected,
                found: expected + 1,
            });
        }
        fields.push(reader.field()?.to_vec());
    }
    if fields.len() != expected {
        return Err(CarrierError::WrongFieldCount {
            expected,
            found: fields.len(),
        });
    }
    Ok(fields)
}

/// A cursor over first-blob bytes. Every read checks the bytes present first.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], CarrierError> {
        let (head, rest) = self
            .bytes
            .split_first_chunk::<N>()
            .ok_or(CarrierError::Truncated)?;
        self.bytes = rest;
        Ok(*head)
    }

    fn be32(&mut self) -> Result<u32, CarrierError> {
        self.take::<4>().map(u32::from_be_bytes)
    }

    fn be64(&mut self) -> Result<u64, CarrierError> {
        self.take::<8>().map(u64::from_be_bytes)
    }

    /// Reads `BE32(len(f)) ‖ f`, checking `len(f)` against the bytes present.
    fn field(&mut self) -> Result<&'a [u8], CarrierError> {
        let len = self.be32()?;
        self.bytes_of(len)
    }

    /// Reads `len` bytes, checking `len` against the bytes present.
    fn bytes_of(&mut self, len: u32) -> Result<&'a [u8], CarrierError> {
        let len = usize::try_from(len).map_err(|_| CarrierError::Truncated)?;
        if len > self.bytes.len() {
            return Err(CarrierError::Truncated);
        }
        let (field, rest) = self.bytes.split_at(len);
        self.bytes = rest;
        Ok(field)
    }
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::context::join_key::{JoinKey, SealLabel};
    use crate::test_kel::TestResult;

    fn fixture(label: &str) -> [u8; 32] {
        Sha256::digest(format!("SCP test vector {label}").as_bytes()).into()
    }

    fn fixture_key() -> JoinKey {
        JoinKey::from_secret(Zeroizing::new(fixture("join key")))
    }

    fn evidence_seal(key: &JoinKey) -> JoinKeySeal<'_> {
        JoinKeySeal {
            key,
            label: SealLabel::Evidence,
            genesis_hash: fixture("carrier genesis"),
        }
    }

    #[test]
    fn single_blob_round_trips() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let record = vec![0x42; MAX_RECORD_CHUNK_BYTES - 1];
        let PostedRecord::Single { blob } =
            post(CarrierKind::FoundingEvidence, &record, &[], &seal)?
        else {
            return Err("a record whose single form fits one blob was chunked".into());
        };
        let opened = seal.open(&blob)?;
        assert_eq!(opened[0], 0x00);
        assert_eq!(opened[1..], record[..]);
        assert_eq!(
            read_post(CarrierKind::FoundingEvidence, &opened)?,
            ReadPost::Single(record)
        );
        Ok(())
    }

    #[test]
    fn first_blob_round_trips() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        for kind in [CarrierKind::FoundingEvidence, CarrierKind::InvitationBundle] {
            let fields: Vec<Vec<u8>> = (0..kind.head_field_count())
                .map(|i| vec![0x61 + u8::try_from(i).unwrap_or(0); i + 1])
                .collect();
            let field_refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
            let record = vec![0x72; 2 * MAX_RECORD_CHUNK_BYTES + 5];
            let PostedRecord::Chunked { first_blob, chunks } =
                post(kind, &record, &field_refs, &seal)?
            else {
                return Err("a record past one blob was posted whole".into());
            };
            assert_eq!(chunks.len(), 3);
            let opened = seal.open(&first_blob)?;
            let ReadPost::First(first) = read_post(kind, &opened)? else {
                return Err("first blob read as a single blob".into());
            };
            assert_eq!(first.kind(), kind);
            assert_eq!(first.head_fields(), &fields[..]);
            assert_eq!(first.record_len(), 2 * 261_120 + 5);
            assert_eq!(first.chunk_count(), 3);
            for (i, chunk) in (0u32..).zip(&chunks) {
                assert_eq!(
                    first.manifest.chunk_hashes[usize::try_from(i)?],
                    <[u8; 32]>::from(Sha256::digest(&chunk.blob))
                );
                assert_eq!(chunk.route, chunk_route(&first.manifest_hash, i));
            }
            let mut joined = Vec::new();
            for chunk in &chunks {
                joined.extend(seal.open(&chunk.blob)?);
            }
            assert_eq!(joined, record);
        }
        Ok(())
    }

    /// A first blob of `kind` with `head` as `A`'s bytes, `len(R)`, `k`, and
    /// `hashes` 32-byte hashes, built by hand from §5.16.7's layout.
    fn first_blob_bytes(head: &[u8], record_len: u64, k: u32, hashes: usize) -> Vec<u8> {
        let mut out = vec![0x01];
        out.extend_from_slice(&u32::try_from(head.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(head);
        out.extend_from_slice(&record_len.to_be_bytes());
        out.extend_from_slice(&k.to_be_bytes());
        out.extend(std::iter::repeat_n(0x68, 32 * hashes));
        out
    }

    /// `A` of `count` one-byte fields.
    fn head_of(count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..count {
            out.extend_from_slice(&[0, 0, 0, 1, 0x66]);
        }
        out
    }

    /// The record length of two chunks, the shortest a first blob carries.
    const TWO_CHUNKS: u64 = 261_121;

    #[test]
    fn first_blob_accepts_the_shortest_chunked_record() -> TestResult {
        let first = FirstBlob::parse(
            CarrierKind::FoundingEvidence,
            &first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 2),
        )?;
        assert_eq!(first.chunk_count(), 2);
        assert_eq!(first.head_fields().len(), 5);
        Ok(())
    }

    #[test]
    fn first_blob_rejects_a_head_over_max_record_head_bytes() {
        // A head one byte over the bound, of five fields, before a manifest
        // that is otherwise valid.
        let mut head = head_of(4);
        let last = MAX_RECORD_HEAD_BYTES + 1 - head.len() - 4;
        head.extend_from_slice(&u32::try_from(last).unwrap_or(0).to_be_bytes());
        head.extend(std::iter::repeat_n(0x66, last));
        assert_eq!(head.len(), MAX_RECORD_HEAD_BYTES + 1);
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&head, TWO_CHUNKS, 2, 2)
            ),
            Err(CarrierError::HeadTooLarge(131_073))
        );
        // A head of exactly MAX_RECORD_HEAD_BYTES passes the bound.
        let mut shorter = head_of(4);
        let last = MAX_RECORD_HEAD_BYTES - shorter.len() - 4;
        shorter.extend_from_slice(&u32::try_from(last).unwrap_or(0).to_be_bytes());
        shorter.extend(std::iter::repeat_n(0x66, last));
        assert!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&shorter, TWO_CHUNKS, 2, 2)
            )
            .is_ok()
        );
    }

    #[test]
    fn first_blob_rejects_a_wrong_field_count() {
        for (kind, count) in [
            (CarrierKind::FoundingEvidence, 4),
            (CarrierKind::FoundingEvidence, 6),
            (CarrierKind::InvitationBundle, 5),
        ] {
            assert_eq!(
                FirstBlob::parse(kind, &first_blob_bytes(&head_of(count), TWO_CHUNKS, 2, 2)),
                Err(CarrierError::WrongFieldCount {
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
        assert_eq!(
            FirstBlob::parse(CarrierKind::FoundingEvidence, &bytes),
            Err(CarrierError::Truncated)
        );
        let mut field_cut = head_of(5);
        field_cut.pop();
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&field_cut, TWO_CHUNKS, 2, 2)
            ),
            Err(CarrierError::Truncated)
        );
    }

    #[test]
    fn first_blob_rejects_bytes_after_the_manifest() {
        let mut bytes = first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 2);
        bytes.push(0);
        assert_eq!(
            FirstBlob::parse(CarrierKind::FoundingEvidence, &bytes),
            Err(CarrierError::TrailingBytes(1))
        );
    }

    #[test]
    fn first_blob_rejects_a_record_over_its_kinds_bound() {
        for kind in [CarrierKind::FoundingEvidence, CarrierKind::InvitationBundle] {
            let over = 4_063 * 261_120 + 1;
            let bytes = first_blob_bytes(&head_of(kind.head_field_count()), over, 4_064, 4_064);
            assert_eq!(
                FirstBlob::parse(kind, &bytes),
                Err(CarrierError::RecordTooLarge(1_060_930_561)),
                "{kind:?}"
            );
            let at_bound =
                first_blob_bytes(&head_of(kind.head_field_count()), over - 1, 4_063, 4_063);
            assert!(FirstBlob::parse(kind, &at_bound).is_ok(), "{kind:?}");
        }
    }

    #[test]
    fn first_blob_rejects_a_chunk_count_other_than_the_ceiling() {
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&head_of(5), TWO_CHUNKS, 3, 3)
            ),
            Err(CarrierError::ChunkCountMismatch {
                expected: 2,
                found: 3
            })
        );
    }

    #[test]
    fn first_blob_rejects_a_record_that_travels_in_one_blob() {
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&head_of(5), 261_120, 1, 1)
            ),
            Err(CarrierError::RecordFitsOneBlob(261_120))
        );
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&head_of(5), 0, 0, 0)
            ),
            Err(CarrierError::RecordFitsOneBlob(0))
        );
    }

    /// The writer and the reader at each chunk boundary: a record of each
    /// length posts, opens, reads, authorizes, takes its chunks and comes
    /// back whole, in the form and chunk count the length fixes.
    #[test]
    fn post_then_read_round_trips_at_each_chunk_boundary() -> TestResult {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let head = evidence_head();
        let refs: Vec<&[u8]> = head.iter().map(<[u8; 32]>::as_slice).collect();
        let max = MAX_RECORD_CHUNK_BYTES;
        for (len, chunks) in [
            (max - 1, 0),
            (max, 0),
            (max + 1, 2),
            (2 * max, 2),
            (2 * max + 1, 3),
        ] {
            let record = evidence_record(&head, len - 277)?;
            assert_eq!(record.len(), len);
            match post(CarrierKind::FoundingEvidence, &record, &refs, &seal)? {
                PostedRecord::Single { blob } => {
                    assert_eq!(chunks, 0, "{len} bytes went in one blob");
                    assert_eq!(
                        read_post(CarrierKind::FoundingEvidence, &seal.open(&blob)?)?,
                        ReadPost::Single(record),
                        "{len}"
                    );
                }
                PostedRecord::Chunked {
                    first_blob,
                    chunks: posted,
                } => {
                    assert_eq!(posted.len(), chunks, "{len} bytes chunked");
                    let ReadPost::First(first) =
                        read_post(CarrierKind::FoundingEvidence, &seal.open(&first_blob)?)?
                    else {
                        return Err(format!("{len}: first blob read as a single blob").into());
                    };
                    let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
                    let mut authorized = first.authorize(&check, None)?;
                    for (index, chunk) in (0u32..).zip(&posted) {
                        authorized.accept_chunk(index, &chunk.blob, &seal)?;
                    }
                    assert_eq!(authorized.finish()?, record, "{len}");
                }
            }
        }
        Ok(())
    }

    /// `post` refuses a record one byte past its kind's bound before it reads
    /// any byte of it, so the zeroed allocation stays untouched.
    #[test]
    fn post_refuses_a_record_over_its_kinds_bound() {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let record = vec![0u8; 4_063 * 261_120 + 1];
        for kind in [CarrierKind::FoundingEvidence, CarrierKind::InvitationBundle] {
            let fields = vec![b"field".as_slice(); kind.head_field_count()];
            assert_eq!(
                post(kind, &record, &fields, &seal).map(|_| ()),
                Err(CarrierError::RecordTooLarge(1_060_930_561)),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn post_refuses_a_head_over_max_record_head_bytes() {
        let key = fixture_key();
        let seal = evidence_seal(&key);
        let record = vec![0x72; MAX_RECORD_CHUNK_BYTES + 1];
        // A is five 4-byte length prefixes, `big`, and 7 bytes of short fields.
        let at_bound = vec![0x61; 131_072 - 4 * 5 - 7];
        let fields: [&[u8]; 5] = [&at_bound, b"c", b"si", b"se", b"bh"];
        assert!(post(CarrierKind::FoundingEvidence, &record, &fields, &seal).is_ok());
        let over = vec![0x61; 131_072 - 4 * 5 - 7 + 1];
        let fields: [&[u8]; 5] = [&over, b"c", b"si", b"se", b"bh"];
        assert_eq!(
            post(CarrierKind::FoundingEvidence, &record, &fields, &seal),
            Err(CarrierError::HeadTooLarge(131_073))
        );
    }

    /// A seal whose blob is its plaintext, so a test can place any bytes on
    /// a route; it counts the blobs it opens. Production seals are the
    /// join-time key seal and HPKE.
    #[derive(Default)]
    struct PlainSeal {
        opened: std::cell::Cell<usize>,
    }

    impl RecordSeal for PlainSeal {
        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, RecordSealError> {
            Ok(plaintext.to_vec())
        }

        fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, RecordSealError> {
            self.opened.set(self.opened.get() + 1);
            Ok(sealed.to_vec())
        }
    }

    /// A head check that records each `A` it reads and passes or refuses.
    struct RecordingCheck {
        kind: CarrierKind,
        pass: bool,
        seen: std::cell::RefCell<Vec<Vec<Vec<u8>>>>,
    }

    impl RecordingCheck {
        fn new(kind: CarrierKind, pass: bool) -> Self {
            Self {
                kind,
                pass,
                seen: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl HeadCheck for RecordingCheck {
        fn kind(&self) -> CarrierKind {
            self.kind
        }

        fn check(&self, head_fields: &[Vec<u8>]) -> Result<(), HeadRefusal> {
            self.seen.borrow_mut().push(head_fields.to_vec());
            if self.pass { Ok(()) } else { Err(HeadRefusal) }
        }
    }

    /// A consent check that records the structural metadata it reads.
    struct RecordingConsent {
        pass: bool,
        seen: std::cell::RefCell<Vec<Vec<u8>>>,
    }

    impl ConsentCheck for RecordingConsent {
        fn accept(&self, structural: &[u8]) -> Result<(), HeadRefusal> {
            self.seen.borrow_mut().push(structural.to_vec());
            if self.pass { Ok(()) } else { Err(HeadRefusal) }
        }
    }

    /// Five 32-byte fixtures standing for founding evidence's `g`, `c`, `si`,
    /// `se` and `bh`; the carrier reads them as opaque fields.
    fn evidence_head() -> [[u8; 32]; 5] {
        [
            fixture("carrier genesis record"),
            fixture("carrier params"),
            fixture("carrier start item"),
            fixture("carrier start entry"),
            fixture("carrier baseline hash form"),
        ]
    }

    /// Founding evidence (tag 0x04) of `evidence_head`'s fields and a `v`
    /// holding fields 1 and 7 (the fixtures "carrier governance state" and
    /// "carrier host assignments") and field 8 of `filler` bytes 0x6f. A
    /// `filler` of 260,844 makes the record 261,121 bytes, one byte past one
    /// chunk.
    fn evidence_record(head: &[[u8; 32]; 5], filler: usize) -> TestResult<Vec<u8>> {
        let mut v = 3u32.to_be_bytes().to_vec();
        for (index, value) in [
            (1u32, fixture("carrier governance state").to_vec()),
            (7, fixture("carrier host assignments").to_vec()),
            (8, vec![0x6f; filler]),
        ] {
            v.extend_from_slice(&index.to_be_bytes());
            v.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
            v.extend_from_slice(&value);
        }
        let mut out = vec![0x04];
        for field in head.iter().map(<[u8; 32]>::as_slice).chain([v.as_slice()]) {
            out.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
            out.extend_from_slice(field);
        }
        Ok(out)
    }

    /// Posts `record` with `head` as `A` under `seal`, and reads its first
    /// blob back.
    fn posted(
        kind: CarrierKind,
        record: &[u8],
        head: &[&[u8]],
        seal: &dyn RecordSeal,
    ) -> TestResult<(FirstBlob, Vec<PostedChunk>)> {
        let PostedRecord::Chunked { first_blob, chunks } = post(kind, record, head, seal)? else {
            return Err("a record past one blob was posted whole".into());
        };
        let ReadPost::First(first) = read_post(kind, &seal.open(&first_blob)?)? else {
            return Err("first blob read as a single blob".into());
        };
        Ok((first, chunks))
    }

    fn evidence_posted(seal: &dyn RecordSeal) -> TestResult<(FirstBlob, Vec<PostedChunk>)> {
        let head = evidence_head();
        let record = evidence_record(&head, 260_844)?;
        let refs: Vec<&[u8]> = head.iter().map(<[u8; 32]>::as_slice).collect();
        posted(CarrierKind::FoundingEvidence, &record, &refs, seal)
    }

    #[test]
    fn no_chunk_route_before_check_passes() -> TestResult {
        let seal = PlainSeal::default();
        let (first, _) = evidence_posted(&seal)?;
        let refusing = RecordingCheck::new(CarrierKind::FoundingEvidence, false);
        assert_eq!(
            first
                .authorize(&refusing, None)
                .map(|head| head.chunk_routes()),
            Err(CarrierError::HeadCheckFailed)
        );
        let expected: Vec<Vec<u8>> = evidence_head().iter().map(|f| f.to_vec()).collect();
        assert_eq!(*refusing.seen.borrow(), vec![expected]);

        let (first, chunks) = evidence_posted(&seal)?;
        let passing = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
        let routes = first.authorize(&passing, None)?.chunk_routes();
        let posted_routes: Vec<[u8; 32]> = chunks.iter().map(|c| c.route).collect();
        assert_eq!(routes, posted_routes);
        Ok(())
    }

    #[test]
    fn authorize_refuses_a_check_of_another_kind() -> TestResult {
        let seal = PlainSeal::default();
        let (first, _) = evidence_posted(&seal)?;
        let bundle_check = RecordingCheck::new(CarrierKind::InvitationBundle, true);
        assert_eq!(
            first.authorize(&bundle_check, None).map(|_| ()),
            Err(CarrierError::CheckKindMismatch)
        );
        assert!(bundle_check.seen.borrow().is_empty());
        Ok(())
    }

    #[test]
    fn consent_failure_blocks_chunks() -> TestResult {
        let seal = PlainSeal::default();
        let head: [&[u8]; 4] = [b"genesis record", b"add entry", b"address", b"structural"];
        let record = vec![0x62; MAX_RECORD_CHUNK_BYTES + 1];
        let check = RecordingCheck::new(CarrierKind::InvitationBundle, true);

        let (first, _) = posted(CarrierKind::InvitationBundle, &record, &head, &seal)?;
        let refusing = RecordingConsent {
            pass: false,
            seen: std::cell::RefCell::new(Vec::new()),
        };
        assert_eq!(
            first
                .authorize(&check, Some(&refusing))
                .map(|h| h.chunk_routes()),
            Err(CarrierError::ConsentRefused)
        );
        assert_eq!(*refusing.seen.borrow(), vec![b"structural".to_vec()]);

        let (first, _) = posted(CarrierKind::InvitationBundle, &record, &head, &seal)?;
        assert_eq!(
            first.authorize(&check, None).map(|h| h.chunk_routes()),
            Err(CarrierError::ConsentMissing)
        );

        let (first, _) = posted(CarrierKind::InvitationBundle, &record, &head, &seal)?;
        let consenting = RecordingConsent {
            pass: true,
            seen: std::cell::RefCell::new(Vec::new()),
        };
        assert_eq!(
            first
                .authorize(&check, Some(&consenting))?
                .chunk_routes()
                .len(),
            2
        );
        Ok(())
    }

    #[test]
    fn founding_evidence_refuses_a_consent_check() -> TestResult {
        let seal = PlainSeal::default();
        let (first, _) = evidence_posted(&seal)?;
        let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
        let consent = RecordingConsent {
            pass: true,
            seen: std::cell::RefCell::new(Vec::new()),
        };
        assert_eq!(
            first.authorize(&check, Some(&consent)).map(|_| ()),
            Err(CarrierError::ConsentNotApplicable)
        );
        Ok(())
    }

    fn authorized(seal: &dyn RecordSeal) -> TestResult<(AuthorizedHead, Vec<PostedChunk>)> {
        let (first, chunks) = evidence_posted(seal)?;
        let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
        Ok((first.authorize(&check, None)?, chunks))
    }

    #[test]
    fn chunk_hash_checked_before_open() -> TestResult {
        let seal = PlainSeal::default();
        let (mut head, chunks) = authorized(&seal)?;
        let opened_before = seal.opened.get();
        let mut foreign = chunks[0].blob.clone();
        foreign[0] ^= 0x01;
        assert_eq!(
            head.accept_chunk(0, &foreign, &seal),
            Err(CarrierError::ChunkHashMismatch(0))
        );
        assert_eq!(
            seal.opened.get(),
            opened_before,
            "a mismatched blob was opened"
        );
        assert_eq!(
            head.accept_chunk(0, &chunks[0].blob, &seal)?,
            ChunkProgress { held: 1, total: 2 }
        );
        assert_eq!(seal.opened.get(), opened_before + 1);
        Ok(())
    }

    #[test]
    fn other_blobs_on_route_ignored() -> TestResult {
        let seal = PlainSeal::default();
        let (mut head, chunks) = authorized(&seal)?;
        assert_eq!(
            head.accept_chunk(1, b"another record's blob", &seal),
            Err(CarrierError::ChunkHashMismatch(1))
        );
        assert_eq!(
            head.accept_chunk(1, &chunks[0].blob, &seal),
            Err(CarrierError::ChunkHashMismatch(1))
        );
        head.accept_chunk(1, &chunks[1].blob, &seal)?;
        head.accept_chunk(0, &chunks[0].blob, &seal)?;
        let record = evidence_record(&evidence_head(), 260_844)?;
        assert_eq!(head.finish()?, record);
        Ok(())
    }

    #[test]
    fn accept_chunk_refuses_an_index_past_k() -> TestResult {
        let seal = PlainSeal::default();
        let (mut head, chunks) = authorized(&seal)?;
        assert_eq!(
            head.accept_chunk(2, &chunks[1].blob, &seal),
            Err(CarrierError::ChunkIndex(2))
        );
        Ok(())
    }

    /// An authorized head over a hand-built manifest whose two hashes are
    /// SHA-256 of `blob_0` and `blob_1`, for a record of `TWO_CHUNKS` bytes.
    fn head_over(blob_0: &[u8], blob_1: &[u8]) -> TestResult<AuthorizedHead> {
        let mut bytes = first_blob_bytes(&head_of(5), TWO_CHUNKS, 2, 0);
        bytes.extend_from_slice(&Sha256::digest(blob_0));
        bytes.extend_from_slice(&Sha256::digest(blob_1));
        let first = FirstBlob::parse(CarrierKind::FoundingEvidence, &bytes)?;
        let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
        Ok(first.authorize(&check, None)?)
    }

    #[test]
    fn short_chunk_rejected() -> TestResult {
        let seal = PlainSeal::default();
        let short = vec![0x73; MAX_RECORD_CHUNK_BYTES - 1];
        let mut head = head_over(&short, b"l")?;
        assert_eq!(
            head.accept_chunk(0, &short, &seal),
            Err(CarrierError::ChunkLength {
                index: 0,
                found: 261_119,
                expected: 261_120
            })
        );
        assert_eq!(
            head.accept_chunk(1, b"l", &seal)?,
            ChunkProgress { held: 1, total: 2 }
        );
        Ok(())
    }

    #[test]
    fn last_chunk_length_checked() -> TestResult {
        let seal = PlainSeal::default();
        let full = vec![0x73; MAX_RECORD_CHUNK_BYTES];
        let mut head = head_over(&full, b"ll")?;
        assert_eq!(
            head.accept_chunk(1, b"ll", &seal),
            Err(CarrierError::ChunkLength {
                index: 1,
                found: 2,
                expected: 1
            })
        );
        assert_eq!(
            head.accept_chunk(0, &full, &seal)?,
            ChunkProgress { held: 1, total: 2 }
        );
        Ok(())
    }

    #[test]
    fn missing_chunk_holds_no_record() -> TestResult {
        let seal = PlainSeal::default();
        let (mut head, chunks) = authorized(&seal)?;
        head.accept_chunk(0, &chunks[0].blob, &seal)?;
        assert_eq!(
            head.finish(),
            Err(CarrierError::MissingChunks { held: 1, total: 2 })
        );
        Ok(())
    }

    #[test]
    fn a_differs_from_r_rejected() -> TestResult {
        let seal = PlainSeal::default();
        let record = evidence_record(&evidence_head(), 260_844)?;
        for differing in 0..5 {
            let mut head = evidence_head();
            head[differing][0] ^= 0x01;
            let refs: Vec<&[u8]> = head.iter().map(<[u8; 32]>::as_slice).collect();
            let (first, chunks) = posted(CarrierKind::FoundingEvidence, &record, &refs, &seal)?;
            let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
            let mut authorized = first.authorize(&check, None)?;
            for (index, chunk) in (0u32..).zip(&chunks) {
                authorized.accept_chunk(index, &chunk.blob, &seal)?;
            }
            assert_eq!(
                authorized.finish(),
                Err(CarrierError::FieldMismatch(differing)),
                "field {differing}"
            );
        }
        Ok(())
    }

    #[test]
    fn finish_refuses_a_record_that_is_not_founding_evidence() -> TestResult {
        let seal = PlainSeal::default();
        let head = evidence_head();
        let refs: Vec<&[u8]> = head.iter().map(<[u8; 32]>::as_slice).collect();
        let mut observation = vec![0x03];
        for field in [vec![0x65; MAX_RECORD_CHUNK_BYTES], b"item".to_vec()] {
            observation.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
            observation.extend_from_slice(&field);
        }
        let (first, chunks) = posted(CarrierKind::FoundingEvidence, &observation, &refs, &seal)?;
        let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
        let mut authorized = first.authorize(&check, None)?;
        for (index, chunk) in (0u32..).zip(&chunks) {
            authorized.accept_chunk(index, &chunk.blob, &seal)?;
        }
        assert_eq!(authorized.finish(), Err(CarrierError::NotFoundingEvidence));
        Ok(())
    }

    #[test]
    fn invitation_bundle_finish_is_refused_until_its_decoder_lands() -> TestResult {
        let seal = PlainSeal::default();
        let head: [&[u8]; 4] = [b"genesis record", b"add entry", b"address", b"structural"];
        let record = vec![0x62; MAX_RECORD_CHUNK_BYTES + 1];
        let (first, chunks) = posted(CarrierKind::InvitationBundle, &record, &head, &seal)?;
        let check = RecordingCheck::new(CarrierKind::InvitationBundle, true);
        let consent = RecordingConsent {
            pass: true,
            seen: std::cell::RefCell::new(Vec::new()),
        };
        let mut authorized = first.authorize(&check, Some(&consent))?;
        for (index, chunk) in (0u32..).zip(&chunks) {
            authorized.accept_chunk(index, &chunk.blob, &seal)?;
        }
        assert_eq!(
            authorized.finish(),
            Err(CarrierError::KindCheckNotImplemented)
        );
        Ok(())
    }

    /// Spec 25, read for the two inputs of Vector 120 too long to repeat
    /// here: Vector 101's genesis record and Vector 111's `c`.
    const SPEC_25: &str = include_str!("../../../../.docs/specs/25-test-vectors.md");

    /// The lines under `header` in spec 25 that carry its two-space indent,
    /// joined with the indent removed.
    fn spec_block(header: &str) -> TestResult<String> {
        let mut lines = SPEC_25.lines().skip_while(|line| *line != header);
        if lines.next().is_none() {
            return Err(format!("spec 25 has no line {header:?}").into());
        }
        Ok(lines
            .map_while(|line| line.strip_prefix("  "))
            .collect::<String>())
    }

    /// A seal under the EVIDENCE label whose salts are fixed in the order
    /// [`post`] seals: every chunk, then the first blob.
    struct FixedSaltSeal {
        key: JoinKey,
        genesis_hash: [u8; 32],
        salts: std::cell::RefCell<std::collections::VecDeque<[u8; 32]>>,
    }

    impl RecordSeal for FixedSaltSeal {
        fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, RecordSealError> {
            let salt = self
                .salts
                .borrow_mut()
                .pop_front()
                .ok_or(RecordSealError::Seal)?;
            join_key::seal_with_fixed_salt(
                &self.key,
                SealLabel::Evidence,
                &self.genesis_hash,
                &salt,
                plaintext,
            )
            .map_err(|_| RecordSealError::Seal)
        }

        fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, RecordSealError> {
            join_key::open(&self.key, SealLabel::Evidence, &self.genesis_hash, sealed)
                .map_err(|_| RecordSealError::Open)
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    /// Vector 120's `A` fields and its record `R`.
    fn vector_120_record() -> TestResult<([Vec<u8>; 5], Vec<u8>)> {
        let g = hex::decode(spec_block("genesis record (g, 469 bytes):")?)?;
        let c = spec_block("c (2253 bytes):")?.into_bytes();
        assert_eq!((g.len(), c.len()), (469, 2253));
        let head = [
            g,
            c,
            fixture("carrier start item").to_vec(),
            fixture("carrier start entry").to_vec(),
            fixture("carrier baseline hash form").to_vec(),
        ];
        let mut v = 3u32.to_be_bytes().to_vec();
        for (index, value) in [
            (1u32, fixture("carrier governance state").to_vec()),
            (7, fixture("carrier host assignments").to_vec()),
            (8, vec![0x6f; 258_186]),
        ] {
            v.extend_from_slice(&index.to_be_bytes());
            v.extend_from_slice(&u32::try_from(value.len())?.to_be_bytes());
            v.extend_from_slice(&value);
        }
        let mut record = vec![0x04];
        for field in head.iter().map(Vec::as_slice).chain([v.as_slice()]) {
            record.extend_from_slice(&u32::try_from(field.len())?.to_be_bytes());
            record.extend_from_slice(field);
        }
        Ok((head, record))
    }

    /// Spec 25 Vector 120: founding evidence one byte past one chunk, posted
    /// under fixed salts, read back through every carrier step.
    #[test]
    fn carrier_matches_vector_120() -> TestResult {
        let (head, record) = vector_120_record()?;
        assert_eq!(record.len(), 261_121);
        assert_eq!(
            hex::encode(crate::context::evidence::evidence_hash(&record)),
            "ad1ecd22cc3442347479dcc9d924cc811f5fb827d524fd6e5010e2f82513ce67"
        );

        let seal = FixedSaltSeal {
            key: fixture_key(),
            genesis_hash: <[u8; 32]>::try_from(hex::decode(
                "1d1418a48827d15640185b4ad5abd61bb686e7ecb4c3b369a4c116bf4c593bb7",
            )?)
            .map_err(|_| "genesis hash is not 32 bytes")?,
            salts: std::cell::RefCell::new(
                [
                    fixture("carrier chunk 0 salt"),
                    fixture("carrier chunk 1 salt"),
                    fixture("carrier first blob salt"),
                ]
                .into(),
            ),
        };
        let refs: Vec<&[u8]> = head.iter().map(Vec::as_slice).collect();
        let PostedRecord::Chunked { first_blob, chunks } =
            post(CarrierKind::FoundingEvidence, &record, &refs, &seal)?
        else {
            return Err("Vector 120's record was posted whole".into());
        };
        assert_eq!(first_blob.len(), 2967);
        assert_eq!(
            sha256_hex(&first_blob),
            "9c742c5381b800b28a66e8be3e69d69e7f82308af2d1e4de1a43715b303834a9"
        );
        let expected_chunks = [
            (
                "5359bc036d029d4059c60977c086b6c123ff14504185c4e60be74b7d80882210",
                261_168,
                "0179216499a86dd42b24d59a6ae66997bffcf0255bfad858cc9e77759edcd266",
            ),
            (
                "0fcaa762cdc4f8f03a7a622fadcffcc41b6ba825c17f6f5142a145df07430d73",
                49,
                "3631871cf3a5a849a8b3e123880a79c0ff15fb8b2a70967e3129fc9182e8b537",
            ),
        ];
        assert_eq!(chunks.len(), expected_chunks.len());
        for (chunk, (route, len, hash)) in chunks.iter().zip(expected_chunks) {
            assert_eq!(hex::encode(chunk.route), route);
            assert_eq!(
                (chunk.blob.len(), sha256_hex(&chunk.blob)),
                (len, hash.to_owned())
            );
        }

        let opened = seal.open(&first_blob)?;
        assert_eq!(opened.len(), 2919);
        assert_eq!(
            sha256_hex(&opened),
            "69f748597808f78c2509ba9c9ef882b15af51546dadee561581287a6543f974c"
        );
        let ReadPost::First(first) = read_post(CarrierKind::FoundingEvidence, &opened)? else {
            return Err("Vector 120's first blob read as a single blob".into());
        };
        assert_eq!(
            hex::encode(first.manifest.encode()?),
            "000000000003fc01000000020179216499a86dd42b24d59a6ae66997bffcf0255bfad858cc9e77759edcd266\
             3631871cf3a5a849a8b3e123880a79c0ff15fb8b2a70967e3129fc9182e8b537"
        );
        assert_eq!(
            hex::encode(first.manifest_hash),
            "e575f0900a68a0271d246d7dc2a558fad3beb7077481ef5f8bb832c4119a1079"
        );
        assert_eq!(first.head_fields(), head.as_slice());
        let check = RecordingCheck::new(CarrierKind::FoundingEvidence, true);
        let mut authorized = first.authorize(&check, None)?;
        for (index, chunk) in (0u32..).zip(&chunks) {
            authorized.accept_chunk(index, &chunk.blob, &seal)?;
        }
        assert_eq!(authorized.finish()?, record);
        Ok(())
    }

    #[test]
    fn read_post_rejects_an_unknown_form() {
        assert_eq!(
            read_post(CarrierKind::FoundingEvidence, &[0x02, 0x00]),
            Err(CarrierError::UnknownForm(0x02))
        );
        assert_eq!(
            read_post(CarrierKind::FoundingEvidence, &[]),
            Err(CarrierError::Empty)
        );
    }

    #[test]
    fn read_post_rejects_a_single_blob_over_max_record_chunk_bytes() {
        let mut blob = vec![0x62; MAX_RECORD_CHUNK_BYTES + 2];
        blob[0] = 0x00;
        assert_eq!(
            read_post(CarrierKind::FoundingEvidence, &blob),
            Err(CarrierError::SingleTooLarge(261_121))
        );
        blob.pop();
        assert!(matches!(
            read_post(CarrierKind::FoundingEvidence, &blob),
            Ok(ReadPost::Single(record)) if record.len() == 261_120
        ));
    }

    /// A seal that refuses to seal or open anything.
    struct RefusingSeal;

    impl RecordSeal for RefusingSeal {
        fn seal(&self, _plaintext: &[u8]) -> Result<Vec<u8>, RecordSealError> {
            Err(RecordSealError::Seal)
        }

        fn open(&self, _sealed: &[u8]) -> Result<Vec<u8>, RecordSealError> {
            Err(RecordSealError::Open)
        }
    }

    #[test]
    fn post_reports_a_seal_that_refuses() {
        assert_eq!(
            post(CarrierKind::FoundingEvidence, b"record", &[], &RefusingSeal).map(|_| ()),
            Err(CarrierError::Seal(RecordSealError::Seal))
        );
    }

    #[test]
    fn accept_chunk_refuses_a_matching_blob_that_does_not_open() -> TestResult {
        let full = vec![0x73; MAX_RECORD_CHUNK_BYTES];
        let mut head = head_over(&full, b"l")?;
        assert_eq!(
            head.accept_chunk(0, &full, &RefusingSeal),
            Err(CarrierError::ChunkOpen(0))
        );
        assert_eq!(
            head.accept_chunk(0, &full, &PlainSeal::default())?,
            ChunkProgress { held: 1, total: 2 }
        );
        Ok(())
    }

    #[test]
    fn finish_refuses_a_record_that_does_not_decode() -> TestResult {
        let seal = PlainSeal::default();
        let full = vec![0x62; MAX_RECORD_CHUNK_BYTES];
        let mut head = head_over(&full, b"b")?;
        head.accept_chunk(0, &full, &seal)?;
        head.accept_chunk(1, b"b", &seal)?;
        assert_eq!(
            head.finish(),
            Err(CarrierError::RecordFields(EvidenceError::UnknownTag(0x62)))
        );
        Ok(())
    }
}
