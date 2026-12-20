//! The carrier for records larger than one node blob.
//!
//! Source: `05-contexts.md` §5.16.7, "Records larger than one blob". A
//! publisher posts a record `R` as `0x00 ‖ R` when that form, sealed, fits one
//! blob. Otherwise it splits `R` into `k = ⌈len(R) / MAX_RECORD_CHUNK_BYTES⌉`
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
//! "Fits one blob" is `len(0x00 ‖ R) ≤ MAX_RECORD_CHUNK_BYTES`:
//! `09-security-model.md` §9.18.11 defines that constant as the room for a
//! first blob before its seal, `Max blob size` less the seal and the padding
//! suffix.

use sha2::{Digest, Sha256};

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
    /// A single-blob post is longer than one blob's room.
    #[error("single-blob record of {0} bytes exceeds one blob's room")]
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
    /// `k` is below 2: a record of one chunk travels in one blob.
    #[error("manifest names {0} chunks, fewer than 2")]
    TooFewChunks(u32),
    /// The record's seal failed.
    #[error("record seal: {0}")]
    Seal(#[from] RecordSealError),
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
/// The record goes in one blob when `0x00 ‖ R` fits one blob's room, and
/// otherwise as a first blob and chunks. `head_fields` are `A`'s fields,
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
    if record.len() < MAX_RECORD_CHUNK_BYTES {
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
    let record_len = u64::try_from(record.len()).map_err(|_| CarrierError::FieldTooLong)?;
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
            if opened.len() > MAX_RECORD_CHUNK_BYTES {
                return Err(CarrierError::SingleTooLarge(opened.len()));
            }
            Ok(ReadPost::Single(opened[1..].to_vec()))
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
        if k < 2 {
            return Err(CarrierError::TooFewChunks(k));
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
    fn first_blob_rejects_fewer_than_two_chunks() {
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&head_of(5), 261_120, 1, 1)
            ),
            Err(CarrierError::TooFewChunks(1))
        );
        assert_eq!(
            FirstBlob::parse(
                CarrierKind::FoundingEvidence,
                &first_blob_bytes(&head_of(5), 0, 0, 0)
            ),
            Err(CarrierError::TooFewChunks(0))
        );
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
        let mut blob = vec![0x62; MAX_RECORD_CHUNK_BYTES + 1];
        blob[0] = 0x00;
        assert_eq!(
            read_post(CarrierKind::FoundingEvidence, &blob),
            Err(CarrierError::SingleTooLarge(261_121))
        );
        blob.pop();
        assert!(matches!(
            read_post(CarrierKind::FoundingEvidence, &blob),
            Ok(ReadPost::Single(record)) if record.len() == 261_119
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
}
