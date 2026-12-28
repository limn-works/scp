//! A Commit's `side` and the re-seat request a kind-0x04 submission carries.
//!
//! Sources: `05-contexts.md` §5.16.5 "Submission" and §5.12.3.4.
//!
//! ```text
//! side            = BE32(len(welcome)) ‖ welcome
//!                   ‖ BE32(len(reseat_request)) ‖ reseat_request
//!                   ‖ BE32(len(rejoin_proofs)) ‖ rejoin_proofs
//!                   ‖ BE32(len(signatures)) ‖ signatures
//! rejoin_proofs   = empty | BE32(n) ‖ n × (BE32(len(proof)) ‖ proof), n ≥ 1
//! proof           = BE64(leaf_index) ‖ BE64(tree_size) ‖ BE8(m) ‖ m × hash (32)
//! reseat_request  = identifier (32) ‖ BE32(lost_leaf_index) ‖ BE64(anchor_seq)
//!                   ‖ anchor_digest (32) ‖ BE64(request_seq)
//!                   ‖ BE32(len(key_package)) ‖ key_package ‖ signature (64)
//! ```
//!
//! Every length is compared with the bytes left before the read, so a
//! length prefix never allocates beyond the input. These readers check form
//! only: verifying a proof against `predecessor_root` and the `welcome`
//! rules read state.
//!
//! `signatures` is the encrypted field of
//! `07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures beside
//! the block". The reader refuses one longer than
//! [`MAX_SIGNATURES_FIELD_BYTES`] from its length prefix, before it reads the
//! field, and keeps the rest as ciphertext: it needs the block's key, so
//! `scp_mls::governance_signatures::open_signatures` opens it against the
//! digests the Commit's block names.

use scp_did::Identifier;

use super::read_var;
use crate::bytes::{Reader, put_var};
use crate::context::governance::wire::MAX_SIGNATURES_FIELD_BYTES;
use crate::context::inclusion_path::{InclusionPath, InclusionPathError};

/// A field of a Commit's `side` or of a re-seat request, named in a
/// [`SideError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SideField {
    /// The whole `side`.
    Side,
    /// `BE32(len(welcome))`.
    WelcomeLength,
    /// `welcome`.
    Welcome,
    /// `BE32(len(reseat_request))`.
    ReseatRequestLength,
    /// `reseat_request`.
    ReseatRequest,
    /// `BE32(len(rejoin_proofs))`.
    RejoinProofsLength,
    /// `rejoin_proofs`.
    RejoinProofs,
    /// `BE32(n)` of `rejoin_proofs`.
    ProofCount,
    /// `BE32(len(proof))`.
    ProofLength,
    /// A `proof`.
    Proof,
    /// A proof's audit path, `m × hash`.
    ProofPath,
    /// `BE32(len(signatures))`.
    SignaturesLength,
    /// `signatures`.
    Signatures,
    /// A re-seat request's `identifier`.
    Identifier,
    /// `BE32(lost_leaf_index)`.
    LostLeafIndex,
    /// `BE64(anchor_seq)`.
    AnchorSeq,
    /// `anchor_digest`.
    AnchorDigest,
    /// `BE64(request_seq)`.
    RequestSeq,
    /// `BE32(len(key_package))`.
    KeyPackageLength,
    /// `key_package`.
    KeyPackage,
    /// `signature`.
    Signature,
}

/// Why bytes are not a Commit's `side` or a re-seat request. A running
/// context refuses each with reason 11, as
/// [`super::SubmissionError::MalformedSide`].
///
/// No variant carries bytes from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SideError {
    /// The bytes end before the named field does.
    #[error("side ends inside {0:?}")]
    Truncated(SideField),
    /// Bytes follow the named structure's last field.
    #[error("{count} bytes follow {after:?}")]
    TrailingBytes {
        /// The structure the bytes follow: the `side`, a re-seat request,
        /// `rejoin_proofs` or a proof.
        after: SideField,
        /// How many bytes follow it.
        count: usize,
    },
    /// A non-empty `rejoin_proofs` holds no proof.
    #[error("rejoin_proofs carries a count of 0")]
    ZeroProofCount,
    /// A field is too long for its length prefix.
    #[error("{0:?} is longer than its length prefix holds")]
    FieldTooLong(SideField),
    /// `signatures` is longer than [`MAX_SIGNATURES_FIELD_BYTES`]
    /// (`07-trust-validation-and-capabilities.md` §7.3.1.1, "Signatures
    /// beside the block").
    #[error("signatures is {len} bytes, over the {MAX_SIGNATURES_FIELD_BYTES}-byte bound")]
    SignaturesTooLong {
        /// The field's length, as its prefix or the encoder's input states.
        len: u64,
    },
}

/// A rejoin proof: the [`InclusionPath`] that an Add's joiner is a leaf
/// under `predecessor_root` (§5.12.3), read exactly from its
/// `BE32(len(proof))` frame.
fn decode_rejoin_proof(bytes: &[u8]) -> Result<InclusionPath, SideError> {
    let mut reader = Reader::new(bytes);
    let proof = InclusionPath::read(&mut reader).map_err(|error| match error {
        InclusionPathError::PathTruncated => SideError::Truncated(SideField::ProofPath),
        InclusionPathError::Truncated | InclusionPathError::PathTooLong => {
            SideError::Truncated(SideField::Proof)
        }
    })?;
    if reader.remaining() != 0 {
        return Err(SideError::TrailingBytes {
            after: SideField::Proof,
            count: reader.remaining(),
        });
    }
    Ok(proof)
}

/// A rejoin proof's bytes.
fn encode_rejoin_proof(proof: &InclusionPath) -> Result<Vec<u8>, SideError> {
    proof
        .encode()
        .map_err(|_| SideError::FieldTooLong(SideField::ProofPath))
}

/// A re-seat request (§5.12.3.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReseatRequest {
    /// The identifier of the identity to re-seat.
    pub identifier: Identifier,
    /// The leaf index the identity lost.
    pub lost_leaf_index: u32,
    /// The sequence of the identity's latest `RootRecovery`.
    pub anchor_seq: u64,
    /// The digest of that `RootRecovery`.
    pub anchor_digest: [u8; 32],
    /// The request's number for that `RootRecovery`, from 0.
    pub request_seq: u64,
    /// The TLS-serialized MLS `KeyPackage` the re-seat adds.
    pub key_package: Vec<u8>,
    /// The signature over `reseat_digest` (§5.16.7).
    pub signature: [u8; 64],
}

impl ReseatRequest {
    /// Reads a re-seat request from exactly its bytes.
    ///
    /// # Errors
    ///
    /// [`SideError::Truncated`] naming the field the bytes end inside, and
    /// [`SideError::TrailingBytes`] when bytes follow `signature`.
    pub fn decode(bytes: &[u8]) -> Result<Self, SideError> {
        use SideError::Truncated as Cut;
        use SideField as F;
        let mut reader = Reader::new(bytes);
        let identifier = Identifier::from_bytes(reader.array().ok_or(Cut(F::Identifier))?);
        let lost_leaf_index = reader.be32().ok_or(Cut(F::LostLeafIndex))?;
        let anchor_seq = reader.be64().ok_or(Cut(F::AnchorSeq))?;
        let anchor_digest = reader.array().ok_or(Cut(F::AnchorDigest))?;
        let request_seq = reader.be64().ok_or(Cut(F::RequestSeq))?;
        let key_package = read_var(&mut reader, Cut(F::KeyPackageLength), Cut(F::KeyPackage))?;
        let signature = reader.array().ok_or(Cut(F::Signature))?;
        if reader.remaining() != 0 {
            return Err(SideError::TrailingBytes {
                after: F::ReseatRequest,
                count: reader.remaining(),
            });
        }
        Ok(Self {
            identifier,
            lost_leaf_index,
            anchor_seq,
            anchor_digest,
            request_seq,
            key_package: key_package.to_vec(),
            signature,
        })
    }

    /// The request's bytes.
    ///
    /// # Errors
    ///
    /// [`SideError::FieldTooLong`] when `key_package` is longer than a
    /// `BE32` length holds.
    pub fn encode(&self) -> Result<Vec<u8>, SideError> {
        let mut out = Vec::with_capacity(32 + 4 + 8 + 32 + 8 + 4 + self.key_package.len() + 64);
        out.extend_from_slice(self.identifier.as_bytes());
        out.extend_from_slice(&self.lost_leaf_index.to_be_bytes());
        out.extend_from_slice(&self.anchor_seq.to_be_bytes());
        out.extend_from_slice(&self.anchor_digest);
        out.extend_from_slice(&self.request_seq.to_be_bytes());
        put_var(&mut out, &self.key_package)
            .ok_or(SideError::FieldTooLong(SideField::KeyPackage))?;
        out.extend_from_slice(&self.signature);
        Ok(out)
    }
}

/// A Commit's `side` (kinds 0x01 and 0x10).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CommitSide {
    /// The Commit's RFC 9420 Welcome, empty when it adds no leaf.
    pub welcome: Vec<u8>,
    /// The re-seat request a re-seat Commit carries.
    pub reseat_request: Option<ReseatRequest>,
    /// One proof per Add, in Add order, in a class-2 Commit into a
    /// successor that is not a re-seat; empty otherwise.
    pub rejoin_proofs: Vec<InclusionPath>,
    /// The encrypted vote records and signatures the Commit's block names by
    /// digest, empty when it names none, at most
    /// [`MAX_SIGNATURES_FIELD_BYTES`] bytes. `scp_mls`'s `seal_signatures`
    /// builds it and `open_signatures` reads it.
    pub signatures: Vec<u8>,
}

impl CommitSide {
    /// Reads a Commit's `side`.
    ///
    /// # Errors
    ///
    /// [`SideError::Truncated`] naming the field the bytes end inside,
    /// [`SideError::TrailingBytes`] when bytes follow a structure's last
    /// field, [`SideError::ZeroProofCount`] for a non-empty
    /// `rejoin_proofs` that holds no proof, and
    /// [`SideError::SignaturesTooLong`] when the `signatures` prefix names
    /// more than [`MAX_SIGNATURES_FIELD_BYTES`] bytes, before any of them is
    /// read.
    pub fn decode(bytes: &[u8]) -> Result<Self, SideError> {
        use SideError::Truncated as Cut;
        use SideField as F;
        let mut reader = Reader::new(bytes);
        let welcome = read_var(&mut reader, Cut(F::WelcomeLength), Cut(F::Welcome))?;
        let reseat_request = read_var(
            &mut reader,
            Cut(F::ReseatRequestLength),
            Cut(F::ReseatRequest),
        )?;
        let rejoin_proofs = read_var(
            &mut reader,
            Cut(F::RejoinProofsLength),
            Cut(F::RejoinProofs),
        )?;
        let signatures = read_signatures(&mut reader)?;
        if reader.remaining() != 0 {
            return Err(SideError::TrailingBytes {
                after: F::Side,
                count: reader.remaining(),
            });
        }
        let reseat_request = if reseat_request.is_empty() {
            None
        } else {
            Some(ReseatRequest::decode(reseat_request)?)
        };
        Ok(Self {
            welcome: welcome.to_vec(),
            reseat_request,
            rejoin_proofs: decode_rejoin_proofs(rejoin_proofs)?,
            signatures: signatures.to_vec(),
        })
    }

    /// The `side` bytes.
    ///
    /// # Errors
    ///
    /// [`SideError::FieldTooLong`] when a field is longer than its length
    /// prefix holds, and [`SideError::SignaturesTooLong`] when `signatures`
    /// is longer than [`MAX_SIGNATURES_FIELD_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, SideError> {
        if self.signatures.len() > MAX_SIGNATURES_FIELD_BYTES {
            return Err(SideError::SignaturesTooLong {
                len: u64::try_from(self.signatures.len()).unwrap_or(u64::MAX),
            });
        }
        let reseat_request = match &self.reseat_request {
            Some(request) => request.encode()?,
            None => Vec::new(),
        };
        let mut proofs = Vec::new();
        if !self.rejoin_proofs.is_empty() {
            let n = u32::try_from(self.rejoin_proofs.len())
                .map_err(|_| SideError::FieldTooLong(SideField::RejoinProofs))?;
            proofs.extend_from_slice(&n.to_be_bytes());
            for proof in &self.rejoin_proofs {
                put_var(&mut proofs, &encode_rejoin_proof(proof)?)
                    .ok_or(SideError::FieldTooLong(SideField::Proof))?;
            }
        }
        let mut out = Vec::with_capacity(
            16 + self.welcome.len() + reseat_request.len() + proofs.len() + self.signatures.len(),
        );
        put_var(&mut out, &self.welcome).ok_or(SideError::FieldTooLong(SideField::Welcome))?;
        put_var(&mut out, &reseat_request)
            .ok_or(SideError::FieldTooLong(SideField::ReseatRequest))?;
        put_var(&mut out, &proofs).ok_or(SideError::FieldTooLong(SideField::RejoinProofs))?;
        put_var(&mut out, &self.signatures)
            .ok_or(SideError::FieldTooLong(SideField::Signatures))?;
        Ok(out)
    }
}

/// `BE32(len(signatures)) ‖ signatures`, refusing a length above
/// [`MAX_SIGNATURES_FIELD_BYTES`] before the field's bytes are read.
fn read_signatures<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], SideError> {
    let len = reader
        .be32()
        .ok_or(SideError::Truncated(SideField::SignaturesLength))?;
    let len_usize = usize::try_from(len).map_err(|_| SideError::SignaturesTooLong {
        len: u64::from(len),
    })?;
    if len_usize > MAX_SIGNATURES_FIELD_BYTES {
        return Err(SideError::SignaturesTooLong {
            len: u64::from(len),
        });
    }
    reader
        .take(len_usize)
        .ok_or(SideError::Truncated(SideField::Signatures))
}

/// `rejoin_proofs`: zero bytes, or `BE32(n) ‖ n × (BE32(len) ‖ proof)` with
/// `n` at least 1. The count is not trusted for allocation: each proof needs
/// at least its 4-byte prefix, so the vector grows only with bytes present.
fn decode_rejoin_proofs(bytes: &[u8]) -> Result<Vec<InclusionPath>, SideError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut reader = Reader::new(bytes);
    let n = reader
        .be32()
        .ok_or(SideError::Truncated(SideField::ProofCount))?;
    if n == 0 {
        return Err(SideError::ZeroProofCount);
    }
    let mut proofs = Vec::new();
    for _ in 0..n {
        let proof = read_var(
            &mut reader,
            SideError::Truncated(SideField::ProofLength),
            SideError::Truncated(SideField::Proof),
        )?;
        proofs.push(decode_rejoin_proof(proof)?);
    }
    if reader.remaining() != 0 {
        return Err(SideError::TrailingBytes {
            after: SideField::RejoinProofs,
            count: reader.remaining(),
        });
    }
    Ok(proofs)
}
