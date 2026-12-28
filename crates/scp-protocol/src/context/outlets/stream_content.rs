//! The outlet stream's chunk, credit and cancel under the composite
//! signature.
//!
//! The content arm judges them (`09-security-model.md` §9.7.1, "Content
//! outside the group"; `05-contexts.md` §5.4.5; SCP-407 criterion 5).
//!
//! The production stream structures, [`OutletStreamChunk`],
//! [`OutletStreamCredit`] and [`OutletStreamCancel`], carry a 64-byte
//! Ed25519 `sig` over the SHA-256 of each §5.4.5 preimage. This module holds
//! their composite forms, [`CompositeOutletStreamChunk`],
//! [`CompositeOutletStreamCredit`] and [`CompositeOutletStreamCancel`], each
//! with a 4,732-byte composite `sig` over the whole preimage under
//! `SCP-ACTIVE-SIGNATURE-V1` (§9.5, no SHA-256 step of its own), and each
//! verifier judges the signature under [`ContentKeyState::verify`]. No
//! production path builds or reads a composite form.
//!
//! Two epochs enter and they are distinct inputs. The stream epoch, the MLS
//! epoch pinned when the stream opened, is part of the stream's identity
//! ([`StreamBinding::stream_epoch`]); a credit grant's preimage binds it.
//! [`ContentKeyState::reached_epoch`] is only the epoch whose secrets
//! decrypted the message carrying the signature, and the content arm judges
//! a retired key's boundary against it. A stream opened before a retired
//! key's boundary therefore gains no signature under that key from a
//! message reached at or after the boundary.
//!
//! [`OutletStreamChunk`]: crate::context::outlets::stream::OutletStreamChunk
//! [`OutletStreamCredit`]: crate::context::outlets::stream::OutletStreamCredit
//! [`OutletStreamCancel`]: crate::context::outlets::stream::OutletStreamCancel

use scp_crypto::signature_field::ScpSignature;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::context::outlets::stream::{
    ChunkPayload, RequestId, SCP_OUTLET_CANCEL_V1, SCP_OUTLET_CHUNK_SIG_V1, SCP_OUTLET_CREDIT_V1,
};
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::{ClassArmError, ContentKeyState, ContentVerdict};
use crate::crypto::signature_serde;
use crate::serde_util::serde_id_16;

/// The stream identity every signature of one stream binds, pinned at open.
#[derive(Debug, Clone, Copy)]
pub struct StreamBinding<'a> {
    /// The hosting context's ID.
    pub context_id: &'a str,
    /// The outlet's ID.
    pub outlet_id: &'a str,
    /// The stream's `caveats_binding`.
    pub caveats_binding: &'a [u8; 32],
    /// The stream's MLS epoch, pinned at open: the `stream_epoch` a credit
    /// grant's preimage binds. Never the epoch a message reached the party
    /// under.
    pub stream_epoch: u64,
}

/// One chunk of an outlet stream under the operator's `#active` composite
/// key.
///
/// It has the fields of
/// [`OutletStreamChunk`](crate::context::outlets::stream::OutletStreamChunk)
/// with a composite `sig` over [`chunk_preimage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeOutletStreamChunk {
    /// Stream identifier.
    #[serde(with = "serde_id_16")]
    pub request_id: RequestId,
    /// Strictly monotonic per-stream sequence number, starting at `0`.
    pub sequence: u64,
    /// Payload variant (Data / Progress / End / Error).
    pub payload: ChunkPayload,
    /// The operator's composite signature over [`chunk_preimage`], judged
    /// by [`verify_chunk_content`].
    #[serde(with = "signature_serde::bytes")]
    pub sig: ScpSignature,
}

/// A credit grant under the invoker's `#active` composite key: the fields
/// of [`OutletStreamCredit`](crate::context::outlets::stream::OutletStreamCredit)
/// with a composite `sig` over [`credit_preimage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeOutletStreamCredit {
    /// Stream identifier.
    #[serde(with = "serde_id_16")]
    pub request_id: RequestId,
    /// Additional chunks the executor may send.
    pub grant: u32,
    /// Per-stream monotonic grant counter, starting at `0`.
    pub monotonic_seq: u64,
    /// The invoker's composite signature over [`credit_preimage`], judged
    /// by [`verify_credit_content`].
    #[serde(with = "signature_serde::bytes")]
    pub sig: ScpSignature,
}

/// A streaming cancel under the invoker's `#active` composite key.
///
/// It has the fields of
/// [`OutletStreamCancel`](crate::context::outlets::stream::OutletStreamCancel)
/// with a composite `sig` over [`cancel_preimage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeOutletStreamCancel {
    /// Stream identifier.
    #[serde(with = "serde_id_16")]
    pub request_id: RequestId,
    /// Receiver-side next-to-emit cursor when the cancel was built.
    pub next_seq: u64,
    /// The invoker's composite signature over [`cancel_preimage`], judged
    /// by [`verify_cancel_content`].
    #[serde(with = "signature_serde::bytes")]
    pub sig: ScpSignature,
}

/// Appends `bytes` under a 4-byte big-endian length prefix (§5.4.5).
fn push_with_len_prefix(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), ClassArmError> {
    let len = u32::try_from(bytes.len()).map_err(|_| ClassArmError::PreimageUnencodable)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// The separator and the two length-prefixed identifiers every §5.4.5
/// stream preimage opens with.
fn preimage_head(separator: &[u8], binding: &StreamBinding<'_>) -> Result<Vec<u8>, ClassArmError> {
    let mut out = separator.to_vec();
    push_with_len_prefix(&mut out, binding.context_id.as_bytes())?;
    push_with_len_prefix(&mut out, binding.outlet_id.as_bytes())?;
    Ok(out)
}

/// The `"SCP-OUTLET-CHUNK-SIG-V1:"` preimage of `chunk` on the stream
/// `binding` names.
///
/// The operator's `#active` key signs it whole (§9.5). Its SHA-256 is the digest
/// [`compute_chunk_sig_preimage`](crate::context::outlets::stream::compute_chunk_sig_preimage) returns.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] when the chunk payload is not
/// I-JSON or an identifier exceeds its length prefix.
pub fn chunk_preimage(
    chunk: &CompositeOutletStreamChunk,
    binding: &StreamBinding<'_>,
) -> Result<SignedPreimage, ClassArmError> {
    let payload_jcs = crate::jcs::to_vec(&chunk.payload, crate::jcs::IntegerBound::Exact)
        .map_err(|_| ClassArmError::PreimageUnencodable)?;
    let mut out = preimage_head(SCP_OUTLET_CHUNK_SIG_V1, binding)?;
    out.extend_from_slice(&chunk.request_id);
    out.extend_from_slice(&chunk.sequence.to_be_bytes());
    out.extend_from_slice(binding.caveats_binding);
    out.extend_from_slice(&Sha256::digest(&payload_jcs));
    Ok(SignedPreimage::from_preimage_bytes(out))
}

/// The `"SCP-OUTLET-CREDIT-V1:"` preimage of `credit` on the stream
/// `binding` names.
///
/// It is pinned at `binding.stream_epoch`. Its SHA-256 is the digest
/// [`compute_credit_sig_preimage`](crate::context::outlets::stream::compute_credit_sig_preimage) returns.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] when an identifier exceeds its
/// length prefix.
pub fn credit_preimage(
    credit: &CompositeOutletStreamCredit,
    binding: &StreamBinding<'_>,
) -> Result<SignedPreimage, ClassArmError> {
    let mut out = preimage_head(SCP_OUTLET_CREDIT_V1, binding)?;
    out.extend_from_slice(&credit.request_id);
    out.extend_from_slice(&credit.grant.to_be_bytes());
    out.extend_from_slice(&credit.monotonic_seq.to_be_bytes());
    out.extend_from_slice(&binding.stream_epoch.to_be_bytes());
    out.extend_from_slice(binding.caveats_binding);
    Ok(SignedPreimage::from_preimage_bytes(out))
}

/// The `"SCP-OUTLET-CANCEL-V1:"` preimage of `cancel` on the stream
/// `binding` names.
///
/// Its SHA-256 is the digest
/// [`compute_cancel_sig_preimage`](crate::context::outlets::stream::compute_cancel_sig_preimage) returns.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] when an identifier exceeds its
/// length prefix.
pub fn cancel_preimage(
    cancel: &CompositeOutletStreamCancel,
    binding: &StreamBinding<'_>,
) -> Result<SignedPreimage, ClassArmError> {
    let mut out = preimage_head(SCP_OUTLET_CANCEL_V1, binding)?;
    out.extend_from_slice(&cancel.request_id);
    out.extend_from_slice(&cancel.next_seq.to_be_bytes());
    out.extend_from_slice(binding.caveats_binding);
    Ok(SignedPreimage::from_preimage_bytes(out))
}

/// Judges `chunk`'s signature under the operator's key state.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] for a payload that is not I-JSON,
/// and the [`ContentKeyState::verify`] errors.
pub fn verify_chunk_content(
    chunk: &CompositeOutletStreamChunk,
    binding: &StreamBinding<'_>,
    operator: &ContentKeyState<'_>,
) -> Result<ContentVerdict, ClassArmError> {
    operator.verify(&chunk_preimage(chunk, binding)?, &chunk.sig)
}

/// Judges `credit`'s signature under the invoker's key state; the preimage
/// binds `binding.stream_epoch`, and `invoker.reached_epoch` is read only
/// against a retired key's boundary.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`], and the
/// [`ContentKeyState::verify`] errors.
pub fn verify_credit_content(
    credit: &CompositeOutletStreamCredit,
    binding: &StreamBinding<'_>,
    invoker: &ContentKeyState<'_>,
) -> Result<ContentVerdict, ClassArmError> {
    invoker.verify(&credit_preimage(credit, binding)?, &credit.sig)
}

/// Judges `cancel`'s signature under the invoker's key state.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`], and the
/// [`ContentKeyState::verify`] errors.
pub fn verify_cancel_content(
    cancel: &CompositeOutletStreamCancel,
    binding: &StreamBinding<'_>,
    invoker: &ContentKeyState<'_>,
) -> Result<ContentVerdict, ClassArmError> {
    invoker.verify(&cancel_preimage(cancel, binding)?, &cancel.sig)
}

#[cfg(test)]
mod tests;
