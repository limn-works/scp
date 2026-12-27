//! The inner envelope under the tree-key arm (`09-security-model.md` §9.7.1,
//! "Sent directly": `"SCP-INNER-ENVELOPE-V1:"`; §9.8.1, inner check 1).
//!
//! The P-256 digest a sender signs, and the verifier that reads the leaf map
//! entry of the MLS sender leaf in place of a resolved key. The verifier
//! takes the map and the envelope, and nothing else: it resolves no fragment
//! and reads no key-event log (`context/tree_key/tests/structural.rs` pins
//! it).

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, verify_in_group};
use crate::crypto::canonical::PreimageDigest;
use crate::envelope::EnvelopeError;
use crate::envelope::inner::{
    InnerEnvelope, InnerEnvelopeParams, check_inner_version, compute_canonical_hash,
    compute_provenance_hash,
};

/// The §13.2.1 canonical hash of an inner envelope with `params`, whose
/// payload hashes to `payload_hash` and whose provenance hashes to
/// `provenance_hash`: the digest a P-256 sender signs (§9.5.1).
///
/// # Errors
///
/// [`EnvelopeError::SerializationFailed`] when a field exceeds the canonical
/// hash's length-prefix ceiling.
pub fn inner_envelope_digest(
    params: &InnerEnvelopeParams<'_>,
    payload_hash: &[u8; 32],
    provenance_hash: &[u8; 32],
) -> Result<PreimageDigest, EnvelopeError> {
    compute_canonical_hash(params, payload_hash, provenance_hash)
        .map(PreimageDigest::from_canonical_hash)
}

/// Verifies an inner envelope's signature under the tree-key arm (§9.7.1).
///
/// `at` names the epoch whose secrets decrypted the carrying MLS message and
/// the MLS sender's leaf; `context_id` is the receiver's context, whose
/// identifier the canonical hash is recomputed over. The signer is
/// `inner.sender_did` under `inner.signing_key_id`. Every field the envelope
/// carries equals the value the signature covers: the carried `context_id`
/// and `provenance_hash` are compared with the receiver's context and the
/// recomputed hash.
///
/// # Errors
///
/// In order:
/// - [`TreeKeyError::VersionIncompatible`] when `inner.version` has another
///   major version, the gate the class-arm verifier runs (§13.5);
/// - [`TreeKeyError::EpochMismatch`] when `inner.epoch` is not `at.epoch`:
///   "A verifier MUST reject an envelope whose `epoch` field differs from
///   the MLS epoch that decrypted it" (§9.8.1, inner check 1);
/// - [`TreeKeyError::ContextMismatch`] when `inner.context_id` is not
///   `context_id`;
/// - [`TreeKeyError::PreimageUnencodable`] when the provenance does not
///   serialize or a field exceeds the length-prefix ceiling;
/// - [`TreeKeyError::ProvenanceHashMismatch`] when `inner.provenance_hash`
///   is not the hash of `inner.provenance`;
/// - every error of [`verify_in_group`].
pub fn verify_inner_envelope_in_group(
    inner: &InnerEnvelope,
    maps: &LeafMaps,
    at: HeldRef,
    context_id: &str,
) -> Result<(), TreeKeyError> {
    check_inner_version(inner.version).map_err(|_| TreeKeyError::VersionIncompatible {
        version: inner.version,
    })?;
    if inner.epoch != at.epoch {
        return Err(TreeKeyError::EpochMismatch {
            envelope_epoch: inner.epoch,
            epoch: at.epoch,
        });
    }
    if inner.context_id != context_id {
        return Err(TreeKeyError::ContextMismatch);
    }
    let provenance_hash = compute_provenance_hash(inner.provenance.as_ref())
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    if inner.provenance_hash != provenance_hash {
        return Err(TreeKeyError::ProvenanceHashMismatch);
    }
    let params = InnerEnvelopeParams {
        version: inner.version,
        context_id,
        sender_did: &inner.sender_did,
        epoch: inner.epoch,
        generation: inner.generation,
        sequence: inner.sequence,
        timestamp: inner.timestamp,
        message_type: inner.message_type,
        payload: &[],
        provenance: inner.provenance.clone(),
        signing_key_id: inner.signing_key_id,
    };
    let digest = inner_envelope_digest(&params, &inner.payload_hash, &provenance_hash)
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_in_group(
        maps,
        at,
        &inner.sender_did,
        inner.signing_key_id,
        digest.as_bytes(),
        &inner.signature,
    )
}

#[cfg(test)]
mod tests;
