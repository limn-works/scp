//! The inner envelope under the tree-key arm (`09-security-model.md` §9.7.1,
//! "Sent directly": `"SCP-INNER-ENVELOPE-V1:"`; §9.8.1, inner check 1).
//!
//! [`CompositeInnerEnvelope`] is the composite form of the inner envelope,
//! beside the production Ed25519 [`InnerEnvelope`](super::InnerEnvelope),
//! which no production path replaces with it until SCP-406. Its sender signs
//! the whole §9.5.2 preimage (§9.5), and the verifier reads the leaf map
//! entry of the MLS sender leaf in place of a resolved key. The verifier
//! takes the map and the envelope, and nothing else: it resolves no fragment
//! and reads no key-event log (`context/tree_key/tests/structural.rs` pins
//! it).

use std::collections::HashMap;

use scp_crypto::signature_field::ScpSignature;
use scp_did::SigningKeyId;
use serde::{Deserialize, Serialize};

use crate::context::tree_key::{HeldRef, LeafMaps, TreeKeyError, verify_in_group};
use crate::envelope::inner::{
    InnerEnvelopeParams, MessageType, Provenance, check_inner_version, compute_provenance_hash,
    inner_envelope_preimage,
};

/// The inner envelope with the sender's composite signature (§13.2.1,
/// §9.5.2 `InnerEnvelope`).
///
/// It has the fields of the production
/// [`InnerEnvelope`](super::InnerEnvelope), with an
/// `id-MLDSA87-ECDSA-P384-SHA512` signature over the whole
/// `"SCP-INNER-ENVELOPE-V1:"` preimage of [`inner_envelope_preimage`] in
/// place of the Ed25519 signature over its SHA-256.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeInnerEnvelope {
    /// Protocol version (§13.2.1), part of the signed preimage.
    pub version: u16,
    /// The SCP context identifier, bounded to 1 KiB on deserialization.
    #[serde(with = "crate::serde_util::serde_bounded_string")]
    pub context_id: String,
    /// The sender's full DID, bounded to 1 KiB on deserialization.
    #[serde(with = "crate::serde_util::serde_bounded_string")]
    pub sender_did: String,
    /// MLS epoch number.
    pub epoch: u64,
    /// MLS generation number.
    pub generation: u64,
    /// SCP per-sender monotonic sequence number.
    pub sequence: u64,
    /// Creation timestamp (Unix milliseconds).
    pub timestamp: u64,
    /// The type of message, part of the signed preimage.
    pub message_type: MessageType,
    /// SHA-256 hash of the original plaintext payload (before padding).
    #[serde(with = "crate::serde_util::serde_hash_32")]
    pub payload_hash: [u8; 32],
    /// The message payload (after bucket padding), bounded to 512 KiB on
    /// deserialization.
    #[serde(with = "crate::serde_util::serde_bounded_bytes")]
    pub payload: Vec<u8>,
    /// Optional provenance metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    /// SHA-256 hash of the serialized provenance (or SHA-256(0x00) if absent).
    #[serde(with = "crate::serde_util::serde_hash_32")]
    pub provenance_hash: [u8; 32],
    /// The verification method (`#active` or `#agent`) that signed.
    pub signing_key_id: SigningKeyId,
    /// The sender's composite signature over the whole preimage (§9.5: no
    /// SHA-256 step).
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
    /// Forward-compatibility extensions (§13.5.1), outside the signed
    /// preimage: no security decision reads them.
    #[serde(flatten)]
    pub extensions: HashMap<String, rmpv::Value>,
}

/// Verifies an inner envelope's signature under the tree-key arm (§9.7.1).
///
/// `at` names the epoch whose secrets decrypted the carrying MLS message and
/// the MLS sender's leaf; `context_id` is the receiver's context, whose
/// identifier the preimage is recomputed over. The signer is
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
    inner: &CompositeInnerEnvelope,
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
    let preimage = inner_envelope_preimage(&params, &inner.payload_hash, &provenance_hash)
        .map_err(|_| TreeKeyError::PreimageUnencodable)?;
    verify_in_group(
        maps,
        at,
        &inner.sender_did,
        inner.signing_key_id,
        &preimage,
        &inner.signature,
    )
}

#[cfg(test)]
mod tests;
