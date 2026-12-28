//! The `signatures` field of a Commit's `side`.
//!
//! It holds the vote records and the signature fields the governance leaf
//! block names by digest (`07-trust-validation-and-capabilities.md`
//! §7.3.1.1, "Signatures beside the block"; ADR-073 decision 11).
//!
//! ```text
//! nonce (12) ‖ AES-256-GCM(BE32(n) ‖ n × (BE32(len) ‖ record) ‖ BE32(s) ‖ s × signature (4,732))
//! ```
//!
//! The key is the block's key, `MLS-Exporter("SCP-GOVERNANCE-LEAF-V1",
//! context_id, 32)` of the sending epoch, under a nonce drawn apart from the
//! block's. The additional data is the block's with the magic `b"SCPV"` in
//! place of `b"SCPG"`, so neither ciphertext opens as the other. The field is
//! empty exactly when the block names no digest, and a field above
//! [`MAX_SIGNATURES_FIELD_BYTES`] is refused before it is decrypted.
//!
//! The plaintext codec, and the check of each record and signature against
//! the digest that names it, is
//! `scp_protocol::context::governance::wire::CommitSignatures`.

use openmls_traits::OpenMlsProvider;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::AeadType;
use scp_protocol::context::governance::wire::{
    CommitSignatures, MAX_SIGNATURES_FIELD_BYTES, NamedDigests,
};
use zeroize::Zeroizing;

use crate::error::{GovernanceSignaturesError, MlsError};
use crate::governance_leaf_block::{
    BlockBinding, BlockKey, GOVERNANCE_LEAF_NONCE_LEN, GOVERNANCE_LEAF_TAG_LEN,
    additional_data_with_magic, export_block_key,
};
use crate::group::ScpMlsGroup;

/// The magic of the field's additional data, `b"SCPV"`.
pub(crate) const GOVERNANCE_SIGNATURES_MAGIC: [u8; 4] = *b"SCPV";

/// Seals `signatures` under `key` and `nonce`, bound to `binding`; an empty
/// `signatures` seals as the empty field.
///
/// # Errors
///
/// [`GovernanceSignaturesError::Plaintext`] when the plaintext cannot be
/// encoded, [`GovernanceSignaturesError::TooLarge`] when the field would
/// exceed [`MAX_SIGNATURES_FIELD_BYTES`], and
/// [`GovernanceSignaturesError::Aead`] when the seal fails.
pub(crate) fn encode_signatures(
    crypto: &impl OpenMlsCrypto,
    key: &BlockKey,
    nonce: &[u8; GOVERNANCE_LEAF_NONCE_LEN],
    binding: &BlockBinding<'_>,
    signatures: &CommitSignatures,
) -> Result<Vec<u8>, MlsError> {
    if signatures.is_empty() {
        return Ok(Vec::new());
    }
    let plaintext = Zeroizing::new(
        signatures
            .encode_plaintext()
            .map_err(GovernanceSignaturesError::Plaintext)?,
    );
    let len = GOVERNANCE_LEAF_NONCE_LEN + plaintext.len() + GOVERNANCE_LEAF_TAG_LEN;
    if len > MAX_SIGNATURES_FIELD_BYTES {
        return Err(GovernanceSignaturesError::TooLarge { len }.into());
    }
    let aad = additional_data_with_magic(GOVERNANCE_SIGNATURES_MAGIC, binding)?;
    let ciphertext = crypto
        .aead_encrypt(AeadType::Aes256Gcm, key.as_bytes(), &plaintext, nonce, &aad)
        .map_err(|e| GovernanceSignaturesError::Aead(format!("AES-256-GCM seal: {e:?}")))?;
    let mut field = Vec::with_capacity(GOVERNANCE_LEAF_NONCE_LEN + ciphertext.len());
    field.extend_from_slice(nonce);
    field.extend_from_slice(&ciphertext);
    Ok(field)
}

/// Opens `field` under `key`, bound to `binding`, and decodes it against
/// the digests `named` that the block names.
///
/// The order of the checks is the spec's: an empty field is accepted only
/// when the block names no digest, and a field is refused when the block
/// names none; a field above [`MAX_SIGNATURES_FIELD_BYTES`] is refused before
/// it is decrypted; then the tag, and then the plaintext, each record and
/// signature against its digest.
///
/// # Errors
///
/// [`GovernanceSignaturesError::PresentWithoutDigest`],
/// [`GovernanceSignaturesError::AbsentWithDigest`],
/// [`GovernanceSignaturesError::TooLarge`],
/// [`GovernanceSignaturesError::TooShort`],
/// [`GovernanceSignaturesError::TagMismatch`], and
/// [`GovernanceSignaturesError::Plaintext`] with every
/// `CommitSignatures::decode_plaintext` refusal.
pub(crate) fn decode_signatures(
    crypto: &impl OpenMlsCrypto,
    key: &BlockKey,
    binding: &BlockBinding<'_>,
    field: &[u8],
    named: NamedDigests<'_>,
) -> Result<CommitSignatures, MlsError> {
    match (field.is_empty(), named.is_empty()) {
        (true, true) => {
            return Ok(CommitSignatures {
                votes: Vec::new(),
                signatures: Vec::new(),
            });
        }
        (false, true) => return Err(GovernanceSignaturesError::PresentWithoutDigest.into()),
        (true, false) => {
            return Err(GovernanceSignaturesError::AbsentWithDigest {
                named: named.votes.len() + named.signatures.len(),
            }
            .into());
        }
        (false, false) => {}
    }
    if field.len() > MAX_SIGNATURES_FIELD_BYTES {
        return Err(GovernanceSignaturesError::TooLarge { len: field.len() }.into());
    }
    if field.len() < GOVERNANCE_LEAF_NONCE_LEN + GOVERNANCE_LEAF_TAG_LEN {
        return Err(GovernanceSignaturesError::TooShort { len: field.len() }.into());
    }
    let (nonce, ciphertext) = field.split_at(GOVERNANCE_LEAF_NONCE_LEN);
    let aad = additional_data_with_magic(GOVERNANCE_SIGNATURES_MAGIC, binding)?;
    let plaintext = Zeroizing::new(
        crypto
            .aead_decrypt(AeadType::Aes256Gcm, key.as_bytes(), ciphertext, nonce, &aad)
            .map_err(|_| GovernanceSignaturesError::TagMismatch)?,
    );
    Ok(CommitSignatures::decode_plaintext(&plaintext, named)
        .map_err(GovernanceSignaturesError::Plaintext)?)
}

/// Seals `signatures` as the `signatures` field of the local member's next
/// Commit.
///
/// The key is the block key of the group's current (sending) epoch for
/// `context_id`, the binding the group, that epoch and the member's own
/// leaf, and the nonce a fresh CSPRNG draw.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`]; [`MlsError::GovernanceLeafBlock`] when the
/// block key cannot be exported; [`MlsError::GovernanceSignatures`] with
/// [`GovernanceSignaturesError::Random`] or an [`encode_signatures`] error.
pub fn seal_signatures(
    group: &ScpMlsGroup,
    context_id: &str,
    signatures: &CommitSignatures,
) -> Result<Vec<u8>, MlsError> {
    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let key = export_block_key(g, &group.provider, context_id)?;
    let nonce: [u8; GOVERNANCE_LEAF_NONCE_LEN] = group
        .provider
        .rand()
        .random_array()
        .map_err(|e| GovernanceSignaturesError::Random(e.to_string()))?;
    let binding = BlockBinding {
        group_id: g.group_id().as_slice(),
        epoch: g.epoch().as_u64(),
        sender_leaf_index: g.own_leaf_index().u32(),
    };
    encode_signatures(group.provider.crypto(), &key, &nonce, &binding, signatures)
}

/// Opens `field`, the `signatures` field of a Commit from the member at
/// `sender_leaf_index`, and decodes it against `named`.
///
/// The key is the block key of the group's current epoch, which before the
/// Commit merges is its sending epoch, and `named` holds the digests the
/// Commit's block names.
///
/// # Errors
///
/// [`MlsError::GroupDestroyed`]; [`MlsError::GovernanceLeafBlock`] when the
/// block key cannot be exported; and the [`decode_signatures`] errors.
pub fn open_signatures(
    group: &ScpMlsGroup,
    context_id: &str,
    sender_leaf_index: u32,
    field: &[u8],
    named: NamedDigests<'_>,
) -> Result<CommitSignatures, MlsError> {
    let g = group.group.as_ref().ok_or(MlsError::GroupDestroyed)?;
    let key = export_block_key(g, &group.provider, context_id)?;
    let binding = BlockBinding {
        group_id: g.group_id().as_slice(),
        epoch: g.epoch().as_u64(),
        sender_leaf_index,
    };
    decode_signatures(group.provider.crypto(), &key, &binding, field, named)
}

#[cfg(test)]
mod tests;
