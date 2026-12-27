//! The outlet stream's chunk, credit and cancel signatures under the content
//! arm (`09-security-model.md` §9.7.1, "Content outside the group";
//! `05-contexts.md` §5.4.5; SCP-407 criterion 5).
//!
//! The operator's `#active` key signs a chunk; the invoker's `#active` key
//! signs a credit grant and a cancel. Each digest is the existing §5.4.5
//! preimage function of its separator, and each verifier judges the
//! signature under [`ContentKeyState::verify`].
//!
//! Two epochs enter and they are distinct inputs. The stream epoch, the MLS
//! epoch pinned when the stream opened, is part of the stream's identity
//! ([`StreamBinding::stream_epoch`]); a credit grant's preimage binds it.
//! [`ContentKeyState::reached_epoch`] is only the epoch whose secrets
//! decrypted the message carrying the signature, and the content arm judges
//! a retired key's boundary against it. A stream opened before a retired
//! key's boundary therefore gains no signature under that key from a
//! message reached at or after the boundary.

use crate::context::outlets::stream::{
    OutletStreamCancel, OutletStreamChunk, OutletStreamCredit, compute_cancel_sig_preimage,
    compute_chunk_sig_preimage, compute_credit_sig_preimage,
};
use crate::crypto::canonical::PreimageDigest;
use crate::crypto::class_arm::{ClassArmError, ContentKeyState, ContentVerdict};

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

/// The `"SCP-OUTLET-CHUNK-SIG-V1:"` digest of `chunk` on the stream
/// `binding` names.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] when the chunk payload is not
/// I-JSON.
pub fn chunk_digest(
    chunk: &OutletStreamChunk,
    binding: &StreamBinding<'_>,
) -> Result<PreimageDigest, ClassArmError> {
    compute_chunk_sig_preimage(
        binding.context_id,
        binding.outlet_id,
        &chunk.request_id,
        chunk.sequence,
        binding.caveats_binding,
        &chunk.payload,
    )
    .map(PreimageDigest::from_canonical_hash)
    .map_err(|_| ClassArmError::PreimageUnencodable)
}

/// The `"SCP-OUTLET-CREDIT-V1:"` digest of `credit` on the stream `binding`
/// names, pinned at `binding.stream_epoch`.
#[must_use]
pub fn credit_digest(credit: &OutletStreamCredit, binding: &StreamBinding<'_>) -> PreimageDigest {
    PreimageDigest::from_canonical_hash(compute_credit_sig_preimage(
        binding.context_id,
        binding.outlet_id,
        &credit.request_id,
        credit.grant,
        credit.monotonic_seq,
        binding.stream_epoch,
        binding.caveats_binding,
    ))
}

/// The `"SCP-OUTLET-CANCEL-V1:"` digest of `cancel` on the stream `binding`
/// names.
#[must_use]
pub fn cancel_digest(cancel: &OutletStreamCancel, binding: &StreamBinding<'_>) -> PreimageDigest {
    PreimageDigest::from_canonical_hash(compute_cancel_sig_preimage(
        binding.context_id,
        binding.outlet_id,
        &cancel.request_id,
        cancel.next_seq,
        binding.caveats_binding,
    ))
}

/// Judges `chunk`'s signature under the operator's key state.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] for a payload that is not I-JSON,
/// and the [`ContentKeyState::verify`] errors.
pub fn verify_chunk_content(
    chunk: &OutletStreamChunk,
    binding: &StreamBinding<'_>,
    operator: &ContentKeyState<'_>,
) -> Result<ContentVerdict, ClassArmError> {
    operator.verify(&chunk_digest(chunk, binding)?, &chunk.sig)
}

/// Judges `credit`'s signature under the invoker's key state; the preimage
/// binds `binding.stream_epoch`, and `invoker.reached_epoch` is read only
/// against a retired key's boundary.
///
/// # Errors
///
/// The [`ContentKeyState::verify`] errors.
pub fn verify_credit_content(
    credit: &OutletStreamCredit,
    binding: &StreamBinding<'_>,
    invoker: &ContentKeyState<'_>,
) -> Result<ContentVerdict, ClassArmError> {
    invoker.verify(&credit_digest(credit, binding), &credit.sig)
}

/// Judges `cancel`'s signature under the invoker's key state.
///
/// # Errors
///
/// The [`ContentKeyState::verify`] errors.
pub fn verify_cancel_content(
    cancel: &OutletStreamCancel,
    binding: &StreamBinding<'_>,
    invoker: &ContentKeyState<'_>,
) -> Result<ContentVerdict, ClassArmError> {
    invoker.verify(&cancel_digest(cancel, binding), &cancel.sig)
}

#[cfg(test)]
mod tests;
