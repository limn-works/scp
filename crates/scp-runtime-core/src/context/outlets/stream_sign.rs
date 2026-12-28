//! The composite signers of the outlet stream's chunk, credit and cancel
//! (`05-contexts.md` §5.4.5; `09-security-model.md` §9.5).
//!
//! The operator signs a chunk and the invoker a credit grant or a cancel,
//! each with its `#active` composite key through a
//! [`CompositeCommandSigner`], over the whole preimage
//! `scp_protocol::context::outlets::stream_content` builds, under
//! `SCP-ACTIVE-SIGNATURE-V1`. A receiver judges each with that module's
//! content-arm verifier. Each signs the composite form beside the production
//! Ed25519 stream structures, which the operator's `StreamSigner` signs; no
//! production path calls this module.

use scp_protocol::context::ContextError;
use scp_protocol::context::outlets::stream_content::{
    CompositeOutletStreamCancel, CompositeOutletStreamChunk, CompositeOutletStreamCredit,
    StreamBinding, cancel_preimage, chunk_preimage, credit_preimage,
};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs `chunk` for the stream `binding` names under the operator's
/// `#active` key and returns it with the signature in `sig`.
///
/// # Errors
///
/// [`ContextError::ClassArm`] when the payload is not I-JSON;
/// [`ContextError::Custody`] when custody refuses or does not answer within
/// the budget.
pub async fn sign_chunk(
    mut chunk: CompositeOutletStreamChunk,
    binding: &StreamBinding<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeOutletStreamChunk, ContextError> {
    let preimage = chunk_preimage(&chunk, binding)?;
    chunk.sig = signer.sign_bounded(&preimage).await?;
    Ok(chunk)
}

/// Signs `credit` for the stream `binding` names, pinned at
/// `binding.stream_epoch`, under the invoker's `#active` key.
///
/// # Errors
///
/// As [`sign_chunk`].
pub async fn sign_credit(
    mut credit: CompositeOutletStreamCredit,
    binding: &StreamBinding<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeOutletStreamCredit, ContextError> {
    let preimage = credit_preimage(&credit, binding)?;
    credit.sig = signer.sign_bounded(&preimage).await?;
    Ok(credit)
}

/// Signs `cancel` for the stream `binding` names under the invoker's
/// `#active` key.
///
/// # Errors
///
/// As [`sign_chunk`].
pub async fn sign_cancel(
    mut cancel: CompositeOutletStreamCancel,
    binding: &StreamBinding<'_>,
    signer: &CompositeCommandSigner,
) -> Result<CompositeOutletStreamCancel, ContextError> {
    let preimage = cancel_preimage(&cancel, binding)?;
    cancel.sig = signer.sign_bounded(&preimage).await?;
    Ok(cancel)
}

#[cfg(test)]
mod tests;
