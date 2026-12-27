//! The P-256 signers of the outlet stream's chunk, credit and cancel
//! (`05-contexts.md` §5.4.5; SCP-407 criterion 5).
//!
//! The operator signs a chunk and the invoker a credit grant or a cancel,
//! each under its `#active` key through the command's [`CommandSigner`],
//! over the digest `scp_protocol::context::outlets::stream_content` builds.
//! A receiver judges each with that module's content-arm verifier.

use scp_protocol::context::ContextError;
use scp_protocol::context::outlets::stream::{
    OutletStreamCancel, OutletStreamChunk, OutletStreamCredit,
};
use scp_protocol::context::outlets::stream_content::{
    StreamBinding, cancel_digest, chunk_digest, credit_digest,
};

use crate::context::actor::signer::CommandSigner;

/// Signs `chunk` for the stream `binding` names under the operator's P-256
/// `#active` key and returns it with the signature in `sig`.
///
/// # Errors
///
/// [`ContextError::ClassArm`] when the payload is not I-JSON;
/// [`ContextError::CryptoFailed`] when the signer is not P-256;
/// [`ContextError::Custody`] when custody refuses or does not answer within
/// the budget.
pub async fn sign_chunk_p256(
    mut chunk: OutletStreamChunk,
    binding: &StreamBinding<'_>,
    signer: &CommandSigner,
) -> Result<OutletStreamChunk, ContextError> {
    let digest = chunk_digest(&chunk, binding)?;
    chunk.sig = signer.sign_bounded_p256(&digest).await?;
    Ok(chunk)
}

/// Signs `credit` for the stream `binding` names, pinned at
/// `stream_epoch`, under the invoker's P-256 `#active` key.
///
/// # Errors
///
/// As [`sign_chunk_p256`], without the payload error.
pub async fn sign_credit_p256(
    mut credit: OutletStreamCredit,
    binding: &StreamBinding<'_>,
    stream_epoch: u64,
    signer: &CommandSigner,
) -> Result<OutletStreamCredit, ContextError> {
    credit.sig = signer
        .sign_bounded_p256(&credit_digest(&credit, binding, stream_epoch))
        .await?;
    Ok(credit)
}

/// Signs `cancel` for the stream `binding` names under the invoker's P-256
/// `#active` key.
///
/// # Errors
///
/// As [`sign_credit_p256`].
pub async fn sign_cancel_p256(
    mut cancel: OutletStreamCancel,
    binding: &StreamBinding<'_>,
    signer: &CommandSigner,
) -> Result<OutletStreamCancel, ContextError> {
    cancel.sig = signer
        .sign_bounded_p256(&cancel_digest(&cancel, binding))
        .await?;
    Ok(cancel)
}

#[cfg(test)]
mod tests;
