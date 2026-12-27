//! The P-256 signer of an access-key request, `"SCP-ACCESS-KEY-REQUEST-V1:"`
//! (`09-security-model.md` §9.17.1; SCP-407 criterion 6).
//!
//! The requester signs the request's digest under its `#active` key through
//! the command's [`CommandSigner`]. A responder checks it with
//! `scp_runtime_types::crypto::access_keys::wire_p256::verify_access_key_request_p256`.

use scp_protocol::context::ContextError;
use scp_runtime_types::crypto::access_keys::wire::AccessKeyRequest;
use scp_runtime_types::crypto::access_keys::wire_p256::access_key_request_digest;

use crate::context::actor::signer::CommandSigner;

/// Signs `unsigned`, whose `signature` the signature replaces, under the
/// requester's P-256 `#active` key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer is not P-256; [`ContextError::Custody`] when custody refuses or
/// does not answer within the budget.
pub async fn sign_access_key_request_p256(
    mut unsigned: AccessKeyRequest,
    signer: &CommandSigner,
) -> Result<AccessKeyRequest, ContextError> {
    let digest = access_key_request_digest(&unsigned)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    unsigned.signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(unsigned)
}

#[cfg(test)]
mod tests;
