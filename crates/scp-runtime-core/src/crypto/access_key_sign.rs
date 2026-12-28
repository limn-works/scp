//! The composite signer of an access-key request,
//! `"SCP-ACCESS-KEY-REQUEST-V1:"` (`09-security-model.md` §9.5, §9.17.1;
//! PQ-014).
//!
//! The requester signs the request's whole preimage under its `#active` key
//! and `SCP-ACTIVE-SIGNATURE-V1` through the command's [`CompositeCommandSigner`]. The
//! preimage is [`UnsignedCompositeAccessKeyRequest::preimage`]'s, the one a
//! key holder rebuilds in `verify_composite_access_key_request`. It has no
//! production caller: the production request is the Ed25519
//! `AccessKeyRequest` until SCP-406 moves its call sites.

use scp_protocol::context::ContextError;
use scp_runtime_types::crypto::access_keys::wire_composite::{
    CompositeAccessKeyRequest, UnsignedCompositeAccessKeyRequest,
};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs `unsigned` under the requester's composite `#active` key and
/// returns the request carrying the 4,732-byte signature field.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when the preimage cannot be built or the
/// signer fails; [`ContextError::Custody`] when custody refuses or does not
/// answer within the budget.
pub async fn sign_access_key_request(
    unsigned: UnsignedCompositeAccessKeyRequest,
    signer: &CompositeCommandSigner,
) -> Result<CompositeAccessKeyRequest, ContextError> {
    let preimage = unsigned
        .preimage()
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(&preimage).await?;
    Ok(unsigned.signed(signature))
}

#[cfg(test)]
mod tests;
