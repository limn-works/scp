//! The composite UCAN signer (`09-security-model.md` §9.5.2, "UCAN
//! signing"; PQ-014 criterion 2).
//!
//! The issuer signs the whole JWS signing input under its `#active`
//! composite key, with the context string `SCP-ACTIVE-SIGNATURE-V1`, through
//! the command's [`CompositeCommandSigner`]. The token's header names `alg`
//! `SCP-MLDSA87-ES384` and `kid` `"#active"`. A verifier checks the token
//! with `scp_protocol::crypto::ucan::composite::verify_signature_composite`.

use scp_clock::Clock;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::ucan::UcanToken;
use scp_runtime_types::crypto::ucan::mint::{MintParams, unsigned_ucan_composite};

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Mints the UCAN `params` describe and signs it under the issuer's
/// `#active` composite key. `params.issuer_key` is not read: the signer holds
/// the key.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when `params` fail the mint checks of
/// `mint_ucan` or name a signing key other than `#active`, or when the token
/// cannot be assembled; [`ContextError::Custody`] when custody refuses or
/// does not answer within the budget.
pub async fn mint_ucan_composite(
    params: &MintParams<'_>,
    signer: &CompositeCommandSigner,
    clock: &dyn Clock,
) -> Result<UcanToken, ContextError> {
    let unsigned = unsigned_ucan_composite(params, clock)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let signature = signer.sign_bounded(unsigned.signing_input()).await?;
    unsigned
        .signed(&signature)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))
}

#[cfg(test)]
mod tests;
