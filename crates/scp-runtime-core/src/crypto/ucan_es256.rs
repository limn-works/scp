//! The ES256 UCAN signer (`09-security-model.md` §9.5, "UCAN signing";
//! SCP-407 criterion 6).
//!
//! The issuer signs the JWS signing input under its P-256 `#active` key
//! through the command's [`CommandSigner`]. A verifier checks the token with
//! `scp_protocol::crypto::ucan::es256::verify_signature_es256`.

use scp_clock::Clock;
use scp_protocol::context::ContextError;
use scp_protocol::crypto::ucan::UcanToken;
use scp_protocol::crypto::ucan::es256::es256_signing_digest;
use scp_runtime_types::crypto::ucan::mint::{MintParams, unsigned_ucan_es256};

use crate::context::actor::signer::CommandSigner;

/// Mints the UCAN `params` describe with the ES256 header and signs it
/// under the issuer's P-256 `#active` key. `params.issuer_key` is not read.
///
/// # Errors
///
/// [`ContextError::CryptoFailed`] when `params` fail the mint checks of
/// `mint_ucan` or name a signing key other than `#active`, or when the
/// signer is not P-256; [`ContextError::ClassArm`] when the signing input
/// is not an ES256 one; [`ContextError::Custody`] when custody refuses or
/// does not answer within the budget.
pub async fn mint_ucan_es256(
    params: &MintParams<'_>,
    signer: &CommandSigner,
    clock: &dyn Clock,
) -> Result<UcanToken, ContextError> {
    let unsigned = unsigned_ucan_es256(params, clock)
        .map_err(|e| ContextError::CryptoFailed(e.to_string()))?;
    let digest = es256_signing_digest(unsigned.header(), unsigned.payload())?;
    let signature = signer.sign_bounded_p256(&digest).await?;
    Ok(unsigned.signed(&signature))
}

#[cfg(test)]
mod tests;
