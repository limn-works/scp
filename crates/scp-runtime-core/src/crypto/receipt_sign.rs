//! The P-256 signer of a payment receipt, `"SCP-RECEIPT-V1:"`
//! (`19-economic-governance.md` §19.15.5; SCP-407 criterion 5).
//!
//! The payer signs the receipt's digest under its `#active` key through the
//! command's [`CommandSigner`]. A verifier judges it with
//! `scp_runtime_types::economy::receipt_signature::verify_payment_receipt`.

use scp_protocol::context::ContextError;
use scp_runtime_types::economy::adapter::PaymentReceipt;
use scp_runtime_types::economy::receipt_signature::payment_receipt_digest;

use crate::context::actor::signer::CommandSigner;

/// Signs `unsigned` under the payer's P-256 `#active` key and returns it
/// with the signature attached.
///
/// # Errors
///
/// [`ContextError::ClassArm`] when the preimage cannot be built;
/// [`ContextError::CryptoFailed`] when the signer is not P-256;
/// [`ContextError::Custody`] when custody refuses or does not answer within
/// the budget.
pub async fn sign_payment_receipt_p256(
    mut unsigned: PaymentReceipt,
    signer: &CommandSigner,
) -> Result<PaymentReceipt, ContextError> {
    let digest = payment_receipt_digest(&unsigned)?;
    unsigned.signature = signer.sign_bounded_p256(&digest).await?.to_vec();
    Ok(unsigned)
}

#[cfg(test)]
mod tests;
