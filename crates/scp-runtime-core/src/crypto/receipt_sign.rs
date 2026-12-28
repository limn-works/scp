//! The composite signer of a payment receipt, `"SCP-RECEIPT-V1:"`
//! (`19-economic-governance.md` §19.15.5; `09-security-model.md` §9.5,
//! PQ-014).
//!
//! The payer signs the receipt's whole preimage under its `#active` key and
//! `SCP-ACTIVE-SIGNATURE-V1` through the command's [`CompositeCommandSigner`]. A
//! verifier judges it with
//! `scp_runtime_types::economy::receipt_signature::verify_payment_receipt`.

use scp_protocol::context::ContextError;
use scp_runtime_types::economy::adapter::PaymentReceipt;
use scp_runtime_types::economy::receipt_signature::payment_receipt_digest;

use crate::context::actor::composite_signer::CompositeCommandSigner;

/// Signs `unsigned` under the payer's composite `#active` key and returns it
/// with the 4,732-byte signature field attached.
///
/// # Errors
///
/// [`ContextError::ClassArm`] when the preimage cannot be built;
/// [`ContextError::CryptoFailed`] when the signer fails;
/// [`ContextError::Custody`] when custody refuses or does not answer within
/// the budget.
pub async fn sign_payment_receipt(
    mut unsigned: PaymentReceipt,
    signer: &CompositeCommandSigner,
) -> Result<PaymentReceipt, ContextError> {
    let preimage = payment_receipt_digest(&unsigned)?;
    unsigned.signature = signer.sign_bounded(&preimage).await?.as_bytes().to_vec();
    Ok(unsigned)
}

#[cfg(test)]
mod tests;
