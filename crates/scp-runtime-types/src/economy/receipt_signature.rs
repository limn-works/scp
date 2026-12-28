//! The payment receipt's `"SCP-RECEIPT-V1:"` signature under the arm
//! `09-security-model.md` §9.7.1 assigns it (`19-economic-governance.md` §19.15.5;
//! SCP-407 criterion 5).
//!
//! A receipt that names a context is content: it verifies under the content
//! arm, against the epoch under which it reached the payee. A receipt with
//! no `context_id` reached the payee through no context, so it verifies
//! under the payer's current `#active` key (the attestation arm). Either way
//! the signature is the payer's composite signature over the whole receipt
//! preimage under `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md` §9.5),
//! carried in its 4,732-byte field.

use std::str::FromStr;
use std::time::SystemTime;

use scp_crypto::signature_field::ScpSignature;
use scp_did::Identifier;
use scp_kel::ResolvedState;
use scp_protocol::crypto::anchored_key::AnchoredKeyError;
use scp_protocol::crypto::canonical::SignedPreimage;
use scp_protocol::crypto::class_arm::{
    ClassArmError, ContentVerdict, WatchedKey, verify_attestation_arm, verify_content_arm,
};
use scp_protocol::crypto::family_digests::{self, PaymentReceiptFields};
use scp_protocol::economy::types::PaidActionType;

use super::adapter::PaymentReceipt;

/// The one-byte `action_type_tag` of `action` in the receipt preimage:
/// the variant's position in `19-economic-governance.md` §19.15.2's table.
#[must_use]
pub const fn action_type_tag(action: &PaidActionType) -> u8 {
    match action {
        PaidActionType::MessageSend => 0x00,
        PaidActionType::OutletCall => 0x01,
        PaidActionType::ContextJoin => 0x02,
        PaidActionType::SubscriptionPeriod => 0x03,
        PaidActionType::ByteStored => 0x04,
    }
}

/// The receipt's `"SCP-RECEIPT-V1:"` preimage (§19.15.5), which the payer's
/// composite key signs whole (`09-security-model.md` §9.5).
///
/// Its fields: `receipt_id`, `payer`, `payee`, `amount`, `currency`,
/// `action_type_tag`, `context_id` (the length-prefixed sentinel when
/// absent), `adapter_id`, `timestamp`.
///
/// # Errors
///
/// [`ClassArmError::PreimageUnencodable`] when a field exceeds its length
/// prefix.
pub fn payment_receipt_digest(receipt: &PaymentReceipt) -> Result<SignedPreimage, ClassArmError> {
    family_digests::payment_receipt_digest(&PaymentReceiptFields {
        receipt_id: &receipt.receipt_id,
        payer: receipt.payer.as_ref(),
        payee: receipt.payee.as_ref(),
        amount: receipt.amount.0,
        currency: &receipt.currency,
        action_type_tag: action_type_tag(&receipt.action_type),
        context_id: receipt.context_id.as_deref(),
        adapter_id: &receipt.adapter_id,
        timestamp: receipt.timestamp,
    })
    .map_err(|_| ClassArmError::PreimageUnencodable)
}

/// Judges `receipt`'s signature against `payer`, the payer's resolved key
/// state, fresh at `now`.
///
/// A receipt that names a context takes the content arm with `watched` and
/// `reached_epoch`, the payee context's epoch under which the receipt
/// reached it. A receipt with no `context_id` takes the attestation arm and
/// is `Valid` only under the payer's current `#active` key; `watched` and
/// `reached_epoch` are not read for it.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `payer` is not the
/// receipt's payer; [`ClassArmError::SignatureInvalid`] when the signature
/// is not a 4,732-byte signature field, or, for a receipt with no context,
/// does not verify;
/// the [`verify_content_arm`] and [`verify_attestation_arm`] errors.
pub fn verify_payment_receipt(
    receipt: &PaymentReceipt,
    payer: &ResolvedState,
    now: SystemTime,
    watched: &[WatchedKey],
    reached_epoch: u64,
) -> Result<ContentVerdict, ClassArmError> {
    let named = Identifier::from_str(receipt.payer.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let preimage = payment_receipt_digest(receipt)?;
    let signature =
        ScpSignature::decode(&receipt.signature).map_err(|_| ClassArmError::SignatureInvalid)?;
    if receipt.context_id.is_none() {
        verify_attestation_arm(&named, payer, now, &preimage, &signature)?;
        return Ok(ContentVerdict::Valid);
    }
    verify_content_arm(
        &named,
        payer,
        now,
        watched,
        reached_epoch,
        &preimage,
        &signature,
    )
}

#[cfg(test)]
mod tests;
