//! The §9.5.2 preimage builders of the families whose signers and verifiers
//! sit in another crate (`09-security-model.md` §9.5.1, §9.18.2; SCP-407).
//!
//! [`SignedPreimage`] has no constructor outside this crate that takes a
//! domain or raw fields, so a custody signer that takes one signs only a
//! registered separator's preimage. Each builder here takes its family's
//! typed fields and writes that family's separator.

use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_did::SigningKeyId;

use crate::crypto::canonical::{CanonicalError, CanonicalField, SignedPreimage};
use crate::economy::types::CurrencyCode;
use crate::identity::scpid::SCPID_DOMAIN_SEPARATOR;

/// The fields of a payment receipt's `"SCP-RECEIPT-V1:"` preimage, in
/// `19-economic-governance.md` §19.15.5 order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaymentReceiptFields<'a> {
    /// The receipt's 32-byte identifier.
    pub receipt_id: &'a [u8; 32],
    /// The payer's identifier text.
    pub payer: &'a str,
    /// The payee's identifier text.
    pub payee: &'a str,
    /// The amount in the currency's smallest unit.
    pub amount: u64,
    /// The currency, its four bytes written with no prefix.
    pub currency: &'a CurrencyCode,
    /// The action type's one-byte tag, its position in the §19.15.5 table.
    pub action_type_tag: u8,
    /// The context the payment is for, absent for a payment outside one.
    pub context_id: Option<&'a str>,
    /// The payment adapter's identifier.
    pub adapter_id: &'a str,
    /// The receipt's timestamp.
    pub timestamp: u64,
}

/// The `"SCP-RECEIPT-V1:"` preimage of `fields` (§19.15.5); an absent
/// `context_id` takes the length-prefixed sentinel of §9.5.1.
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when a field exceeds its length prefix.
pub fn payment_receipt_digest(
    fields: &PaymentReceiptFields<'_>,
) -> Result<SignedPreimage, CanonicalError> {
    SignedPreimage::canonical(
        "SCP-RECEIPT-V1:",
        &[
            CanonicalField::Fixed32(fields.receipt_id),
            CanonicalField::VarBytes(fields.payer.as_bytes()),
            CanonicalField::VarBytes(fields.payee.as_bytes()),
            CanonicalField::U64(fields.amount),
            CanonicalField::RawBytes(fields.currency.as_bytes()),
            CanonicalField::U8(fields.action_type_tag),
            CanonicalField::optional_var(fields.context_id.map(str::as_bytes)),
            CanonicalField::VarBytes(fields.adapter_id.as_bytes()),
            CanonicalField::U64(fields.timestamp),
        ],
    )
}

/// The fields of an access-key request's `"SCP-ACCESS-KEY-REQUEST-V1:"`
/// preimage, in the §9.5.2 `AccessKeyRequest` table order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessKeyRequestFields<'a> {
    /// The context the requester asks a key for.
    pub context_id: &'a str,
    /// The requester's identifier text.
    pub requester_did: &'a str,
    /// The request's timestamp.
    pub timestamp: u64,
    /// The requester's 1,665-byte MLKEM1024-P384 wrapping key (§9.5), written
    /// with no prefix.
    pub wrapping_pubkey: &'a MlKem1024P384PublicKey,
    /// The request's 16-byte nonce, written with no prefix.
    pub nonce: &'a [u8; 16],
}

/// The `"SCP-ACCESS-KEY-REQUEST-V1:"` preimage of `fields` (§9.5.2).
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when a field exceeds its length prefix.
pub fn access_key_request_digest(
    fields: &AccessKeyRequestFields<'_>,
) -> Result<SignedPreimage, CanonicalError> {
    SignedPreimage::canonical(
        "SCP-ACCESS-KEY-REQUEST-V1:",
        &[
            CanonicalField::VarBytes(fields.context_id.as_bytes()),
            CanonicalField::VarBytes(fields.requester_did.as_bytes()),
            CanonicalField::U64(fields.timestamp),
            CanonicalField::RawBytes(fields.wrapping_pubkey.as_bytes()),
            CanonicalField::RawBytes(fields.nonce),
        ],
    )
}

/// The fields of an `ScpID` response's `"SCP-DID-AUTH-V1:"` preimage
/// (`03-identity.md` §3.11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScpIdResponseFields<'a> {
    /// The responding identity's text form.
    pub did: &'a str,
    /// The signing key's fragment.
    pub signing_key_id: SigningKeyId,
    /// The challenge's 32-byte nonce.
    pub nonce: &'a [u8; 32],
    /// The relying party the response is for.
    pub audience: &'a str,
    /// The signing time in milliseconds.
    pub signed_at: u64,
}

/// The `"SCP-DID-AUTH-V1:"` preimage of `fields` (§3.11.3).
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when a field exceeds its length prefix.
pub fn scpid_response_digest(
    fields: &ScpIdResponseFields<'_>,
) -> Result<SignedPreimage, CanonicalError> {
    SignedPreimage::canonical(
        SCPID_DOMAIN_SEPARATOR,
        &[
            CanonicalField::VarBytes(fields.did.as_bytes()),
            CanonicalField::VarBytes(fields.signing_key_id.as_fragment().as_bytes()),
            CanonicalField::Fixed32(fields.nonce),
            CanonicalField::VarBytes(fields.audience.as_bytes()),
            CanonicalField::U64(fields.signed_at),
        ],
    )
}
