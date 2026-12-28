//! The subscriber registration of `05-contexts.md` §5.14.3 under the
//! composite signature.
//!
//! The production [`SubscriberRegistration`] carries a 64-byte Ed25519
//! `signature` over [`SubscriberRegistration::signing_input`]. This module
//! holds the spec's final structure, [`CompositeSubscriberRegistration`],
//! whose `signature` is the 4,732-byte §9.5 signature field over the same
//! bytes, signed whole by the subscriber's `#active` key under
//! `SCP-ACTIVE-SIGNATURE-V1` (`09-security-model.md` §9.5, no SHA-256 step of
//! its own) and judged under the attestation arm, the class table's default
//! (§9.7.1). No production path builds or reads it until SCP-406 swaps the
//! call site.

use std::str::FromStr;
use std::time::SystemTime;

use scp_crypto::SignatureContext;
use scp_crypto::composite::{CompositeError, CompositeSigningKey};
use scp_crypto::mlkem1024p384::MlKem1024P384PublicKey;
use scp_crypto::signature_field::{ScpSignature, SignatureFieldError};
use scp_did::{DID, Identifier};
use scp_kel::ResolvedState;
use serde::{Deserialize, Serialize};

use super::SubscriberRegistration;
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::SignedPreimage;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};
use crate::crypto::ucan::UcanToken;

/// A subscriber registration signed by the subscriber's `#active`
/// composite key (§5.14.3).
///
/// It has the fields of [`SubscriberRegistration`] with a composite
/// `signature` over [`composite_subscriber_registration_preimage`]. Its
/// decoder takes only the 4,732-byte field, so a 64-byte Ed25519 signature
/// does not decode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeSubscriberRegistration {
    /// As [`SubscriberRegistration::subscriber_did`]: the subscriber's
    /// identifier in its `scp:` text form.
    pub subscriber_did: DID,
    /// As [`SubscriberRegistration::wrapping_pubkey`].
    #[serde(with = "crate::crypto::hpke::mlkem1024p384::serde_public_key")]
    pub wrapping_pubkey: MlKem1024P384PublicKey,
    /// As [`SubscriberRegistration::ucan`].
    pub ucan: Option<UcanToken>,
    /// As [`SubscriberRegistration::timestamp`].
    pub timestamp: u64,
    /// The subscriber's 4,732-byte signature field over
    /// [`composite_subscriber_registration_preimage`], one `bin`; decoding
    /// refuses every other length.
    #[serde(with = "crate::crypto::signature_serde::bytes")]
    pub signature: ScpSignature,
}

/// Why [`sign_composite_subscriber_registration`] built no registration.
#[derive(Debug, thiserror::Error)]
pub enum CompositeRegistrationSignError {
    /// The composite key failed to sign.
    #[error("the subscriber's composite key failed to sign: {0}")]
    Signing(#[from] CompositeError),
    /// The signature did not fit the §9.5 signature field.
    #[error("the signature does not fit the signature field: {0}")]
    Field(#[from] SignatureFieldError),
}

/// The bytes the subscriber's `#active` key signs whole:
/// [`SubscriberRegistration::signing_input`] of the same fields, main's
/// preimage builder.
#[must_use]
pub fn composite_subscriber_registration_preimage(
    context_id: &str,
    subscriber_did: &DID,
    wrapping_pubkey: &MlKem1024P384PublicKey,
    timestamp: u64,
) -> SignedPreimage {
    SignedPreimage::from_preimage_bytes(SubscriberRegistration::signing_input(
        context_id,
        subscriber_did,
        wrapping_pubkey,
        timestamp,
    ))
}

impl CompositeSubscriberRegistration {
    /// The preimage this registration's `signature` covers in `context_id`.
    #[must_use]
    pub fn signing_preimage(&self, context_id: &str) -> SignedPreimage {
        composite_subscriber_registration_preimage(
            context_id,
            &self.subscriber_did,
            &self.wrapping_pubkey,
            self.timestamp,
        )
    }
}

/// The registration in `context_id` of `subscriber_did`, signed by `key`,
/// the subscriber's `#active` key, under `SCP-ACTIVE-SIGNATURE-V1` (§9.5).
///
/// # Errors
///
/// [`CompositeRegistrationSignError::Signing`] when the key fails to sign;
/// [`CompositeRegistrationSignError::Field`] when the signature does not fit
/// the signature field.
pub fn sign_composite_subscriber_registration(
    key: &CompositeSigningKey,
    context_id: &str,
    subscriber_did: DID,
    wrapping_pubkey: MlKem1024P384PublicKey,
    ucan: Option<UcanToken>,
    timestamp: u64,
) -> Result<CompositeSubscriberRegistration, CompositeRegistrationSignError> {
    let preimage = composite_subscriber_registration_preimage(
        context_id,
        &subscriber_did,
        &wrapping_pubkey,
        timestamp,
    );
    let signature =
        ScpSignature::from_composite(&key.sign(preimage.as_bytes(), SignatureContext::Active)?)?;
    Ok(CompositeSubscriberRegistration {
        subscriber_did,
        wrapping_pubkey,
        ucan,
        timestamp,
        signature,
    })
}

/// Verifies the registration's composite signature in `context_id` under
/// the subscriber's current `#active` key, read from `subscriber`, fresh at
/// `now` (the attestation arm, §9.7.1).
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `subscriber_did` is no
/// `scp:` identifier or names another identity than `subscriber`; the
/// [`verify_attestation_arm`] errors, [`ClassArmError::SignatureInvalid`]
/// among them for a signature that does not verify.
pub fn verify_composite_subscriber_registration(
    registration: &CompositeSubscriberRegistration,
    context_id: &str,
    subscriber: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let named = Identifier::from_str(registration.subscriber_did.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    verify_attestation_arm(
        &named,
        subscriber,
        now,
        &registration.signing_preimage(context_id),
        &registration.signature,
    )
}

#[cfg(test)]
mod tests;
