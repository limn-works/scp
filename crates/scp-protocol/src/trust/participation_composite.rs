//! The participation profile under the context's participation key, signed
//! with the composite.
//!
//! The sources are `07-trust-validation-and-capabilities.md` §7.3.2.1,
//! `09-security-model.md` §9.5 and §9.5.2 `ParticipationProfile`, and
//! PQ-014.
//!
//! A participation profile is signed by the composite key the context
//! derives from its participation seed
//! ([`ParticipationSeed::signer`](super::participation_seed::ParticipationSeed::signer)),
//! not by a member's identity key, so it reads no key state. The signer and
//! the verifier take one preimage, [`participation_profile_preimage`]: the
//! `ParticipationProfile` table of §9.5.2 under
//! `"SCP-PARTICIPATION-PROFILE-V1:"`, with the profile's own 2,689-byte key
//! at position 2. The key signs under `SCP-PARTICIPATION-SIGNATURE-V1`, and
//! the verifier reads the key from the profile.

use scp_crypto::SignatureContext;
use scp_crypto::composite::{self, CompositeError, CompositePublicKey};
use scp_crypto::signature_field::{ScpSignature, SignatureFieldError};
use scp_did::DID;

use super::participation_seed::ParticipationSeed;
use crate::crypto::canonical::{CanonicalError, CanonicalField, SignedPreimage};
use crate::crypto::class_arm::ClassArmError;

/// The domain separator the §9.5.2 `ParticipationProfile` table names.
const PARTICIPATION_PROFILE_DOMAIN: &str = "SCP-PARTICIPATION-PROFILE-V1:";

/// The eleven signed fields of the §9.5.2 table, in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipationProfileFields {
    /// Field 1: the member the profile describes.
    pub subject_did: DID,
    /// Field 3.
    pub participation_duration_secs: u64,
    /// Field 4.
    pub governance_actions_against: u64,
    /// Field 5.
    pub governance_actions_by: u64,
    /// Field 6.
    pub outlet_invocation_count: u64,
    /// Field 7.
    pub context_creation_count: u64,
    /// Field 8.
    pub role_progression_count: u64,
    /// Field 9.
    pub attestation_count: u64,
    /// Field 10.
    pub updated_at: u64,
    /// Field 11: the context's event-log Merkle root.
    pub event_log_root: [u8; 32],
}

/// A participation profile signed under the context's composite
/// participation key: the fields, the key at position 2, and the signature
/// field over the preimage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipationProfileComposite {
    /// Fields 1 and 3 to 11.
    pub fields: ParticipationProfileFields,
    /// Field 2: the context's participation key, 2,689 bytes (§9.5).
    pub signer_public_key: CompositePublicKey,
    /// The 4,732-byte signature field over
    /// [`participation_profile_preimage`].
    pub signature: ScpSignature,
}

/// Why a participation profile could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParticipationSignError {
    /// The §9.5.2 preimage cannot be built.
    #[error("the participation profile preimage cannot be built: {0}")]
    Preimage(#[from] CanonicalError),
    /// The composite signing operation failed.
    #[error("the participation profile cannot be signed: {0}")]
    Sign(#[from] CompositeError),
    /// The signature does not fit the signature field.
    #[error("the participation profile signature does not fit its field: {0}")]
    Field(#[from] SignatureFieldError),
}

/// The whole §9.5.2 `ParticipationProfile` preimage of `fields` under
/// `signer_public_key`, which the participation key signs.
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when `subject_did` exceeds `u32::MAX`
/// bytes.
pub fn participation_profile_preimage(
    fields: &ParticipationProfileFields,
    signer_public_key: &CompositePublicKey,
) -> Result<SignedPreimage, CanonicalError> {
    SignedPreimage::canonical(
        PARTICIPATION_PROFILE_DOMAIN,
        &[
            CanonicalField::VarBytes(fields.subject_did.as_bytes()),
            CanonicalField::RawBytes(signer_public_key.as_bytes()),
            CanonicalField::U64(fields.participation_duration_secs),
            CanonicalField::U64(fields.governance_actions_against),
            CanonicalField::U64(fields.governance_actions_by),
            CanonicalField::U64(fields.outlet_invocation_count),
            CanonicalField::U64(fields.context_creation_count),
            CanonicalField::U64(fields.role_progression_count),
            CanonicalField::U64(fields.attestation_count),
            CanonicalField::U64(fields.updated_at),
            CanonicalField::Fixed32(&fields.event_log_root),
        ],
    )
}

/// Signs `fields` under the participation key `seed` derives for its
/// context (§7.3.2.1), writing that key's public half at position 2.
///
/// # Errors
///
/// [`ParticipationSignError`] when the preimage cannot be built or signing
/// fails.
pub fn sign_participation_profile(
    fields: ParticipationProfileFields,
    seed: &ParticipationSeed,
) -> Result<ParticipationProfileComposite, ParticipationSignError> {
    let signer_public_key = seed.signer().public_key();
    let preimage = participation_profile_preimage(&fields, &signer_public_key)?;
    let signature = ScpSignature::from_composite(
        &seed
            .signer()
            .sign(preimage.as_bytes(), SignatureContext::Participation)?,
    )?;
    Ok(ParticipationProfileComposite {
        fields,
        signer_public_key,
        signature,
    })
}

/// Verifies `profile`'s signature under the key the profile names, which
/// must be `context_key`, the participation key the verifier holds for the
/// context, under `SCP-PARTICIPATION-SIGNATURE-V1`.
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when the profile names another key
/// than `context_key` or the signature does not verify;
/// [`ClassArmError::PreimageUnencodable`] when the preimage cannot be built.
pub fn verify_participation_profile(
    profile: &ParticipationProfileComposite,
    context_key: &CompositePublicKey,
) -> Result<(), ClassArmError> {
    if profile.signer_public_key != *context_key {
        return Err(ClassArmError::SignatureInvalid);
    }
    let preimage = participation_profile_preimage(&profile.fields, &profile.signer_public_key)
        .map_err(|_| ClassArmError::PreimageUnencodable)?;
    composite::verify(
        &profile.signer_public_key,
        preimage.as_bytes(),
        SignatureContext::Participation,
        profile.signature.signature(),
    )
    .map_err(|_| ClassArmError::SignatureInvalid)
}

#[cfg(test)]
mod tests;
