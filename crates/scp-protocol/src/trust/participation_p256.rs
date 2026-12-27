//! The participation profile under the context's participation key
//! (`07-trust-validation-and-capabilities.md` §7.3.2.1; SCP-407 criterion 6).
//!
//! A participation profile is signed by the key the context derives from
//! its participation seed, not by a member's identity key, so it reads no
//! key state. The signer and the verifier hash one preimage,
//! [`participation_profile_digest`]: the `ParticipationProfile` table of
//! `09-security-model.md` §9.5.2 under `"SCP-PARTICIPATION-PROFILE-V1:"`,
//! with the profile's own 33-byte key at position 2, and the verifier reads
//! the key from the profile.

use scp_crypto::p256::{
    P256Error, P256PublicKey, P256SecretKey, sign_prehash_rfc6979, verify_prehash_strict,
};
use scp_did::DID;

use crate::crypto::canonical::{CanonicalError, CanonicalField, PreimageDigest};
use crate::crypto::class_arm::ClassArmError;

/// The domain separator the §9.5.2 `ParticipationProfile` table names.
const PARTICIPATION_PROFILE_DOMAIN: &str = "SCP-PARTICIPATION-PROFILE-V1:";

/// A participation profile signed under the context's P-256 participation
/// key: the eleven fields of the §9.5.2 table, in its order, and the
/// signature over them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipationProfileP256 {
    /// Field 1: the member the profile describes.
    pub subject_did: DID,
    /// Field 2: the context's participation key, SEC1 compressed.
    pub signer_public_key: [u8; 33],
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
    /// The raw `r || s` P-256 signature over [`participation_profile_digest`].
    pub signature: [u8; 64],
}

/// Why a participation profile could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParticipationSignError {
    /// The §9.5.2 preimage cannot be built.
    #[error("the participation profile preimage cannot be built: {0}")]
    Preimage(#[from] CanonicalError),
    /// The P-256 signing operation failed.
    #[error("the participation profile cannot be signed: {0}")]
    Sign(#[from] P256Error),
}

/// The §9.5.1 canonical hash of `profile`'s §9.5.2 `ParticipationProfile`
/// fields, which the participation key signs. The signature is not covered.
///
/// # Errors
///
/// [`CanonicalError::FieldTooLarge`] when `subject_did` exceeds `u32::MAX`
/// bytes.
pub fn participation_profile_digest(
    profile: &ParticipationProfileP256,
) -> Result<PreimageDigest, CanonicalError> {
    PreimageDigest::canonical(
        PARTICIPATION_PROFILE_DOMAIN,
        &[
            CanonicalField::VarBytes(profile.subject_did.as_bytes()),
            CanonicalField::RawBytes(&profile.signer_public_key),
            CanonicalField::U64(profile.participation_duration_secs),
            CanonicalField::U64(profile.governance_actions_against),
            CanonicalField::U64(profile.governance_actions_by),
            CanonicalField::U64(profile.outlet_invocation_count),
            CanonicalField::U64(profile.context_creation_count),
            CanonicalField::U64(profile.role_progression_count),
            CanonicalField::U64(profile.attestation_count),
            CanonicalField::U64(profile.updated_at),
            CanonicalField::Fixed32(&profile.event_log_root),
        ],
    )
}

/// Signs `profile` under the participation key `seed` derives for
/// `context_id` (`P256SecretKey::from_participation_seed`): writes that
/// key into `signer_public_key`, then the signature over the result.
///
/// # Errors
///
/// [`ParticipationSignError`] when the preimage cannot be built or signing
/// fails; `profile` then keeps its earlier signature.
pub fn sign_participation_p256(
    profile: &mut ParticipationProfileP256,
    seed: &[u8; 32],
    context_id: &str,
) -> Result<(), ParticipationSignError> {
    let key = P256SecretKey::from_participation_seed(seed, context_id);
    profile.signer_public_key = key.public_key().to_compressed();
    let digest = participation_profile_digest(profile)?;
    profile.signature = sign_prehash_rfc6979(&key, digest.as_bytes())?;
    Ok(())
}

/// Verifies `profile`'s signature under the key the profile names, which
/// must be `context_key`, the participation key the verifier holds for the
/// context.
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when the profile names another key
/// than `context_key`, the key is not a P-256 point, or the signature does
/// not verify; [`ClassArmError::PreimageUnencodable`] when the preimage
/// cannot be built.
pub fn verify_participation_p256(
    profile: &ParticipationProfileP256,
    context_key: &[u8; 33],
) -> Result<(), ClassArmError> {
    if profile.signer_public_key != *context_key {
        return Err(ClassArmError::SignatureInvalid);
    }
    let key = P256PublicKey::from_sec1(&profile.signer_public_key)
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    let digest =
        participation_profile_digest(profile).map_err(|_| ClassArmError::PreimageUnencodable)?;
    verify_prehash_strict(&key, digest.as_bytes(), &profile.signature)
        .map_err(|_| ClassArmError::SignatureInvalid)
}

#[cfg(test)]
mod tests;
