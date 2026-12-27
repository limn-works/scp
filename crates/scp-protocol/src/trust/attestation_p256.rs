//! The trust attestation under the attestation arm (`09-security-model.md`
//! §9.7.1; SCP-407 criterion 6).
//!
//! An `"SCP-ATTESTATION-V1:"` attestation verifies under the issuer's
//! current `#active` key, read from the issuer's [`ResolvedState`].

use std::str::FromStr;
use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::ResolvedState;

use super::TrustError;
use super::attestation::{Attestation, canonical_attestation_bytes};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::PreimageDigest;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// The attestation's §9.5.2 preimage digest, which a P-256 issuer signs.
///
/// # Errors
///
/// [`TrustError::CanonicalizationFailed`] when the preimage cannot be built.
pub fn attestation_digest(attestation: &Attestation) -> Result<PreimageDigest, TrustError> {
    let hash: [u8; 32] = canonical_attestation_bytes(attestation)?
        .as_slice()
        .try_into()
        .map_err(|_| TrustError::CanonicalizationFailed {
            reason: "the canonical hash is not 32 bytes".to_owned(),
        })?;
    Ok(PreimageDigest::from_canonical_hash(hash))
}

/// Verifies `attestation`'s P-256 signature under the attestation arm,
/// against `issuer`, the issuer's resolved key state, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `issuer` is not the
/// identifier the attestation names; [`ClassArmError::PreimageUnencodable`]
/// when the preimage cannot be built; [`ClassArmError::StaleKeyState`] when
/// `issuer` is not fresh at `now`; [`ClassArmError::SignatureInvalid`]
/// when the signature is not 64 bytes or does not verify under the issuer's
/// current `#active` key.
pub fn verify_attestation_p256(
    attestation: &Attestation,
    issuer: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let named = Identifier::from_str(attestation.issuer.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let digest = attestation_digest(attestation).map_err(|_| ClassArmError::PreimageUnencodable)?;
    let signature: &[u8; 64] = attestation
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    verify_attestation_arm(&named, issuer, now, &digest, signature)
}

#[cfg(test)]
mod tests;
