//! The identity link attestation under the attestation arm (SCP-407
//! criterion 6).
//!
//! `03-identity.md` §3.5.2; `09-security-model.md` §9.7.1, where
//! `"SCP-IDENTITY-LINK-ATTESTATION-V1:"` takes the class table's default.
//!
//! The attestation verifies under the issuer's current `#active` key, read
//! from the issuer's [`ResolvedState`]; a retired key's signature never
//! verifies.

use std::str::FromStr;
use std::time::SystemTime;

use scp_did::Identifier;
use scp_kel::ResolvedState;

use super::attestation::{AttestationSignatureError, IdentityLinkAttestation};
use crate::crypto::anchored_key::AnchoredKeyError;
use crate::crypto::canonical::PreimageDigest;
use crate::crypto::class_arm::{ClassArmError, verify_attestation_arm};

/// The attestation's §3.5.2 preimage digest, which a P-256 issuer signs:
/// [`IdentityLinkAttestation::canonical_signing_bytes`] as a digest.
///
/// # Errors
///
/// [`AttestationSignatureError::SerializationFailed`] when the preimage
/// cannot be built.
pub fn identity_link_digest(
    attestation: &IdentityLinkAttestation,
) -> Result<PreimageDigest, AttestationSignatureError> {
    let hash: [u8; 32] = attestation
        .canonical_signing_bytes()?
        .as_slice()
        .try_into()
        .map_err(|_| {
            AttestationSignatureError::SerializationFailed(
                "the canonical hash is not 32 bytes".to_owned(),
            )
        })?;
    Ok(PreimageDigest::from_canonical_hash(hash))
}

/// Verifies `attestation`'s P-256 signature under the attestation arm,
/// against `issuer`, the issuer's resolved key state, fresh at `now`.
///
/// # Errors
///
/// [`ClassArmError::Key`] (`IdentityMismatch`) when `issuer` is not the
/// identifier the attestation names as its issuer;
/// [`ClassArmError::PreimageUnencodable`] when the preimage cannot be built;
/// [`ClassArmError::StaleKeyState`] when `issuer` is not fresh at `now`;
/// [`ClassArmError::SignatureInvalid`] when the signature is not 64 bytes or
/// does not verify under the issuer's current `#active` key.
pub fn verify_identity_link_p256(
    attestation: &IdentityLinkAttestation,
    issuer: &ResolvedState,
    now: SystemTime,
) -> Result<(), ClassArmError> {
    let named = Identifier::from_str(attestation.issuer.as_ref())
        .map_err(|_| ClassArmError::Key(AnchoredKeyError::IdentityMismatch))?;
    let digest =
        identity_link_digest(attestation).map_err(|_| ClassArmError::PreimageUnencodable)?;
    let signature: &[u8; 64] = attestation
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| ClassArmError::SignatureInvalid)?;
    verify_attestation_arm(&named, issuer, now, &digest, signature)
}

#[cfg(test)]
mod tests;
