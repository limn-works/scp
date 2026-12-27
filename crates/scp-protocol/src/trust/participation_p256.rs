//! The participation profile under the context's participation key
//! (`07-trust-validation-and-capabilities.md` §7.3.2.1; SCP-407 criterion 6).
//!
//! A participation profile is signed by the key the context derives from
//! its participation seed, not by a member's identity key, so it reads no
//! key state: the verifier checks the P-256 signature over
//! `SHA-256(signable)` under the compressed key the profile names.

use scp_crypto::p256::{P256PublicKey, P256SecretKey, sign_prehash_rfc6979, verify_prehash_strict};
use sha2::{Digest, Sha256};

use crate::crypto::class_arm::ClassArmError;

/// Verifies `signature` over `signable`, a profile's signable bytes, under
/// `signer_public_key`, the context's compressed P-256 participation key.
///
/// # Errors
///
/// [`ClassArmError::SignatureInvalid`] when the key is not a P-256 point or
/// the signature does not verify.
pub fn verify_participation_p256(
    signable: &[u8],
    signer_public_key: &[u8; 33],
    signature: &[u8; 64],
) -> Result<(), ClassArmError> {
    let key =
        P256PublicKey::from_sec1(signer_public_key).map_err(|_| ClassArmError::SignatureInvalid)?;
    let digest: [u8; 32] = Sha256::digest(signable).into();
    verify_prehash_strict(&key, &digest, signature).map_err(|_| ClassArmError::SignatureInvalid)
}

/// Signs `signable` under the participation key `seed` derives for
/// `context_id` (`P256SecretKey::from_participation_seed`).
///
/// # Errors
///
/// [`scp_crypto::p256::P256Error`] when signing fails.
pub fn sign_participation_p256(
    signable: &[u8],
    seed: &[u8; 32],
    context_id: &str,
) -> Result<[u8; 64], scp_crypto::p256::P256Error> {
    let digest: [u8; 32] = Sha256::digest(signable).into();
    sign_prehash_rfc6979(
        &P256SecretKey::from_participation_seed(seed, context_id),
        &digest,
    )
}

#[cfg(test)]
mod tests;
