//! `key_id`, the 32-byte name of a signing key (`09-security-model.md` §9.5
//! "`key_id`"; ADR-073 decision 14).
//!
//! `key_id = SHA-256("SCP-KEY-ID-V1:" ‖ BE8(key_algorithm) ‖ public_key)`,
//! where `key_algorithm` is the key's `KeyAlgorithm` byte (§9.7.4.2
//! definitions). An identity's key-event log carries each public key once, in
//! the event that installs it, and names it by `key_id` everywhere else. A
//! party that receives a public key beside a `key_id` validates the key and
//! recomputes the value before it uses the key.

use sha2::{Digest, Sha256};

use crate::composite::{CompositeError, CompositePublicKey};
use crate::slh_dsa::{SlhDsaError, SlhDsaPublicKey};

/// The domain separator of `key_id` (§9.5).
pub const KEY_ID_DOMAIN: &[u8] = b"SCP-KEY-ID-V1:";

/// Length of a `key_id`.
pub const KEY_ID_LEN: usize = 32;

/// The algorithm of a signing key, with its `KeyAlgorithm` byte.
///
/// §9.7.4.2 definitions, "Key algorithm", registers the bytes. `KeyAlgorithm`'s third value,
/// `MlKem1024P384` (`0x03`), names a wrapping key, which a log names by
/// `wrapping_key_id` and never by `key_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningAlgorithm {
    /// The composite `id-MLDSA87-ECDSA-P384-SHA512`, `0x01`: every root
    /// member, `#active` key and host key.
    MlDsa87EcdsaP384Sha512,
    /// SLH-DSA-SHA2-192s, `0x02`: every next-set member.
    SlhDsaSha2_192s,
}

impl SigningAlgorithm {
    /// The `KeyAlgorithm` byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::MlDsa87EcdsaP384Sha512 => 0x01,
            Self::SlhDsaSha2_192s => 0x02,
        }
    }

    /// The algorithm a `KeyAlgorithm` byte names, or `None` for a byte that
    /// names no signing algorithm.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::MlDsa87EcdsaP384Sha512),
            0x02 => Some(Self::SlhDsaSha2_192s),
            _ => None,
        }
    }
}

/// A `key_id`: the 32-byte SHA-256 digest that names a signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId([u8; KEY_ID_LEN]);

impl KeyId {
    /// A `key_id` as a record carries it.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_LEN] {
        &self.0
    }

    /// `SHA-256("SCP-KEY-ID-V1:" ‖ BE8(algorithm) ‖ public_key)`.
    fn compute(algorithm: SigningAlgorithm, public_key: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(KEY_ID_DOMAIN);
        hasher.update([algorithm.to_byte()]);
        hasher.update(public_key);
        Self(hasher.finalize().into())
    }
}

/// A validated signing public key of either algorithm, the type a key entry's
/// `public_key` holds (§9.7.4.2 definitions, `KeyEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SigningPublicKey {
    /// A composite public key, 2,689 bytes.
    MlDsa87EcdsaP384Sha512(CompositePublicKey),
    /// An SLH-DSA-SHA2-192s public key, 48 bytes.
    SlhDsaSha2_192s(SlhDsaPublicKey),
}

/// A public key that failed §9.5 key validation for its algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SigningPublicKeyError {
    /// The composite key failed validation.
    #[error(transparent)]
    Composite(CompositeError),
    /// The SLH-DSA key failed validation.
    #[error(transparent)]
    SlhDsa(SlhDsaError),
}

impl SigningPublicKey {
    /// Decodes and validates a public key of `algorithm` (§9.5 "Key
    /// validation").
    ///
    /// # Errors
    ///
    /// [`SigningPublicKeyError`] carrying the algorithm's own error.
    pub fn from_bytes(
        algorithm: SigningAlgorithm,
        bytes: &[u8],
    ) -> Result<Self, SigningPublicKeyError> {
        match algorithm {
            SigningAlgorithm::MlDsa87EcdsaP384Sha512 => CompositePublicKey::from_bytes(bytes)
                .map(Self::MlDsa87EcdsaP384Sha512)
                .map_err(SigningPublicKeyError::Composite),
            SigningAlgorithm::SlhDsaSha2_192s => SlhDsaPublicKey::from_bytes(bytes)
                .map(Self::SlhDsaSha2_192s)
                .map_err(SigningPublicKeyError::SlhDsa),
        }
    }

    /// The key's algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::MlDsa87EcdsaP384Sha512(_) => SigningAlgorithm::MlDsa87EcdsaP384Sha512,
            Self::SlhDsaSha2_192s(_) => SigningAlgorithm::SlhDsaSha2_192s,
        }
    }

    /// The key's encoding: 2,689 bytes for a composite key, 48 for an SLH-DSA
    /// key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa87EcdsaP384Sha512(key) => key.as_bytes(),
            Self::SlhDsaSha2_192s(key) => key.as_bytes(),
        }
    }

    /// The key's `key_id` (§9.5).
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::compute(self.algorithm(), self.as_bytes())
    }
}

/// A received public key whose `key_id` matched the one its record names
/// (§9.5: a party "MUST validate the key and recompute the value before it
/// uses the key").
///
/// [`from_bytes_with_id`](Self::from_bytes_with_id) is its one constructor, so
/// code that takes this type holds a key that was decoded, validated and tied
/// to its `key_id`, and writes no comparison of its own.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerifiedSigningKey {
    key: SigningPublicKey,
    key_id: KeyId,
}

/// Why a received key was not tied to its `key_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VerifiedSigningKeyError {
    /// The bytes are not a valid key of the algorithm.
    #[error(transparent)]
    Key(SigningPublicKeyError),
    /// The key is valid, and its `key_id` differs from the one named.
    #[error("public key does not match its key_id")]
    KeyIdMismatch,
}

impl VerifiedSigningKey {
    /// Decodes and validates `bytes` as a key of `algorithm`, recomputes its
    /// `key_id` and compares it with `expected`.
    ///
    /// # Errors
    ///
    /// [`VerifiedSigningKeyError::Key`] for an invalid key, and
    /// [`VerifiedSigningKeyError::KeyIdMismatch`] where the recomputed
    /// `key_id` differs from `expected`.
    pub fn from_bytes_with_id(
        algorithm: SigningAlgorithm,
        bytes: &[u8],
        expected: &KeyId,
    ) -> Result<Self, VerifiedSigningKeyError> {
        let key =
            SigningPublicKey::from_bytes(algorithm, bytes).map_err(VerifiedSigningKeyError::Key)?;
        let key_id = key.key_id();
        if key_id != *expected {
            return Err(VerifiedSigningKeyError::KeyIdMismatch);
        }
        Ok(Self { key, key_id })
    }

    /// The key.
    #[must_use]
    pub const fn key(&self) -> &SigningPublicKey {
        &self.key
    }

    /// The key's `key_id`.
    #[must_use]
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}

impl CompositePublicKey {
    /// The key's `key_id` under `MlDsa87EcdsaP384Sha512` (§9.5).
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::compute(SigningAlgorithm::MlDsa87EcdsaP384Sha512, self.as_bytes())
    }
}

impl SlhDsaPublicKey {
    /// The key's `key_id` under `SlhDsaSha2_192s` (§9.5).
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId::compute(SigningAlgorithm::SlhDsaSha2_192s, self.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The algorithm bytes are the `KeyAlgorithm` values §9.7.4.2 registers,
    /// and a byte outside them names no signing algorithm, `0x03`
    /// (`MlKem1024P384`, a wrapping key) included.
    #[test]
    fn algorithm_bytes_round_trip() {
        for (algorithm, byte) in [
            (SigningAlgorithm::MlDsa87EcdsaP384Sha512, 0x01),
            (SigningAlgorithm::SlhDsaSha2_192s, 0x02),
        ] {
            assert_eq!(algorithm.to_byte(), byte);
            assert_eq!(SigningAlgorithm::from_byte(byte), Some(algorithm));
        }
        for byte in [0x00, 0x03, 0xff] {
            assert_eq!(SigningAlgorithm::from_byte(byte), None);
        }
    }

    /// A received key ties to the `key_id` it hashes to, and to no other; an
    /// invalid key fails before any comparison.
    #[test]
    fn from_bytes_with_id_checks_the_key_id() -> Result<(), Box<dyn std::error::Error>> {
        let bytes = [0x5a; 48];
        let key_id = SlhDsaPublicKey::from_bytes(&bytes)?.key_id();
        let verified = VerifiedSigningKey::from_bytes_with_id(
            SigningAlgorithm::SlhDsaSha2_192s,
            &bytes,
            &key_id,
        )?;
        assert_eq!(verified.key_id(), &key_id);
        assert_eq!(verified.key().as_bytes(), &bytes);
        let mut other = *key_id.as_bytes();
        other[0] ^= 1;
        assert_eq!(
            VerifiedSigningKey::from_bytes_with_id(
                SigningAlgorithm::SlhDsaSha2_192s,
                &bytes,
                &KeyId::from_bytes(other),
            ),
            Err(VerifiedSigningKeyError::KeyIdMismatch)
        );
        assert!(matches!(
            VerifiedSigningKey::from_bytes_with_id(
                SigningAlgorithm::SlhDsaSha2_192s,
                &bytes[..47],
                &key_id,
            ),
            Err(VerifiedSigningKeyError::Key(_))
        ));
        Ok(())
    }

    /// A `key_id` binds the algorithm byte: one 48-byte string read as an
    /// SLH-DSA key and hashed under the composite byte gives another value.
    #[test]
    fn key_id_binds_the_algorithm() -> Result<(), SlhDsaError> {
        let key = SlhDsaPublicKey::from_bytes(&[0x5a; 48])?;
        assert_ne!(
            key.key_id(),
            KeyId::compute(SigningAlgorithm::MlDsa87EcdsaP384Sha512, key.as_bytes())
        );
        assert_eq!(
            SigningPublicKey::SlhDsaSha2_192s(key).key_id(),
            key.key_id()
        );
        Ok(())
    }
}
