//! ML-KEM-768 (FIPS 203) for the TLS key exchange X25519MLKEM768.
//!
//! A node connection's TLS 1.3 handshake uses X25519MLKEM768 (RFC 10024;
//! `09-security-model.md` §9.13, ADR-073 decision 9). This module is that
//! group's ML-KEM half: key generation for the client, a validating
//! encapsulation for the server, and decapsulation for the client. The group
//! itself, which joins this half to X25519, is `scp_transport::tls`.
//!
//! [`encapsulate`] runs the FIPS 203 §7.2 encapsulation-key check before it
//! encapsulates, because `libcrux-ml-kem`'s `encapsulate` does not, and
//! RFC 10024 requires a server to run it on the client's key.
//!
//! The decapsulation key and every shared secret are held in [`Zeroizing`].
//! `libcrux-ml-kem` takes its randomness and its key by value and keeps
//! working copies of its own, which nothing here can wipe, so wiping is best
//! effort, as for the crate's other secrets.

use libcrux_ml_kem::mlkem768;
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

/// Length in bytes of an ML-KEM-768 encapsulation key (FIPS 203 Table 3).
pub const ENCAPSULATION_KEY_LEN: usize = mlkem768::MlKem768PublicKey::len();

/// Length in bytes of an ML-KEM-768 ciphertext (FIPS 203 Table 3).
pub const CIPHERTEXT_LEN: usize = mlkem768::MlKem768Ciphertext::len();

/// Length in bytes of an ML-KEM shared secret (FIPS 203 §7).
pub const SHARED_SECRET_LEN: usize = libcrux_ml_kem::SHARED_SECRET_SIZE;

/// Length in bytes of an ML-KEM-768 decapsulation key (FIPS 203 Table 3).
const DECAPSULATION_KEY_LEN: usize = mlkem768::MlKem768PrivateKey::len();

/// Key-generation randomness: the FIPS 203 seeds `d` and `z`.
const KEY_GENERATION_SEED_LEN: usize = 64;

/// Why an ML-KEM-768 operation refused its input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MlKemError {
    /// An encapsulation key is not [`ENCAPSULATION_KEY_LEN`] bytes.
    #[error("encapsulation key of {len} bytes, expected {ENCAPSULATION_KEY_LEN}")]
    EncapsulationKeyLength {
        /// The rejected length.
        len: usize,
    },
    /// An encapsulation key fails the FIPS 203 §7.2 modulus check: a
    /// coefficient is not below q = 3329.
    #[error("encapsulation key fails the FIPS 203 modulus check")]
    InvalidEncapsulationKey,
    /// A ciphertext is not [`CIPHERTEXT_LEN`] bytes.
    #[error("ciphertext of {len} bytes, expected {CIPHERTEXT_LEN}")]
    CiphertextLength {
        /// The rejected length.
        len: usize,
    },
    /// The operating-system random source failed.
    #[error("the operating-system random source failed")]
    Randomness,
}

/// An ML-KEM-768 decapsulation key.
///
/// Its bytes sit in [`Zeroizing`] and its `Debug` prints none of them. It
/// has no serializer and no accessor: the one thing it does is
/// [`decapsulate`](Self::decapsulate).
pub struct DecapsulationKey {
    bytes: Zeroizing<[u8; DECAPSULATION_KEY_LEN]>,
}

impl std::fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DecapsulationKey(<redacted>)")
    }
}

impl DecapsulationKey {
    /// Decapsulates `ciphertext` (FIPS 203 Algorithm 21).
    ///
    /// A ciphertext of the right length always yields a secret: ML-KEM's
    /// implicit rejection returns a pseudorandom one for a ciphertext that
    /// was not made for this key, and the handshake that uses it then fails
    /// its `Finished` check.
    ///
    /// # Errors
    ///
    /// [`MlKemError::CiphertextLength`] when `ciphertext` is not
    /// [`CIPHERTEXT_LEN`] bytes.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, MlKemError> {
        let ciphertext = mlkem768::MlKem768Ciphertext::try_from(ciphertext).map_err(|_| {
            MlKemError::CiphertextLength {
                len: ciphertext.len(),
            }
        })?;
        let mut key = mlkem768::MlKem768PrivateKey::from(&*self.bytes);
        let secret = Zeroizing::new(mlkem768::decapsulate(&key, &ciphertext));
        key[0..].zeroize();
        Ok(secret)
    }
}

/// A fresh key pair: the decapsulation key and the encapsulation key a peer
/// encapsulates to.
pub struct KeyPair {
    /// The secret half.
    pub decapsulation_key: DecapsulationKey,
    /// The public half, [`ENCAPSULATION_KEY_LEN`] bytes.
    pub encapsulation_key: [u8; ENCAPSULATION_KEY_LEN],
}

impl std::fmt::Debug for KeyPair {
    /// Prints the redacted decapsulation key and the encapsulation key's
    /// length, not its bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "KeyPair {{ decapsulation_key: {:?}, encapsulation_key: <{ENCAPSULATION_KEY_LEN} bytes> }}",
            self.decapsulation_key
        )
    }
}

/// The result of [`encapsulate`].
pub struct Encapsulated {
    /// The ciphertext for the holder of the decapsulation key.
    pub ciphertext: [u8; CIPHERTEXT_LEN],
    /// The shared secret.
    pub shared_secret: Zeroizing<[u8; SHARED_SECRET_LEN]>,
}

impl std::fmt::Debug for Encapsulated {
    /// Prints the ciphertext's length and no byte of the shared secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Encapsulated {{ ciphertext: <{CIPHERTEXT_LEN} bytes>, shared_secret: <redacted> }}"
        )
    }
}

/// Generates a key pair from the operating-system random source (FIPS 203
/// Algorithm 19).
///
/// # Errors
///
/// [`MlKemError::Randomness`] when the random source fails.
pub fn generate() -> Result<KeyPair, MlKemError> {
    let mut seed = Zeroizing::new([0u8; KEY_GENERATION_SEED_LEN]);
    OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| MlKemError::Randomness)?;
    let (mut private, public) = mlkem768::generate_key_pair(*seed).into_parts();
    let mut bytes = Zeroizing::new([0u8; DECAPSULATION_KEY_LEN]);
    bytes.copy_from_slice(private.as_slice());
    private[0..].zeroize();
    Ok(KeyPair {
        decapsulation_key: DecapsulationKey { bytes },
        encapsulation_key: *public.as_slice(),
    })
}

/// Checks `encapsulation_key` (FIPS 203 §7.2), then encapsulates to it with
/// fresh randomness (FIPS 203 Algorithm 20).
///
/// # Errors
///
/// - [`MlKemError::EncapsulationKeyLength`] when the key is not
///   [`ENCAPSULATION_KEY_LEN`] bytes.
/// - [`MlKemError::InvalidEncapsulationKey`] when it fails the modulus check.
/// - [`MlKemError::Randomness`] when the random source fails.
pub fn encapsulate(encapsulation_key: &[u8]) -> Result<Encapsulated, MlKemError> {
    let key = mlkem768::MlKem768PublicKey::try_from(encapsulation_key).map_err(|_| {
        MlKemError::EncapsulationKeyLength {
            len: encapsulation_key.len(),
        }
    })?;
    if !mlkem768::validate_public_key(&key) {
        return Err(MlKemError::InvalidEncapsulationKey);
    }
    let mut randomness = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    OsRng
        .try_fill_bytes(&mut *randomness)
        .map_err(|_| MlKemError::Randomness)?;
    let (ciphertext, secret) = mlkem768::encapsulate(&key, *randomness);
    Ok(Encapsulated {
        ciphertext: *ciphertext.as_slice(),
        shared_secret: Zeroizing::new(secret),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sets the first coefficient of `key`'s first polynomial to q = 3329,
    /// which `ByteDecode12` reduces to 0, so the FIPS 203 §7.2 re-encoding
    /// check fails. Coefficients are 12-bit little-endian: byte 0 holds the
    /// low eight bits and the low nibble of byte 1 the high four.
    fn with_first_coefficient_q(
        mut key: [u8; ENCAPSULATION_KEY_LEN],
    ) -> [u8; ENCAPSULATION_KEY_LEN] {
        key[0] = 0x01;
        key[1] = (key[1] & 0xF0) | 0x0D;
        key
    }

    #[test]
    fn lengths_are_fips_203_ml_kem_768() {
        assert_eq!(ENCAPSULATION_KEY_LEN, 1184);
        assert_eq!(CIPHERTEXT_LEN, 1088);
        assert_eq!(SHARED_SECRET_LEN, 32);
        assert_eq!(DECAPSULATION_KEY_LEN, 2400);
    }

    #[test]
    fn encapsulate_then_decapsulate_agree() -> Result<(), MlKemError> {
        let pair = generate()?;
        let sent = encapsulate(&pair.encapsulation_key)?;
        let received = pair.decapsulation_key.decapsulate(&sent.ciphertext)?;
        assert!(
            *received == *sent.shared_secret,
            "the two sides derived different secrets"
        );
        Ok(())
    }

    #[test]
    fn two_key_pairs_differ() -> Result<(), MlKemError> {
        assert_ne!(generate()?.encapsulation_key, generate()?.encapsulation_key);
        Ok(())
    }

    #[test]
    fn encapsulate_refuses_a_key_of_another_length() -> Result<(), MlKemError> {
        let pair = generate()?;
        for len in [0, ENCAPSULATION_KEY_LEN - 1, ENCAPSULATION_KEY_LEN + 1] {
            let mut key = pair.encapsulation_key.to_vec();
            key.resize(len, 0);
            assert_eq!(
                encapsulate(&key).map(|_| ()),
                Err(MlKemError::EncapsulationKeyLength { len })
            );
        }
        Ok(())
    }

    #[test]
    fn encapsulate_refuses_a_key_that_fails_the_modulus_check() -> Result<(), MlKemError> {
        let key = with_first_coefficient_q(generate()?.encapsulation_key);
        assert_eq!(
            encapsulate(&key).map(|_| ()),
            Err(MlKemError::InvalidEncapsulationKey)
        );
        Ok(())
    }

    #[test]
    fn decapsulate_refuses_a_ciphertext_of_another_length() -> Result<(), MlKemError> {
        let pair = generate()?;
        let sent = encapsulate(&pair.encapsulation_key)?;
        for len in [0, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1] {
            let mut ciphertext = sent.ciphertext.to_vec();
            ciphertext.resize(len, 0);
            assert_eq!(
                pair.decapsulation_key.decapsulate(&ciphertext).map(|_| ()),
                Err(MlKemError::CiphertextLength { len })
            );
        }
        Ok(())
    }

    #[test]
    fn decapsulation_key_debug_prints_no_key_byte() -> Result<(), MlKemError> {
        let pair = generate()?;
        assert_eq!(
            format!("{:?}", pair.decapsulation_key),
            "DecapsulationKey(<redacted>)"
        );
        Ok(())
    }

    #[test]
    fn key_pair_debug_prints_no_key_byte() -> Result<(), MlKemError> {
        let pair = generate()?;
        assert_eq!(
            format!("{pair:?}"),
            "KeyPair { decapsulation_key: DecapsulationKey(<redacted>), \
             encapsulation_key: <1184 bytes> }"
        );
        Ok(())
    }

    #[test]
    fn encapsulated_debug_prints_no_secret_byte() -> Result<(), MlKemError> {
        let pair = generate()?;
        let encapsulated = encapsulate(&pair.encapsulation_key)?;
        assert_eq!(
            format!("{encapsulated:?}"),
            "Encapsulated { ciphertext: <1088 bytes>, shared_secret: <redacted> }"
        );
        Ok(())
    }

    /// Compiles only while the decapsulation key's bytes are a
    /// `Zeroizing` buffer, which wipes them when the key drops.
    #[test]
    fn decapsulation_key_bytes_are_zeroizing() -> Result<(), MlKemError> {
        fn bytes(key: &DecapsulationKey) -> &Zeroizing<[u8; DECAPSULATION_KEY_LEN]> {
            &key.bytes
        }
        let pair = generate()?;
        assert_eq!(bytes(&pair.decapsulation_key).len(), DECAPSULATION_KEY_LEN);
        Ok(())
    }
}
