//! MLKEM1024-P384 helpers a custody host calls when its platform runs no
//! ML-KEM-1024.
//!
//! No platform secure element supports the KEM, so an HPKE key is a 32-byte
//! seed the platform store encrypts (ADR-073 decision 7;
//! `17-persistence-and-storage.md` §17.8).
//!
//! A host stores the seed of each `"hpke-mlkem1024-p384"` key it generates
//! and answers the custody contract through these two functions:
//!
//! - [`mlkem1024p384_public_key`] gives the 1,665-byte public key that its
//!   `get_public_key` reports;
//! - [`mlkem1024p384_decapsulate`] runs the KEM's `Decaps` for its
//!   `decapsulate` and returns the 32-byte shared secret.
//!
//! The `PyO3`, napi-rs and `UniFFI` exports of the same names are thin
//! wrappers over these functions, so the three bridges share one argument
//! order, one set of checks and two error codes: `SCP-VALID-7005` for a seed
//! that is not 32 bytes or names no key, and `SCP-CRYPTO-4076`, the code every
//! custody reports for the same input, for an `enc` that is not 1,665 bytes or
//! whose P-384 part is not a point.
//!
//! [`mlkem1024p384_decapsulate`] checks `enc` before it touches the seed, and
//! returns the secret in a `Zeroizing` array. Each bridge then hands its host
//! one copy: `PyO3` builds `bytes` straight from that array; napi-rs and
//! `UniFFI` take a `Vec`, which napi-rs copies into a JavaScript array and
//! `UniFFI` moves into a `RustBuffer` for the foreign side to copy, and that
//! `Vec` is freed without a wipe. That one unwiped heap copy per call is the
//! minimum those two generated bindings allow; the host wipes its own copy.

use scp_crypto::mlkem1024p384::{self as kem, MlKem1024P384Enc, MlKem1024P384PrivateKey};
use zeroize::Zeroizing;

use crate::error_codes as codes;

/// A rejected MLKEM1024-P384 host helper call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlKemHostError {
    /// A seed was malformed (`SCP-VALID-7005`).
    Validation(String),
    /// An `enc` was not 1,665 bytes or its P-384 part is not a point
    /// (`SCP-CRYPTO-4076`). Each bridge raises it in its crypto class, as
    /// the code's `SCP-CRYPTO` prefix names and as a custody's
    /// `PlatformError::InvalidEnc` is raised.
    InvalidEnc(String),
}

impl MlKemHostError {
    /// The error code a bridge reports for this error.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => codes::VALID_7005,
            Self::InvalidEnc(_) => codes::CRYPTO_4076,
        }
    }

    /// The error text, which never carries key material.
    #[must_use]
    pub fn message(&self) -> &str {
        match self {
            Self::Validation(m) | Self::InvalidEnc(m) => m,
        }
    }
}

impl std::fmt::Display for MlKemHostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for MlKemHostError {}

/// The key a 32-byte seed names.
fn key_of(seed: &[u8]) -> Result<MlKem1024P384PrivateKey, MlKemHostError> {
    if seed.len() != kem::SEED_LEN {
        return Err(MlKemHostError::Validation(format!(
            "seed must be {} bytes, got {}",
            kem::SEED_LEN,
            seed.len()
        )));
    }
    let mut owned = Zeroizing::new([0u8; kem::SEED_LEN]);
    owned.copy_from_slice(seed);
    MlKem1024P384PrivateKey::from_seed(&owned)
        .map_err(|e| MlKemHostError::Validation(format!("seed: {e}")))
}

/// The 1,665-byte public key of the MLKEM1024-P384 key whose seed is `seed`
/// (`09-security-model.md` §9.5, "Keys from seeds").
///
/// # Errors
///
/// [`MlKemHostError::Validation`] when `seed` is not 32 bytes or names no key
/// (probability below 2^-190).
pub fn mlkem1024p384_public_key(seed: &[u8]) -> Result<Vec<u8>, MlKemHostError> {
    Ok(key_of(seed)?.public_key().as_bytes().to_vec())
}

/// The KEM shared secret of `enc` under the key whose seed is `seed`.
///
/// `enc` is checked first: 1,665 bytes, its last 97 bytes an uncompressed
/// P-384 point (§9.5). The expanded key and its seed copy are wiped on drop.
///
/// # Errors
///
/// [`MlKemHostError::InvalidEnc`] for a malformed `enc`, checked before the
/// seed is read; [`MlKemHostError::Validation`] for a malformed `seed`.
pub fn mlkem1024p384_decapsulate(
    seed: &[u8],
    enc: &[u8],
) -> Result<Zeroizing<[u8; kem::SHARED_SECRET_LEN]>, MlKemHostError> {
    let enc =
        MlKem1024P384Enc::from_bytes(enc).map_err(|e| MlKemHostError::InvalidEnc(e.to_string()))?;
    let shared = kem::decapsulate(&key_of(seed)?, &enc);
    let mut out = Zeroizing::new([0u8; kem::SHARED_SECRET_LEN]);
    out.copy_from_slice(shared.as_bytes());
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    /// draft-ietf-hpke-pq-05 A.6.1 (spec 25 §25.43 Vector 154): the
    /// recipient seed `skRm` gives `pkRm`, and its `enc` decapsulates to the
    /// vector's shared secret. Fails if the helpers expand the seed another
    /// way or run another KEM.
    #[test]
    fn helpers_reproduce_the_a61_vector() {
        use scp_crypto::mlkem1024p384::testing as v;
        let seed = v::hex_bytes(v::SK_RM).unwrap();
        assert_eq!(
            mlkem1024p384_public_key(&seed).unwrap(),
            v::hex_bytes(v::PK_RM).unwrap()
        );
        let shared = mlkem1024p384_decapsulate(&seed, &v::hex_bytes(v::ENC).unwrap()).unwrap();
        assert_eq!(
            shared.as_slice(),
            v::hex_bytes(v::SHARED_SECRET).unwrap().as_slice()
        );
    }

    /// A seed of another length is `SCP-VALID-7005`; an `enc` of another
    /// length or with an off-curve P-384 part is `SCP-CRYPTO-4076`, and is
    /// refused before the seed is read, so a malformed seed beside it still
    /// reports the `enc`.
    #[test]
    fn malformed_inputs_report_their_own_codes() {
        use scp_crypto::mlkem1024p384::testing as v;
        let seed = v::hex_bytes(v::SK_RM).unwrap();
        let enc = v::hex_bytes(v::ENC).unwrap();
        for err in [
            mlkem1024p384_public_key(&seed[..31]).unwrap_err(),
            mlkem1024p384_decapsulate(&seed[..31], &enc).unwrap_err(),
        ] {
            assert_eq!(err.code(), codes::VALID_7005, "{err}");
        }
        let mut off_curve = enc.clone();
        let last = off_curve.len() - 1;
        off_curve[last] ^= 1;
        for err in [
            mlkem1024p384_decapsulate(&seed, &enc[..1664]).unwrap_err(),
            mlkem1024p384_decapsulate(&seed, &off_curve).unwrap_err(),
            mlkem1024p384_decapsulate(&seed[..31], &enc[..1664]).unwrap_err(),
        ] {
            assert_eq!(err.code(), codes::CRYPTO_4076, "{err}");
        }
    }
}
