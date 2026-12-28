//! MLKEM1024-P384 helpers the Swift and Kotlin custody adapters call.
//!
//! No Apple or Android key store runs the KEM (ADR-073 decision 7;
//! `17-persistence-and-storage.md` §17.8).
//!
//! Each export wraps the function of the same name in
//! `scp_ffi_common::mlkem1024p384_host`, which the `PyO3` and napi-rs exports
//! wrap too, so every binding has one argument order, one set of checks and
//! the same error codes (`SCP-VALID-7005` for a seed, `SCP-CRYPTO-4076` for an
//! `enc`).
//!
//! What is wiped: the seed `Vec` uniffi lifts (`Zeroizing`), and the helper's
//! own secret array. What is not: the `RustBuffer` the foreign side lowered
//! the seed into, and the returned secret, one plain `Vec` that uniffi moves
//! into a `RustBuffer` which `rustbuffer_free` frees unwiped after the foreign
//! side copies it. The host wipes its own arrays.

use scp_ffi_common::mlkem1024p384_host::{self as shared, MlKemHostError};
use zeroize::Zeroizing;

use crate::bridge::ScpError;

fn scp_error(e: MlKemHostError) -> ScpError {
    let code = e.code().to_owned();
    match e {
        MlKemHostError::Validation(msg) => ScpError::Validation { msg, code },
        MlKemHostError::InvalidEnc(msg) => ScpError::Crypto { msg, code },
    }
}

/// The 1,665-byte public key of the MLKEM1024-P384 key whose 32-byte seed is
/// `seed`, for a custody's `get_public_key`.
///
/// # Errors
///
/// `SCP-VALID-7005` when `seed` is not 32 bytes or names no key.
#[uniffi::export]
pub fn mlkem1024p384_public_key(seed: Vec<u8>) -> Result<Vec<u8>, ScpError> {
    let seed = Zeroizing::new(seed);
    shared::mlkem1024p384_public_key(&seed).map_err(scp_error)
}

/// The 32-byte KEM shared secret of `enc` under the MLKEM1024-P384 key whose
/// seed is `seed`, for a custody's `decapsulate`.
///
/// # Errors
///
/// `SCP-CRYPTO-4076` when `enc` is not 1,665 bytes or its P-384 part is not
/// a point, and `SCP-VALID-7005` when `seed` is malformed.
#[uniffi::export]
pub fn mlkem1024p384_decapsulate(seed: Vec<u8>, enc: Vec<u8>) -> Result<Vec<u8>, ScpError> {
    let seed = Zeroizing::new(seed);
    Ok(shared::mlkem1024p384_decapsulate(&seed, &enc)
        .map_err(scp_error)?
        .to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_crypto::mlkem1024p384::testing as v;

    /// The A.6.1 vector through the exports, a short seed as
    /// `SCP-VALID-7005`, and a short `enc` as `SCP-CRYPTO-4076`.
    #[test]
    fn exports_reproduce_the_a61_vector() {
        let seed = v::hex_bytes(v::SK_RM).unwrap();
        assert_eq!(
            mlkem1024p384_public_key(seed.clone()).unwrap(),
            v::hex_bytes(v::PK_RM).unwrap()
        );
        assert_eq!(
            mlkem1024p384_decapsulate(seed, v::hex_bytes(v::ENC).unwrap()).unwrap(),
            v::hex_bytes(v::SHARED_SECRET).unwrap()
        );
        match mlkem1024p384_public_key(vec![0; 31]) {
            Err(ScpError::Validation { code, .. }) => assert_eq!(code, "SCP-VALID-7005"),
            other => panic!("expected SCP-VALID-7005, got {other:?}"),
        }
        match mlkem1024p384_decapsulate(v::hex_bytes(v::SK_RM).unwrap(), vec![0; 1664]) {
            Err(ScpError::Crypto { code, .. }) => assert_eq!(code, "SCP-CRYPTO-4076"),
            other => panic!("expected SCP-CRYPTO-4076, got {other:?}"),
        }
    }
}
