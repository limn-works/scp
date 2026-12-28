//! MLKEM1024-P384 helpers a TypeScript custody host calls.
//!
//! No platform key store it reaches runs the KEM (ADR-073 decision 7;
//! `17-persistence-and-storage.md` §17.8).
//!
//! Each export wraps the function of the same name in
//! `scp_ffi_common::mlkem1024p384_host`, as the `PyO3` and `UniFFI` exports
//! do, so the argument order, the checks and the error codes
//! (`SCP-VALID-7005` for a seed, `SCP-CRYPTO-4076` for an `enc`) are the same
//! in every binding.
//!
//! What is wiped: the seed `Vec` napi-rs builds from the JavaScript array
//! (`Zeroizing`), and the helper's own secret array. What is not: napi-rs
//! copies the JavaScript seed array into that `Vec` with no wipe of its
//! scratch, and the returned secret is one plain `Vec` that napi-rs copies
//! into a new JavaScript array and then frees unwiped. The host wipes its own
//! arrays.

use napi_derive::napi;
use scp_ffi_common::mlkem1024p384_host::{self as shared, MlKemHostError};
use zeroize::Zeroizing;

use crate::error::ScpNapiError;

fn napi_error(e: MlKemHostError) -> napi::Error {
    let code = e.code().to_owned();
    napi::Error::from(match e {
        MlKemHostError::Validation(message) => ScpNapiError::Validation { message, code },
        MlKemHostError::InvalidEnc(message) => ScpNapiError::Crypto { message, code },
    })
}

/// The 1,665-byte public key of the MLKEM1024-P384 key whose 32-byte seed is
/// `seed`, for a custody's `getPublicKey`.
///
/// # Errors
///
/// `SCP-VALID-7005` when `seed` is not 32 bytes or names no key.
#[napi(js_name = "mlkem1024p384PublicKey")]
pub fn mlkem1024p384_public_key(seed: Vec<u8>) -> napi::Result<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    shared::mlkem1024p384_public_key(&seed).map_err(napi_error)
}

/// The 32-byte KEM shared secret of `enc` under the MLKEM1024-P384 key whose
/// seed is `seed`, for a custody's `decapsulate`.
///
/// # Errors
///
/// `SCP-CRYPTO-4076` when `enc` is not 1,665 bytes or its P-384 part is not
/// a point, and `SCP-VALID-7005` when `seed` is malformed.
#[napi(js_name = "mlkem1024p384Decapsulate")]
pub fn mlkem1024p384_decapsulate(seed: Vec<u8>, enc: Vec<u8>) -> napi::Result<Vec<u8>> {
    let seed = Zeroizing::new(seed);
    Ok(shared::mlkem1024p384_decapsulate(&seed, &enc)
        .map_err(napi_error)?
        .to_vec())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use scp_crypto::mlkem1024p384::testing as v;

    /// The A.6.1 vector through the exports, and a short `enc` as an error.
    #[test]
    fn exports_reproduce_the_a61_vector() {
        let seed = v::hex_bytes(v::SK_RM).unwrap();
        assert_eq!(
            mlkem1024p384_public_key(seed.clone()).unwrap(),
            v::hex_bytes(v::PK_RM).unwrap()
        );
        let enc = v::hex_bytes(v::ENC).unwrap();
        assert_eq!(
            mlkem1024p384_decapsulate(seed.clone(), enc.clone()).unwrap(),
            v::hex_bytes(v::SHARED_SECRET).unwrap()
        );
        let err = mlkem1024p384_decapsulate(seed, enc[..1664].to_vec()).unwrap_err();
        assert!(err.reason.contains("SCP-CRYPTO-4076"), "{}", err.reason);
    }
}
