//! Composite signing helpers a TypeScript custody host calls.
//!
//! A host whose key store runs no composite ML-DSA-87 + ECDSA P-384 signer
//! stores the 32-byte seed and answers `getPublicKey` and `signComposite`
//! through these exports (`09-security-model.md` §9.5,
//! `17-persistence-and-storage.md` §17.8).
//!
//! Each export wraps the function in `scp_ffi_common::callback_custody` that
//! the `PyO3` and `UniFFI` exports of the same name wrap, so the checks and
//! the error codes are the same in every binding.

use napi_derive::napi;
use scp_ffi_common::callback_custody as flow;

use crate::error::ScpNapiError;

/// The 2,689-byte public key of the composite signing key whose 32-byte seed
/// is `seed`.
///
/// A host that stores the seed answers `getPublicKey` with it
/// (`17-persistence-and-storage.md` §17.8). Wraps
/// `scp_ffi_common::callback_custody::composite_public_key_for_host`, as the
/// `PyO3` and `UniFFI` exports of the same name do.
///
/// # Errors
///
/// A custody error when `seed` is not 32 bytes or is all zero.
#[napi(js_name = "compositePublicKey")]
pub fn composite_public_key(seed: Vec<u8>) -> napi::Result<Vec<u8>> {
    let seed = zeroize::Zeroizing::new(seed);
    flow::composite_public_key_for_host(&seed).map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

/// The 4,732-byte signature field of the composite key whose seed is `seed`
/// over the whole `message` under the §9.5 context string `context`.
///
/// A host with no composite signer answers `sign_composite` with it
/// (`09-security-model.md` §9.5.1).
///
/// # Errors
///
/// A custody error for a malformed seed, a context string §9.5 does not
/// register, or the recovery context.
#[napi(js_name = "signWithCompositeSeed")]
pub fn sign_with_composite_seed(
    seed: Vec<u8>,
    message: Vec<u8>,
    context: String,
) -> napi::Result<Vec<u8>> {
    let seed = zeroize::Zeroizing::new(seed);
    flow::composite_sign_for_host(&seed, &message, &context)
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}
