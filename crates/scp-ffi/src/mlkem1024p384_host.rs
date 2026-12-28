//! MLKEM1024-P384 helpers a Python custody host calls.
//!
//! No key store it reaches runs the KEM (ADR-073 decision 7;
//! `17-persistence-and-storage.md` §17.8).
//!
//! Each export wraps the function of the same name in
//! `scp_ffi_common::mlkem1024p384_host`, as the napi-rs and `UniFFI` exports
//! do, so the argument order, the checks and the error codes
//! (`SCP-VALID-7005` for a seed, `SCP-CRYPTO-4076` for an `enc`) are the same
//! in every binding.
//!
//! What is wiped: the seed `Vec` it extracts and the secret it computes
//! (`Zeroizing`); `bytes` is built straight from that secret, so no other
//! Rust copy exists. What is not: the returned `bytes` object. The seed accepts `bytes` or `bytearray`; a host that must wipe
//! it passes a `bytearray` and clears it.

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use scp_ffi_common::mlkem1024p384_host::{self as shared, MlKemHostError};
use zeroize::Zeroizing;

use crate::error::ScpPyError;

fn py_error(e: MlKemHostError) -> PyErr {
    let code = e.code().to_owned();
    PyErr::from(match e {
        MlKemHostError::Validation(message) => ScpPyError::ValidationError { message, code },
        MlKemHostError::InvalidEnc(message) => ScpPyError::CryptoError { message, code },
    })
}

/// The 1,665-byte public key of the MLKEM1024-P384 key whose 32-byte seed is
/// `seed`, for a custody's `get_public_key`.
///
/// # Errors
///
/// `SCP-VALID-7005` when `seed` is not 32 bytes or names no key.
#[pyfunction]
#[pyo3(name = "mlkem1024p384_public_key")]
pub fn py_mlkem1024p384_public_key(py: Python<'_>, seed: Vec<u8>) -> PyResult<Bound<'_, PyBytes>> {
    let seed = Zeroizing::new(seed);
    let public = shared::mlkem1024p384_public_key(&seed).map_err(py_error)?;
    Ok(PyBytes::new(py, &public))
}

/// The 32-byte KEM shared secret of `enc` under the MLKEM1024-P384 key whose
/// seed is `seed`, for a custody's `decapsulate`.
///
/// # Errors
///
/// `SCP-CRYPTO-4076` when `enc` is not 1,665 bytes or its P-384 part is not
/// a point, and `SCP-VALID-7005` when `seed` is malformed.
#[pyfunction]
#[pyo3(name = "mlkem1024p384_decapsulate")]
pub fn py_mlkem1024p384_decapsulate(
    py: Python<'_>,
    seed: Vec<u8>,
    enc: Vec<u8>,
) -> PyResult<Bound<'_, PyBytes>> {
    let seed = Zeroizing::new(seed);
    let shared = shared::mlkem1024p384_decapsulate(&seed, &enc).map_err(py_error)?;
    Ok(PyBytes::new(py, shared.as_slice()))
}

/// Registers the MLKEM1024-P384 host helpers on the `_scp_core` module.
///
/// # Errors
///
/// Returns a `PyErr` if a function cannot be added to the module.
pub fn register_mlkem1024p384_host(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(py_mlkem1024p384_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_mlkem1024p384_decapsulate, m)?)?;
    Ok(())
}
