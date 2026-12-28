//! Composite signing helpers a Python custody host calls.
//!
//! A host whose key store runs no composite ML-DSA-87 + ECDSA P-384 signer
//! stores the 32-byte seed and answers `get_public_key` and `sign_composite`
//! through these exports (`09-security-model.md` §9.5,
//! `17-persistence-and-storage.md` §17.8).
//!
//! Each export wraps the function in `scp_ffi_common::callback_custody` that
//! the napi-rs and `UniFFI` exports of the same name wrap, so the checks and
//! the error codes are the same in every binding.

use pyo3::prelude::*;
use pyo3::types::PyBytes;

/// The 2,689-byte public key of the composite signing key whose 32-byte seed
/// is `seed`.
///
/// A host that stores the seed answers `get_public_key` with it
/// (`17-persistence-and-storage.md` §17.8). Wraps
/// `scp_ffi_common::callback_custody::composite_public_key_for_host`, as the
/// napi-rs and `UniFFI` exports of the same name do.
///
/// The seed accepts `bytes` or `bytearray`; the Rust copy is wiped.
///
/// # Errors
///
/// A custody error when `seed` is not 32 bytes or is all zero.
#[pyfunction]
#[pyo3(name = "composite_public_key")]
pub fn py_composite_public_key(py: Python<'_>, seed: Vec<u8>) -> PyResult<Bound<'_, PyBytes>> {
    let seed = zeroize::Zeroizing::new(seed);
    let public = scp_ffi_common::callback_custody::composite_public_key_for_host(&seed)
        .map_err(crate::error::ScpPyError::from)?;
    Ok(PyBytes::new(py, &public))
}

/// The 4,732-byte signature field of the composite key whose seed is `seed`
/// over the whole `message` under the §9.5 context string `context`.
///
/// A host with no composite signer answers `sign_composite` with it
/// (`09-security-model.md` §9.5.1). Wraps
/// `scp_ffi_common::callback_custody::composite_sign_for_host`.
///
/// # Errors
///
/// A custody error for a malformed seed, a context string §9.5 does not
/// register, or the recovery context.
#[pyfunction]
#[pyo3(name = "sign_with_composite_seed")]
pub fn py_sign_with_composite_seed<'py>(
    py: Python<'py>,
    seed: Vec<u8>,
    message: Vec<u8>,
    context: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let seed = zeroize::Zeroizing::new(seed);
    let field = scp_ffi_common::callback_custody::composite_sign_for_host(&seed, &message, context)
        .map_err(crate::error::ScpPyError::from)?;
    Ok(PyBytes::new(py, &field))
}

/// Registers the composite signing host helpers on `m`.
///
/// # Errors
///
/// Returns a `PyErr` if a function cannot be added to the module.
pub fn register_composite_host(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(py_composite_public_key, m)?)?;
    m.add_function(wrap_pyfunction!(py_sign_with_composite_seed, m)?)?;
    Ok(())
}
