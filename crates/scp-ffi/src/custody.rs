//! Enum dispatch for [`KeyCustody`] in the `PyO3` FFI bridge.
//!
//! The [`KeyCustody`] trait uses RPITIT (return-position `impl Trait` in trait),
//! which makes it NOT object-safe. This module provides [`FfiKeyCustody`], an
//! enum that wraps the concrete custody implementations used by the FFI bridge
//! and manually delegates each trait method to the active variant.
//!
//! # Variants
//!
//! - `InMemoryKeyCustody` — Test-harness nullifier. Keys exist only in memory
//!   and are lost when the process exits. Compiled ONLY under `scp-ffi`'s own
//!   `testing` feature, which is the sole place that forwards
//!   `scp-platform/testing` (ADR-062 §Decision 6); the variant does not exist
//!   in a shipped build.
//! - [`FileKeyCustody`] — Encrypted-at-rest key storage using Argon2id +
//!   AES-256-GCM. The default production custody for desktop/server platforms.
//!
//! See issue #323 and ADR-006.

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyBytes;
use scp_crypto::SignatureContext;
use scp_crypto::mlkem1024p384::KemSharedSecret;
use scp_crypto::signature_field::ScpSignature;
use scp_platform::error::PlatformError;
use scp_platform::file::FileKeyCustody;
#[cfg(feature = "testing")]
use scp_platform::testing::InMemoryKeyCustody;
use scp_platform::traits::{
    CustodyType, KeyCustody, KeyHandle, KeyType, Pseudonym, PublicKey, Signature,
};
use scp_platform::{
    CustodyProbe, IndexedSignature, KeyEventSignError, KeyEventSigner, ProbeSignature,
    SigningChange,
};

/// Enum dispatch wrapper for [`KeyCustody`] implementations used by the
/// `PyO3` FFI bridge.
///
/// Since [`KeyCustody`] uses RPITIT and is not object-safe, we cannot use
/// `Arc<dyn KeyCustody>`. Instead, this enum wraps the concrete types and
/// delegates each method to the active variant.
#[allow(clippy::large_enum_variant)]
pub enum FfiKeyCustody {
    /// Test-harness in-memory custody (nullifier). Keys are lost on process
    /// exit. Compiled only under `scp-ffi`'s `testing` feature, the sole
    /// place forwarding `scp-platform/testing` — absent from a shipped build.
    #[cfg(feature = "testing")]
    InMemory(InMemoryKeyCustody),
    /// Encrypted file-backed custody (Argon2id + AES-256-GCM).
    /// Production default for desktop/server platforms.
    File(FileKeyCustody),
    /// Caller-provided custody backed by a Python object implementing the
    /// `KeyCustodyProvider` protocol. Used by `identity_create_with_custody`
    /// to inject platform-specific key management (e.g. an OS keychain, a
    /// hardware token wrapper) without the private key material ever crossing
    /// the FFI boundary into Rust ownership (ADR-006).
    Callback(PyCallbackKeyCustody),
}

impl KeyEventSigner for FfiKeyCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        member: &KeyHandle,
        change: &SigningChange,
        context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.sign_change(member, change, context).await,
            Self::File(kc) => kc.sign_change(member, change, context).await,
            Self::Callback(kc) => kc.sign_change(member, change, context).await,
        }
    }

    async fn sign_probe(
        &self,
        member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.sign_probe(member, probe).await,
            Self::File(kc) => kc.sign_probe(member, probe).await,
            Self::Callback(kc) => kc.sign_probe(member, probe).await,
        }
    }
}

impl KeyCustody for FfiKeyCustody {
    async fn generate_keypair(&self, key_type: KeyType) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.generate_keypair(key_type).await,
            Self::File(kc) => kc.generate_keypair(key_type).await,
            Self::Callback(kc) => kc.generate_keypair(key_type).await,
        }
    }

    async fn generate_key_event_keypair(&self) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.generate_key_event_keypair().await,
            Self::File(kc) => kc.generate_key_event_keypair().await,
            Self::Callback(kc) => kc.generate_key_event_keypair().await,
        }
    }

    async fn generate_identity_keypair(&self) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.generate_identity_keypair().await,
            Self::File(kc) => kc.generate_identity_keypair().await,
            Self::Callback(kc) => kc.generate_identity_keypair().await,
        }
    }

    async fn sign(&self, key: &KeyHandle, data: &[u8]) -> Result<Signature, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.sign(key, data).await,
            Self::File(kc) => kc.sign(key, data).await,
            Self::Callback(kc) => kc.sign(key, data).await,
        }
    }

    async fn sign_composite(
        &self,
        key: &KeyHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.sign_composite(key, message, context).await,
            Self::File(kc) => kc.sign_composite(key, message, context).await,
            Self::Callback(kc) => kc.sign_composite(key, message, context).await,
        }
    }

    async fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.public_key(key).await,
            Self::File(kc) => kc.public_key(key).await,
            Self::Callback(kc) => kc.public_key(key).await,
        }
    }

    async fn destroy_key(&self, key: &KeyHandle) -> Result<(), PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.destroy_key(key).await,
            Self::File(kc) => kc.destroy_key(key).await,
            Self::Callback(kc) => kc.destroy_key(key).await,
        }
    }

    async fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> Result<KemSharedSecret, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.decapsulate(key, enc).await,
            Self::File(kc) => kc.decapsulate(key, enc).await,
            Self::Callback(kc) => kc.decapsulate(key, enc).await,
        }
    }

    async fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> Result<Pseudonym, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.derive_pseudonym(key, context_id).await,
            Self::File(kc) => kc.derive_pseudonym(key, context_id).await,
            Self::Callback(kc) => kc.derive_pseudonym(key, context_id).await,
        }
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> Result<Pseudonym, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => {
                kc.derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
                    .await
            }
            Self::File(kc) => {
                kc.derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
                    .await
            }
            Self::Callback(kc) => {
                kc.derive_rotatable_pseudonym(key, context_id, pseudonym_epoch)
                    .await
            }
        }
    }

    fn custody_type(&self, key: &KeyHandle) -> CustodyType {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.custody_type(key),
            Self::File(kc) => kc.custody_type(key),
            Self::Callback(kc) => kc.custody_type(key),
        }
    }

    async fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.generate_ephemeral_ed25519_seed().await,
            Self::File(kc) => kc.generate_ephemeral_ed25519_seed().await,
            Self::Callback(kc) => kc.generate_ephemeral_ed25519_seed().await,
        }
    }

    async fn import_ed25519_signing_key(
        &self,
        seed: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<KeyHandle, PlatformError> {
        match self {
            #[cfg(feature = "testing")]
            Self::InMemory(kc) => kc.import_ed25519_signing_key(seed).await,
            Self::File(kc) => kc.import_ed25519_signing_key(seed).await,
            Self::Callback(kc) => kc.import_ed25519_signing_key(seed).await,
        }
    }
}

// ---------------------------------------------------------------------------
// PyKeyCustodyProvider — object-safe shim over a Python callback object
//
// `KeyCustody` uses RPITIT and is NOT object-safe, so we cannot store a
// `Box<dyn KeyCustody>`. Instead this shim exposes the small set of raw
// byte/string operations the Python `KeyCustodyProvider` protocol defines,
// and the concrete `PyCallbackKeyCustody` below adapts those into the typed
// `KeyCustody` surface. Mirrors the UniFFI bridge's
// `KeyCustodyProvider` (object-safe, `#[async_trait]`) + `CallbackKeyCustody`
// (concrete `impl KeyCustody`) split. See ADR-006.
//
// Private key material never crosses into Rust ownership: every method
// re-acquires the GIL, calls the Python object, and translates the returned
// public bytes / opaque key-id strings. The Python implementation owns the
// secrets (e.g. an OS keychain handle).
// ---------------------------------------------------------------------------

/// Object-safe wrapper over a Python object implementing the
/// `KeyCustodyProvider` protocol (see `scp_sdk.scp.KeyCustodyProvider`).
///
/// Each async method runs on tokio's blocking pool: it re-acquires the GIL
/// there via [`Python::with_gil`], invokes the correspondingly-named Python
/// method, and extracts the result into an owned Rust type. A host call that
/// blocks (a keychain prompt, a slow token) therefore never blocks the
/// thread polling the custody future, so an actor's custody budget can fire
/// and other actors on that thread keep running. A caller that holds the
/// GIL while it blocks on one of these futures deadlocks against the pool
/// thread, so every bridge waits through `block_on_released`.
///
/// An exception whose `code` is `SCP-CRYPTO-4006` maps to
/// [`PlatformError::KeyNotFound`]; any other exception maps to
/// [`PlatformError::CustodyError`] carrying its code and text.
pub struct PyKeyCustodyProvider {
    /// The Python object exposing the custody methods. Held as a GIL-
    /// independent [`Py<PyAny>`] behind an `Arc`, so each call moves a clone
    /// onto the blocking pool without the GIL and re-binds it under a fresh
    /// GIL there.
    obj: Arc<Py<PyAny>>,
}

impl std::fmt::Debug for PyKeyCustodyProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PyKeyCustodyProvider([python])")
    }
}

impl PyKeyCustodyProvider {
    /// The Python method names the provider object MUST expose. Validated
    /// up-front by [`Self::validate`] so a malformed provider fails fast at
    /// the FFI boundary with a clear `ValidationError` rather than deep
    /// inside an async DID-creation flow.
    const REQUIRED_METHODS: [&'static str; 9] = [
        "sign",
        "sign_composite",
        "get_public_key",
        "destroy_key",
        "generate_keypair",
        "decapsulate",
        "derive_pseudonym",
        "derive_rotatable_pseudonym",
        "custody_type",
    ];

    /// Wraps a Python provider object, validating that it exposes every
    /// required callable method.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::CustodyError`] if any required method is
    /// missing or not callable.
    pub fn new(py: Python<'_>, obj: Py<PyAny>) -> Result<Self, PlatformError> {
        Self::validate(py, &obj)?;
        Ok(Self { obj: Arc::new(obj) })
    }

    /// Validates that `obj` exposes every method in [`Self::REQUIRED_METHODS`]
    /// as a callable attribute.
    fn validate(py: Python<'_>, obj: &Py<PyAny>) -> Result<(), PlatformError> {
        let bound = obj.bind(py);
        for name in Self::REQUIRED_METHODS {
            let attr = bound.getattr(name).map_err(|_| {
                PlatformError::CustodyError(format!(
                    "KeyCustodyProvider is missing the required method '{name}'"
                ))
            })?;
            if !attr.is_callable() {
                return Err(PlatformError::CustodyError(format!(
                    "KeyCustodyProvider attribute '{name}' is not callable"
                )));
            }
        }
        Ok(())
    }

    /// Calls `method_name(key_id)` on the Python object under a fresh GIL and
    /// extracts the result as `T`.
    fn call_str_blocking<T>(
        obj: &Py<PyAny>,
        method_name: &str,
        key_id: &str,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py>,
    {
        Python::with_gil(|py| {
            let result = obj
                .bind(py)
                .call_method1(method_name, (key_id,))
                .map_err(|e| Self::call_err(py, method_name, &e))?;
            result
                .extract::<T>()
                .map_err(|e| Self::type_err(method_name, &e))
        })
    }

    /// Calls `method_name(first, second)` with two Python `str` arguments on the
    /// Python object under a fresh GIL and extracts the result as `T`.
    fn call_str_str_blocking<T>(
        obj: &Py<PyAny>,
        method_name: &str,
        first: &str,
        second: &str,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py>,
    {
        Python::with_gil(|py| {
            let result = obj
                .bind(py)
                .call_method1(method_name, (first, second))
                .map_err(|e| Self::call_err(py, method_name, &e))?;
            result
                .extract::<T>()
                .map_err(|e| Self::type_err(method_name, &e))
        })
    }

    /// Calls `method_name(key_id, payload)` (payload as Python `bytes`) on the
    /// Python object under a fresh GIL and extracts the result as `T`.
    fn call_str_bytes_blocking<T>(
        obj: &Py<PyAny>,
        method_name: &str,
        key_id: &str,
        payload: &[u8],
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py>,
    {
        Python::with_gil(|py| {
            let bytes = PyBytes::new(py, payload);
            let result = obj
                .bind(py)
                .call_method1(method_name, (key_id, bytes))
                .map_err(|e| Self::call_err(py, method_name, &e))?;
            result
                .extract::<T>()
                .map_err(|e| Self::type_err(method_name, &e))
        })
    }

    /// Calls `method_name(key_id, payload, context)` (payload as Python
    /// `bytes`, context as a Python `str`) on the Python object under a fresh
    /// GIL and extracts the result as `T`. Used by `sign_composite`, whose
    /// context is the §9.5 registered string the signature binds.
    fn call_str_bytes_str_blocking<T>(
        obj: &Py<PyAny>,
        method_name: &str,
        key_id: &str,
        payload: &[u8],
        context: &str,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py>,
    {
        Python::with_gil(|py| {
            let bytes = PyBytes::new(py, payload);
            let result = obj
                .bind(py)
                .call_method1(method_name, (key_id, bytes, context))
                .map_err(|e| Self::call_err(py, method_name, &e))?;
            result
                .extract::<T>()
                .map_err(|e| Self::type_err(method_name, &e))
        })
    }

    /// Calls `method_name(key_id, payload, epoch)` (payload as Python `bytes`,
    /// epoch as a Python `int`) on the Python object under a fresh GIL and
    /// extracts the result as `T`. Used by the rotatable-pseudonym path, which
    /// must thread the epoch through to the provider so the provider performs
    /// the canonical v2 derivation itself (no bridge-side preimage synthesis).
    fn call_str_bytes_u64_blocking<T>(
        obj: &Py<PyAny>,
        method_name: &str,
        key_id: &str,
        payload: &[u8],
        epoch: u64,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py>,
    {
        Python::with_gil(|py| {
            let bytes = PyBytes::new(py, payload);
            let result = obj
                .bind(py)
                .call_method1(method_name, (key_id, bytes, epoch))
                .map_err(|e| Self::call_err(py, method_name, &e))?;
            result
                .extract::<T>()
                .map_err(|e| Self::type_err(method_name, &e))
        })
    }

    /// Calls `method_name(key_id)` for its side effect only, discarding the
    /// Python return value. Used for `destroy_key`, which returns `None`.
    fn call_str_void_blocking(
        obj: &Py<PyAny>,
        method_name: &str,
        key_id: &str,
    ) -> Result<(), PlatformError> {
        Python::with_gil(|py| {
            obj.bind(py)
                .call_method1(method_name, (key_id,))
                .map_err(|e| Self::call_err(py, method_name, &e))?;
            Ok(())
        })
    }

    /// Runs one host call on tokio's blocking pool and awaits it: the
    /// chokepoint every async custody method goes through, so no host call
    /// runs on the thread that polls the custody future. A caller that stops
    /// waiting (a custody budget firing) leaves the host call to finish on
    /// the pool.
    ///
    /// # Errors
    ///
    /// The host call's error, and [`PlatformError::CustodyError`] if the
    /// blocking task panics or is cancelled.
    async fn off_thread<T: Send + 'static>(
        &self,
        method_name: &'static str,
        call: impl FnOnce(&Py<PyAny>) -> Result<T, PlatformError> + Send + 'static,
    ) -> Result<T, PlatformError> {
        let obj = Arc::clone(&self.obj);
        tokio::task::spawn_blocking(move || call(&obj))
            .await
            .map_err(|e| {
                PlatformError::CustodyError(format!(
                    "KeyCustodyProvider.{method_name} {}",
                    if e.is_panic() {
                        "panicked"
                    } else {
                        "was cancelled"
                    }
                ))
            })?
    }

    /// `method_name(key_id)`, off the polling thread.
    async fn call_str<T>(
        &self,
        method_name: &'static str,
        key_id: String,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py> + Send + 'static,
    {
        self.off_thread(method_name, move |obj| {
            Self::call_str_blocking(obj, method_name, &key_id)
        })
        .await
    }

    /// `method_name(first, second)`, off the polling thread.
    async fn call_str_str<T>(
        &self,
        method_name: &'static str,
        first: &'static str,
        second: &'static str,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py> + Send + 'static,
    {
        self.off_thread(method_name, move |obj| {
            Self::call_str_str_blocking(obj, method_name, first, second)
        })
        .await
    }

    /// `method_name(key_id, payload)`, off the polling thread.
    async fn call_str_bytes<T>(
        &self,
        method_name: &'static str,
        key_id: String,
        payload: Vec<u8>,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py> + Send + 'static,
    {
        self.off_thread(method_name, move |obj| {
            Self::call_str_bytes_blocking(obj, method_name, &key_id, &payload)
        })
        .await
    }

    /// `method_name(key_id, payload, context)`, off the polling thread.
    async fn call_str_bytes_str<T>(
        &self,
        method_name: &'static str,
        key_id: String,
        payload: Vec<u8>,
        context: String,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py> + Send + 'static,
    {
        self.off_thread(method_name, move |obj| {
            Self::call_str_bytes_str_blocking(obj, method_name, &key_id, &payload, &context)
        })
        .await
    }

    /// `method_name(key_id, payload, epoch)`, off the polling thread.
    async fn call_str_bytes_u64<T>(
        &self,
        method_name: &'static str,
        key_id: String,
        payload: Vec<u8>,
        epoch: u64,
    ) -> Result<T, PlatformError>
    where
        T: for<'py> pyo3::FromPyObject<'py> + Send + 'static,
    {
        self.off_thread(method_name, move |obj| {
            Self::call_str_bytes_u64_blocking(obj, method_name, &key_id, &payload, epoch)
        })
        .await
    }

    /// `method_name(key_id)` for its side effect, off the polling thread.
    async fn call_str_void(
        &self,
        method_name: &'static str,
        key_id: String,
    ) -> Result<(), PlatformError> {
        self.off_thread(method_name, move |obj| {
            Self::call_str_void_blocking(obj, method_name, &key_id)
        })
        .await
    }

    /// Maps a provider exception through the shared host-failure mapping: a
    /// `code` attribute of `SCP-CRYPTO-4006` (the code of
    /// `scp_sdk.KeyNotFoundError`) is [`PlatformError::KeyNotFound`], and
    /// anything else is a custody error carrying its code and text.
    fn call_err(py: Python<'_>, method_name: &str, e: &PyErr) -> PlatformError {
        scp_ffi_common::custody_parse::host_failure(
            method_name,
            Self::exc_code(py, e).as_deref(),
            &e.to_string(),
        )
    }

    /// The raised exception's `code` attribute, when it is a string.
    fn exc_code(py: Python<'_>, e: &PyErr) -> Option<String> {
        e.value(py)
            .getattr("code")
            .ok()
            .and_then(|c| c.extract::<String>().ok())
    }

    /// A result that did not extract. A derive method's error names the
    /// shape it must return, since the retired `(public_key, key_id)`
    /// tuple is the usual mistake.
    fn type_err(method_name: &str, e: &PyErr) -> PlatformError {
        let expected = match method_name {
            "derive_pseudonym" | "derive_rotatable_pseudonym" => {
                " (expected bytes: the 33-byte compressed P-256 pseudonym point)"
            }
            "get_public_key" => {
                " (expected an object with key_type, public_key and role attributes, \
                 such as scp_sdk.CustodyPublicKey)"
            }
            _ => "",
        };
        PlatformError::CustodyError(format!(
            "KeyCustodyProvider.{method_name} returned an unexpected type{expected}: {e}"
        ))
    }
}

// ---------------------------------------------------------------------------
// PyCallbackKeyCustody — concrete `KeyCustody` adapter over a Python provider
//
// Bridges the gap between scp-platform's `KeyCustody` trait (RPITIT, not
// object-safe) and the object-safe `PyKeyCustodyProvider`. Mirrors the UniFFI
// bridge's `CallbackKeyCustody`. Translates the typed scp-platform API
// (KeyHandle / ScpSignature / PublicKey / KemSharedSecret) to/from the provider's
// raw byte and opaque-string protocol. See ADR-006.
// ---------------------------------------------------------------------------

/// Concrete [`KeyCustody`] adapter delegating to a [`PyKeyCustodyProvider`].
///
/// The provider returns:
/// - `generate_keypair(key_type: str, role: str) -> str` — a key id: the
///   canonical decimal form of a `u64`, as `str(n)` writes it (no sign, no
///   leading zero, no whitespace), which
///   [`parse_handle`](scp_ffi_common::custody_parse::parse_handle) enforces
///   (`SCP-CRYPTO-4060` otherwise). `key_type` is `"ed25519"`,
///   `"composite-signing"` or `"hpke-mlkem1024-p384"`
///   (`scp_sdk.CustodyKeyType`), and `role` is
///   `"identity"` (the only pseudonym-derivation source) or `"operational"`
///   (`scp_sdk.CustodyKeyRole`). The host records `role` and reports it from
///   `get_public_key` for the key's lifetime; the bridge refuses and destroys
///   a key whose reported type or role differs. The host never reuses a key
///   id: an id it returns here names no other key for the host's lifetime,
///   even after that key is destroyed.
/// - `sign(key_id: str, message: bytes) -> bytes` — a 64-byte Ed25519
///   signature over `message`, which the bridge verifies strictly under the
///   key's registered public key. No other key type reaches it.
/// - `sign_composite(key_id: str, message: bytes, context: str) -> bytes` —
///   the 4,732-byte composite ML-DSA-87 + ECDSA P-384 signature field of a
///   `"composite-signing"` key over the whole `message` under `context`, the
///   §9.5 registered string (`""` for MLS content, `"SCP-ACTIVE-SIGNATURE-V1"`
///   and the like). The bridge verifies it under the key's registered public
///   key before returning it. A host with no composite signer of its own
///   stores the key's 32-byte seed and answers through
///   `scp_sdk.composite_public_key` and `scp_sdk.sign_with_composite_seed`
///   (`09-security-model.md` §9.5.1). No other key type reaches it.
/// - `get_public_key(key_id: str) -> scp_sdk.CustodyPublicKey` — an object
///   whose `key_type` attribute is the key's type (as above), whose
///   `public_key` attribute is its public key, exactly 32 bytes (Ed25519),
///   2,689 (`"composite-signing"`, the composite encoding) or 1,665
///   (`"hpke-mlkem1024-p384"`, the KEM's encoding), and whose `role` attribute is the
///   role `generate_keypair` minted it in. The bridge refuses any other
///   length, any type or role name outside the two `Literal`s, and an answer
///   that disagrees with the type and role it recorded when it minted the
///   key (ADR-021, SCP-345). A host holds no key-event key: the bridge
///   refuses every key-event operation before any host call
///   (`17-persistence-and-storage.md` §17.8).
/// - Any method raises `scp_sdk.KeyNotFoundError`, or any exception whose
///   `code` is `SCP-CRYPTO-4006`, for a key id the host does not hold; the
///   bridge reports it as `KeyNotFound`. Any other exception is a custody
///   error (`SCP-CRYPTO-4060`) carrying its code and text.
/// - `destroy_key(key_id: str) -> None`.
/// - `decapsulate(key_id: str, enc: bytes) -> bytes` — the 32-byte KEM
///   shared secret of an `"hpke-mlkem1024-p384"` key; `enc` is 1,665 bytes
///   whose P-384 part the bridge already validated. A host with no KEM of its
///   own stores the key's 32-byte seed and answers through
///   `scp_sdk.mlkem1024p384_public_key` and `scp_sdk.mlkem1024p384_decapsulate`
///   (ADR-073 decision 7).
/// - `derive_pseudonym(key_id: str, context_id: bytes) -> bytes` — the 33-byte
///   compressed P-256 pseudonym point and nothing else; a pseudonym has no
///   private key, so the host stores nothing (ADR-021's 2026-09-29
///   amendment). Bytes that are not such a point fail with `SCP-IDENT-1055`.
/// - `derive_rotatable_pseudonym(key_id: str, context_id: bytes,
///   pseudonym_epoch: int) -> bytes` — the v2 point, checked as above. The
///   provider performs the canonical v2 derivation (HMAC key is the
///   private-derived `pseudonym_secret`, domain `"scp-pseudonym-v2"`); the
///   bridge does NOT synthesize the preimage.
/// - `custody_type(key_id: str) -> str` — `"hardware"` / `"software"` /
///   `"in_memory"`.
pub struct PyCallbackKeyCustody {
    provider: PyKeyCustodyProvider,
    /// The type, public key and role of each handle this adapter minted or
    /// resolved through the host's structured `get_public_key`.
    registry: scp_ffi_common::callback_custody::CallbackKeyRegistry,
}

/// The attributes of a host's `get_public_key` answer
/// (`scp_sdk.CustodyPublicKey`), before the type and role names are parsed.
#[derive(FromPyObject)]
struct PyHostPublicKey {
    #[pyo3(attribute)]
    key_type: String,
    #[pyo3(attribute)]
    public_key: Vec<u8>,
    #[pyo3(attribute)]
    role: String,
}

impl PyKeyCustodyProvider {
    /// `get_public_key(key_id)` as the typed answer the shared flows take.
    /// A type or role name outside the host contract is a custody error.
    async fn host_public_key(
        &self,
        key_id: String,
    ) -> Result<scp_ffi_common::callback_custody::HostPublicKey, PlatformError> {
        let answer = self
            .call_str::<PyHostPublicKey>("get_public_key", key_id)
            .await?;
        scp_ffi_common::callback_custody::HostPublicKey::from_names(
            "get_public_key",
            &answer.key_type,
            answer.public_key,
            &answer.role,
        )
    }

    /// `generate_keypair(key_type, role)`, passing the contract's names.
    async fn host_generate(
        &self,
        key_type: KeyType,
        role: scp_platform::KeyRole,
    ) -> Result<String, PlatformError> {
        self.call_str_str("generate_keypair", key_type.as_str(), role.as_str())
            .await
    }
}

impl KeyEventSigner for PyCallbackKeyCustody {
    type Member = KeyHandle;

    async fn sign_change(
        &self,
        _member: &KeyHandle,
        change: &SigningChange,
        _context: SignatureContext,
    ) -> Result<IndexedSignature, KeyEventSignError> {
        // Stub — see PQ-012: a host-callback custody signs no key event.
        scp_ffi_common::callback_custody::sign_change(change)
    }

    async fn sign_probe(
        &self,
        _member: &KeyHandle,
        probe: &CustodyProbe,
    ) -> Result<ProbeSignature, KeyEventSignError> {
        // Stub — see PQ-012: a host-callback custody signs no key event.
        scp_ffi_common::callback_custody::sign_probe(probe)
    }
}

impl std::fmt::Debug for PyCallbackKeyCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PyCallbackKeyCustody([python])")
    }
}

impl PyCallbackKeyCustody {
    /// Wraps a validated [`PyKeyCustodyProvider`] over `registry`, which
    /// holds the adapter's custody records. Production passes
    /// [`CallbackKeyRegistry::recorded`] over the instance storage, so every
    /// handle resolves against its record and the host's word never types a
    /// key (ADR-021, SCP-345).
    ///
    /// [`CallbackKeyRegistry::recorded`]: scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded
    #[must_use]
    pub const fn new(
        provider: PyKeyCustodyProvider,
        registry: scp_ffi_common::callback_custody::CallbackKeyRegistry,
    ) -> Self {
        Self { provider, registry }
    }

    /// The custody namespace this adapter's records live under, which the
    /// identity's callback custody entry stores (spec §17.3).
    #[must_use]
    pub const fn namespace(&self) -> [u8; 16] {
        self.registry.namespace()
    }
}

impl KeyCustody for PyCallbackKeyCustody {
    // The shared flows in `scp_ffi_common::callback_custody` hold every
    // key-type, length, role and signature rule; each closure is one
    // provider call on tokio's blocking pool (`PyKeyCustodyProvider::off_thread`). Every
    // entry point resolves a handle against its custody record, and checks the
    // host's `get_public_key` answer against it.
    async fn generate_keypair(&self, key_type: KeyType) -> Result<KeyHandle, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::generate_operational(
            &self.registry,
            key_type,
            |key_type, role| p.host_generate(key_type, role),
            |key_id| p.host_public_key(key_id),
            |key_id| p.call_str_void("destroy_key", key_id),
        )
        .await
    }

    async fn generate_key_event_keypair(&self) -> Result<KeyHandle, PlatformError> {
        // Stub — see PQ-012: a host-callback custody mints no key-event key.
        scp_ffi_common::callback_custody::generate_key_event()
    }

    async fn generate_identity_keypair(&self) -> Result<KeyHandle, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::generate_identity(
            &self.registry,
            |key_type, role| p.host_generate(key_type, role),
            |key_id| p.host_public_key(key_id),
            |key_id| p.call_str_void("destroy_key", key_id),
        )
        .await
    }

    async fn sign(&self, key: &KeyHandle, data: &[u8]) -> Result<Signature, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::sign(
            &self.registry,
            key,
            data,
            |key_id, data| p.call_str_bytes("sign", key_id, data),
            |key_id| p.host_public_key(key_id),
        )
        .await
    }

    async fn sign_composite(
        &self,
        key: &KeyHandle,
        message: &[u8],
        context: SignatureContext,
    ) -> Result<ScpSignature, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::sign_composite(
            &self.registry,
            key,
            message,
            context,
            |key_id, data, context| p.call_str_bytes_str("sign_composite", key_id, data, context),
            |key_id| p.host_public_key(key_id),
        )
        .await
    }

    async fn public_key(&self, key: &KeyHandle) -> Result<PublicKey, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::public_key(&self.registry, key, |key_id| {
            p.host_public_key(key_id)
        })
        .await
    }

    async fn destroy_key(&self, key: &KeyHandle) -> Result<(), PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::destroy_key(&self.registry, key, |key_id| {
            p.call_str_void("destroy_key", key_id)
        })
        .await
    }

    async fn decapsulate(
        &self,
        key: &KeyHandle,
        enc: &[u8],
    ) -> Result<KemSharedSecret, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::decapsulate(
            &self.registry,
            key,
            enc,
            |key_id, enc| p.call_str_bytes("decapsulate", key_id, enc),
            |key_id| p.host_public_key(key_id),
        )
        .await
    }

    async fn derive_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
    ) -> Result<Pseudonym, PlatformError> {
        let p = &self.provider;
        scp_ffi_common::callback_custody::derive_pseudonym(
            &self.registry,
            key,
            None,
            |key_id| p.call_str_bytes("derive_pseudonym", key_id, context_id.to_vec()),
            |key_id| p.host_public_key(key_id),
        )
        .await
    }

    async fn derive_rotatable_pseudonym(
        &self,
        key: &KeyHandle,
        context_id: &[u8],
        pseudonym_epoch: u64,
    ) -> Result<Pseudonym, PlatformError> {
        // Canonical v2 recipe (spec §9.10.4.A / §9.10.4.1): the HMAC key is the
        // private-derived `pseudonym_secret` (HKDF over the identity private
        // seed), NEVER the public key. The provider performs the canonical
        // derivation itself — seed = HMAC-SHA256(pseudonym_secret, context_id ||
        // BE64(pseudonym_epoch) || "scp-pseudonym-v2"); d =
        // seed_to_scalar("SCP-PSEUDONYM-P256-V1", seed), returned as the 33-byte
        // compressed P-256 point. The epoch is passed through directly
        // rather than synthesized into the context_id bridge-side, so the v1
        // platform adapter does not re-append its own "scp-pseudonym" domain
        // separator (which would corrupt the v2 domain). Mirrors the UniFFI /
        // napi CallbackKeyCustody contract.
        let p = &self.provider;
        scp_ffi_common::callback_custody::derive_pseudonym(
            &self.registry,
            key,
            Some(pseudonym_epoch),
            |key_id| {
                p.call_str_bytes_u64(
                    "derive_rotatable_pseudonym",
                    key_id,
                    context_id.to_vec(),
                    pseudonym_epoch,
                )
            },
            |key_id| p.host_public_key(key_id),
        )
        .await
    }

    fn custody_type(&self, key: &KeyHandle) -> CustodyType {
        // Sync query; on any provider error fall back to the most conservative
        // classification (InMemory) rather than panicking across the FFI
        // boundary — matches the UniFFI adapter's lenient mapping.
        // A sync trait method cannot await the blocking pool, so this one
        // host call takes the GIL on the calling thread.
        let type_str: Result<String, _> = PyKeyCustodyProvider::call_str_blocking(
            &self.provider.obj,
            "custody_type",
            &key.id().to_string(),
        );
        match type_str.as_deref() {
            Ok("hardware") => CustodyType::Hardware,
            Ok("software" | "software_biometric") => CustodyType::Software,
            _ => CustodyType::InMemory,
        }
    }

    async fn generate_ephemeral_ed25519_seed(
        &self,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, PlatformError> {
        // Generate the pre-rotation seed LOCALLY via OsRng — the bytes never
        // traverse the consumer's `KeyCustodyProvider` callback. The bridge
        // hands them straight to a `PreRotationCustody` instance (ADR-003
        // §4b). This is what makes identity CREATION work with callback
        // custody (the operational keys live in the provider; only the
        // pre-rotation seed is minted locally). Mirrors the UniFFI
        // `CallbackKeyCustody` contract.
        //
        // Storage-isolation status: type-level isolation holds (the seed
        // never enters the operational provider); substrate isolation
        // depends on the `PreRotationCustody` backend, and no such backend
        // ships — the only implementation is the `testing`-gated
        // `InMemoryPreRotationCustody` nullifier, so a shipped build fails
        // closed with `SCP-IDENT-1100` instead (#1729 / RFC #2130 track the
        // real backends). HSM-bound platforms should route platform-CSPRNG
        // bytes directly into a `PreRotationCustody`, bypassing `KeyCustody`.
        use rand::RngCore;
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        Ok(seed)
    }

    async fn import_ed25519_signing_key(
        &self,
        seed: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<KeyHandle, PlatformError> {
        // Migration installs the revealed pre-rotation private bytes as the
        // NEW identity `#0` key, in the identity role. The `KeyCustodyProvider` callback protocol
        // has no "import a known seed → handle" method (only
        // `generate_keypair`, which mints a fresh random key), so this MUST
        // surface a clear error rather than failing deeper in the migration
        // flow. Identity CREATION via callback custody is unaffected — it
        // routes the pre-rotation seed through `PreRotationCustody`, never
        // touching the consumer callback. Mirrors the UniFFI contract.
        let _ = seed;
        Err(PlatformError::Unsupported(
            "callback KeyCustodyProvider cannot import pre-rotation seed bytes \
             (no import method on the protocol); identity creation is unaffected",
        ))
    }
}

// ---------------------------------------------------------------------------
// Composite signing helpers for a host with no composite signer
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Key-event signing for SDK test harnesses (`testing` only)
// ---------------------------------------------------------------------------

/// A key-event seed held in Rust memory, which an SDK test harness signs key
/// events with. A test facility: absent from a production build, where a
/// host-callback custody holds no key-event key (§17.8).
#[cfg(feature = "testing")]
#[pyclass(name = "TestingKeyEventSeed", frozen)]
pub struct PyTestingKeyEventSeed {
    seed: scp_ffi_common::callback_custody::TestingKeyEventSeed,
}

#[cfg(feature = "testing")]
#[pymethods]
impl PyTestingKeyEventSeed {
    /// The public key: 2,689 bytes (composite) or 48 (recovery).
    #[getter]
    fn public_key<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.seed.public_key())
    }

    /// `"composite"` or `"recovery"`.
    #[getter]
    const fn kind(&self) -> &'static str {
        self.seed.kind().as_str()
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.seed)
    }
}

/// A fresh key-event seed of `kind` (`"composite"` or `"recovery"`), held in
/// Rust memory.
///
/// # Errors
///
/// A custody error for an unknown kind or a failed random source.
#[cfg(feature = "testing")]
#[pyfunction]
#[pyo3(name = "testing_key_event_seed_generate")]
pub fn py_testing_key_event_seed_generate(kind: &str) -> PyResult<PyTestingKeyEventSeed> {
    Ok(PyTestingKeyEventSeed {
        seed: scp_ffi_common::callback_custody::TestingKeyEventSeed::generate(kind)
            .map_err(crate::error::ScpPyError::from)?,
    })
}

/// The signature of `seed` over the whole §9.5.1 `preimage` under the §9.5
/// context string `context`.
///
/// # Errors
///
/// A custody error for an unregistered context or one the seed's kind does
/// not sign under.
#[cfg(feature = "testing")]
#[pyfunction]
#[pyo3(name = "testing_sign_key_event")]
pub fn py_testing_sign_key_event<'py>(
    py: Python<'py>,
    seed: &PyTestingKeyEventSeed,
    preimage: Vec<u8>,
    context: &str,
) -> PyResult<Bound<'py, PyBytes>> {
    let signature = seed
        .seed
        .sign(&preimage, context)
        .map_err(crate::error::ScpPyError::from)?;
    Ok(PyBytes::new(py, &signature))
}

/// Registers the testing key-event exports on `m`.
///
/// # Errors
///
/// Returns a `PyErr` if a class or function cannot be added to the module.
#[cfg(feature = "testing")]
pub fn register_testing_key_event(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyTestingKeyEventSeed>()?;
    m.add_function(wrap_pyfunction!(py_testing_key_event_seed_generate, m)?)?;
    m.add_function(wrap_pyfunction!(py_testing_sign_key_event, m)?)?;
    Ok(())
}

/// A stdlib-only fake Python `KeyCustodyProvider`, shared by this module's
/// tests and the `context` bridge tests.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod test_fakes {
    use pyo3::types::PyModule;

    use super::*;

    /// Python source for a fake `KeyCustodyProvider` using ONLY the stdlib
    /// (`hashlib`/`hmac`), no `PyNaCl`/cryptography. Every key's seed is
    /// `SHA-256(key_id)`. An Ed25519 key reports its real RFC 8032 public key.
    /// A composite signing key stores that seed and answers `get_public_key`
    /// and `sign_composite` through the bridge's `composite_public_key` and
    /// `sign_with_composite_seed`, as a host with no composite signer does
    /// (§17.8); the bridge verifies every host signature. A pseudonym IS a real
    /// P-256 point, since the bridge validates it, so the fake runs the
    /// §9.10.4 seed-to-scalar step over its context seed and multiplies with
    /// a compact affine P-256; it stores nothing for it. An unknown key id
    /// raises `KeyNotFoundError`, an exception whose `code` is
    /// `SCP-CRYPTO-4006`, as `scp_sdk.KeyNotFoundError` is.
    /// `fault` makes one path misbehave in one named way: a 32-byte legacy
    /// pseudonym (`legacy32`), the retired `(point, key_id)` tuple (`tuple`),
    /// the §25.19 Vector 30 v1 point for every v1 derive (`vector30`), a
    /// non-canonical key id from `generate_keypair` (`noncanonical_keypair`),
    /// junk bytes of the right length from `sign` and `sign_composite`
    /// (`junk_sig`), or either raising `ConnectionError` (`transport`) or a
    /// coded host error (`sign_4001`).
    const FAKE_PROVIDER_PY: &std::ffi::CStr = c"
import hashlib, hmac, types

class KeyNotFoundError(Exception):
    code = 'SCP-CRYPTO-4006'

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
     0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)

def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        lam = (3 * p[0] * p[0] - 3) * pow(2 * p[1], -1, P) % P
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (lam * lam - p[0] - q[0]) % P
    return (x, (lam * (p[0] - x) - p[1]) % P)

def mul(k, p):
    acc = None
    while k:
        if k & 1:
            acc = add(acc, p)
        p = add(p, p)
        k >>= 1
    return acc

Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
ED_D = -121665 * pow(121666, -1, Q) % Q

def ed_add(p, q):
    t = ED_D * p[0] * q[0] * p[1] * q[1] % Q
    return ((p[0] * q[1] + q[0] * p[1]) * pow(1 + t, -1, Q) % Q,
            (p[1] * q[1] + p[0] * q[0]) * pow(1 - t, -1, Q) % Q)

def ed_mul(k, p):
    acc = (0, 1)
    while k:
        if k & 1:
            acc = ed_add(acc, p)
        p = ed_add(p, p)
        k >>= 1
    return acc

def ed_base():
    y = 4 * pow(5, -1, Q) % Q
    xx = (y * y - 1) * pow(ED_D * y * y + 1, -1, Q) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q:
        x = x * pow(2, (Q - 1) // 4, Q) % Q
    if x & 1:
        x = Q - x
    return (x, y)

ED_B = ed_base()

def ed_enc(p):
    return (p[1] | ((p[0] & 1) << 255)).to_bytes(32, 'little')

def ed_expand(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], 'little') & ((1 << 254) - 8) | (1 << 254)
    return a, h[32:]

def ed_public(seed):
    return ed_enc(ed_mul(ed_expand(seed)[0], ED_B))

def ed_sign(seed, m):
    a, prefix = ed_expand(seed)
    pub = ed_enc(ed_mul(a, ED_B))
    r = int.from_bytes(hashlib.sha512(prefix + m).digest(), 'little') % L
    big_r = ed_enc(ed_mul(r, ED_B))
    k = int.from_bytes(hashlib.sha512(big_r + pub + m).digest(), 'little') % L
    return big_r + ((r + k * a) % L).to_bytes(32, 'little')

def compressed(d):
    x, y = mul(d, G)
    return bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')

def seed_to_scalar(seed):
    okm, block, i = b'', b'', 1
    while len(okm) < 48:
        block = hmac.new(seed, block + b'SCP-PSEUDONYM-P256-V1' + bytes([i]), hashlib.sha256).digest()
        okm += block
        i += 1
    return int.from_bytes(okm[:48], 'big') % (N - 1) + 1

class HostError(Exception):
    def __init__(self, message, code):
        super().__init__(message)
        self.code = code

class FakeCustody:
    def __init__(self, fault=None):
        self._seeds = {}
        self._types = {}
        self._reported = {}
        self._roles = {}
        self._next = 1
        self._fault = fault
        self.calls = {}
        self.signed = []

    def _count(self, method):
        self.calls[method] = self.calls.get(method, 0) + 1

    def report_as(self, key_id, key_type):
        '''Reports `key_id` as `key_type` from now on, whatever it was minted as.'''
        self._reported[key_id] = key_type

    def generate_keypair(self, key_type, role):
        self._count('generate_keypair')
        kid = '007' if self._fault == 'noncanonical_keypair' else str(self._next)
        self._next += 1
        self._seeds[kid] = hashlib.sha256(kid.encode()).digest()
        self._types[kid] = key_type
        self._roles[kid] = role
        return kid

    def _seed(self, key_id):
        if key_id not in self._seeds:
            raise KeyNotFoundError(key_id)
        return self._seeds[key_id]

    def sign(self, key_id, message):
        self._count('sign')
        if self._fault == 'transport':
            raise ConnectionError('custody service unreachable')
        if self._fault == 'sign_4001':
            raise HostError('hsm offline', 'SCP-CRYPTO-4001')
        seed = self._seed(key_id)
        if self._fault == 'junk_sig':
            return bytes([0x22]) * 64
        return ed_sign(seed, bytes(message))

    def sign_composite(self, key_id, message, context):
        self._count('sign_composite')
        if self._fault == 'transport':
            raise ConnectionError('custody service unreachable')
        if self._fault == 'sign_4001':
            raise HostError('hsm offline', 'SCP-CRYPTO-4001')
        seed = self._seed(key_id)
        self.signed.append((bytes(message), context))
        if self._fault == 'junk_sig':
            return bytes([0x22]) * 4732
        import composite_host
        return composite_host.sign_with_composite_seed(seed, bytes(message), context)

    def get_public_key(self, key_id):
        # The role generate_keypair recorded.
        key_type, public_key = self._public(key_id)
        return types.SimpleNamespace(
            key_type=self._reported.get(key_id, key_type), public_key=public_key,
            role=self._roles[key_id])

    def _public(self, key_id):
        self._count('get_public_key')
        seed = self._seed(key_id)
        if self._types.get(key_id) == 'composite-signing':
            import composite_host
            return ('composite-signing', composite_host.composite_public_key(seed))
        return ('ed25519', ed_public(seed))

    def destroy_key(self, key_id):
        self._count('destroy_key')
        probe = getattr(self, 'probe', None)
        if probe is not None:
            probe(key_id)
        self._seeds.pop(key_id, None)
        self._roles.pop(key_id, None)

    def decapsulate(self, key_id, enc):
        self._count('decapsulate')
        return hmac.new(self._seed(key_id), bytes(enc), hashlib.sha256).digest()

    def _point(self, seed):
        if self._fault == 'legacy32':
            return hashlib.sha256(seed).digest()
        point = compressed(seed_to_scalar(seed))
        if self._fault == 'tuple':
            return (point, '1')
        return point

    def derive_pseudonym(self, key_id, context_id):
        self._count('derive_pseudonym')
        seed = hmac.new(self._seed(key_id), bytes(context_id), hashlib.sha256).digest()
        if self._fault == 'vector30':
            return bytes.fromhex(
                '0367e9d3809d6f9bc6854132aff27c2a399463bb516db76f844d79a7b0453c8f72')
        return self._point(seed)

    def derive_rotatable_pseudonym(self, key_id, context_id, pseudonym_epoch):
        # Canonical v2 preimage: context_id || BE64(epoch) || 'scp-pseudonym-v2'.
        # The bridge passes the epoch through unmodified and does NOT append the
        # v1 'scp-pseudonym' separator, so this provider owns the full recipe.
        self._count('derive_rotatable_pseudonym')
        preimage = bytes(context_id) + pseudonym_epoch.to_bytes(8, 'big') + b'scp-pseudonym-v2'
        return self._point(hmac.new(self._seed(key_id), preimage, hashlib.sha256).digest())

    def custody_type(self, key_id):
        return 'software'

class P256Custody(FakeCustody):
    '''An hpke-mlkem1024-p384 key stores its seed and answers through the
    bridge's MLKEM helpers.'''

    def __init__(self, fault=None):
        super().__init__(fault)
        self.decapsulated = []

    def _public(self, key_id):
        t = self._types.get(key_id)
        if t == 'hpke-mlkem1024-p384':
            self._count('get_public_key')
            import mlkem_host
            return (t, mlkem_host.mlkem1024p384_public_key(self._seed(key_id)))
        return super()._public(key_id)

    def decapsulate(self, key_id, enc):
        '''An hpke-mlkem1024-p384 key stores its 32-byte seed and decapsulates
        through the bridge's helper, as a host with no KEM of its own does.'''
        if self._types.get(key_id) != 'hpke-mlkem1024-p384':
            return super().decapsulate(key_id, enc)
        self._count('decapsulate')
        self.decapsulated.append(bytes(enc))
        import mlkem_host
        return mlkem_host.mlkem1024p384_decapsulate(self._seed(key_id), bytes(enc))

class BadP256Custody(P256Custody):
    '''Returns a 32-byte public key for an hpke-mlkem1024-p384 key and a
    composite signature field that does not verify.'''

    def _public(self, key_id):
        if self._types.get(key_id) == 'hpke-mlkem1024-p384':
            return ('hpke-mlkem1024-p384', bytes([7]) * 32)
        return super()._public(key_id)

    def sign_composite(self, key_id, message, context):
        field = bytearray(super().sign_composite(key_id, message, context))
        field[-1] ^= 1
        return bytes(field)

class WrongLengthCustody(P256Custody):
    '''Returns a wrong length from every host call the bridge checks: a
    33-byte KEM shared secret, a 72-byte Ed25519 signature, a
    4,731-byte composite signature, a 31-byte Ed25519 public key, and, after a composite key is generated, the
    public key of another seed for it.'''

    def __init__(self):
        super().__init__()
        self._served = set()

    def decapsulate(self, key_id, enc):
        return bytes([3]) * 33

    def sign(self, key_id, message):
        return bytes([5]) * 72

    def sign_composite(self, key_id, message, context):
        return super().sign_composite(key_id, message, context)[:-1]

    def _public(self, key_id):
        t = self._types.get(key_id)
        if t == 'ed25519':
            return ('ed25519', bytes([6]) * 31)
        if t == 'composite-signing':
            if key_id in self._served:
                import composite_host
                return (t, composite_host.composite_public_key(hashlib.sha256(b'other').digest()))
            self._served.add(key_id)
        return super()._public(key_id)
";

    /// Builds a `PyCallbackKeyCustody` over a fresh `FakeCustody(fault)`.
    pub fn fake_py_custody(fault: Option<&str>) -> PyCallbackKeyCustody {
        fake_py_custody_of(c"FakeCustody", fault)
    }

    /// Builds a `PyCallbackKeyCustody` over a fresh instance of the named
    /// class from [`FAKE_PROVIDER_PY`], passing `fault` when it is set.
    pub fn fake_py_custody_of(class: &std::ffi::CStr, fault: Option<&str>) -> PyCallbackKeyCustody {
        fake_py_host_of(class, fault).0
    }

    /// [`fake_py_custody`], also returning the `FakeCustody` object so a test
    /// can set attributes on it, such as the `probe` its `destroy_key` calls.
    pub fn fake_py_custody_and_host(fault: Option<&str>) -> (PyCallbackKeyCustody, Py<PyAny>) {
        fake_py_host_of(c"FakeCustody", fault)
    }

    /// A `PyKeyCustodyProvider` over a fresh `FakeCustody`, for a test that
    /// passes the provider itself rather than the custody built over it.
    pub fn fake_py_provider() -> PyKeyCustodyProvider {
        let (_, host) = fake_py_host_of(c"FakeCustody", None);
        Python::with_gil(|py| PyKeyCustodyProvider::new(py, host).expect("valid provider"))
    }

    /// Loads [`FAKE_PROVIDER_PY`] as the module `fake_custody`, so Python
    /// code can subclass its hosts with `from fake_custody import ...`, and
    /// installs the bridge's MLKEM1024-P384 helpers as the module
    /// `mlkem_host` its `P256Custody` imports and the bridge's composite
    /// signing helpers as the module `composite_host` every fake imports.
    pub fn fake_custody_module(py: Python<'_>) -> Bound<'_, PyModule> {
        let helpers = PyModule::new(py, "mlkem_host").expect("helper module");
        crate::mlkem1024p384_host::register_mlkem1024p384_host(&helpers)
            .expect("register the MLKEM1024-P384 helpers");
        let composite = PyModule::new(py, "composite_host").expect("helper module");
        register_composite_host(&composite).expect("register the composite helpers");
        let modules = py
            .import("sys")
            .and_then(|sys| sys.getattr("modules"))
            .expect("sys.modules");
        modules
            .set_item("mlkem_host", helpers)
            .expect("install mlkem_host");
        modules
            .set_item("composite_host", composite)
            .expect("install composite_host");
        PyModule::from_code(py, FAKE_PROVIDER_PY, c"fake_custody.py", c"fake_custody")
            .expect("fake provider module compiles")
    }

    /// A `PyCallbackKeyCustody` over a fresh `P256Custody`, which mints
    /// `hpke-mlkem1024-p384` keys and decapsulates through the bridge's
    /// helpers, also returning the host object so a test can read its
    /// `calls` counts.
    pub fn p256_py_custody_and_host() -> (PyCallbackKeyCustody, Py<PyAny>) {
        fake_py_host_of(c"P256Custody", None)
    }

    /// [`fake_py_custody_of`], also returning the host object.
    fn fake_py_host_of(
        class: &std::ffi::CStr,
        fault: Option<&str>,
    ) -> (PyCallbackKeyCustody, Py<PyAny>) {
        Python::with_gil(|py| {
            let module = fake_custody_module(py);
            let cls = module
                .getattr(class.to_str().expect("utf-8 class name"))
                .expect("fake provider class");
            let obj = fault
                .map_or_else(|| cls.call0(), |fault| cls.call1((fault,)))
                .expect("fake provider instance")
                .unbind();
            let provider =
                PyKeyCustodyProvider::new(py, obj.clone_ref(py)).expect("valid provider");
            (
                PyCallbackKeyCustody::new(
                    provider,
                    scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded_in_memory(),
                ),
                obj,
            )
        })
    }

    /// The fake's context seed for identity key id `key_id`, v1 or v2.
    pub fn fake_context_seed(key_id: u64, context_id: &[u8], epoch: Option<u64>) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        use sha2::{Digest, Sha256};
        let identity_seed = Sha256::digest(key_id.to_string().as_bytes());
        let mut preimage = context_id.to_vec();
        if let Some(epoch) = epoch {
            preimage.extend_from_slice(&epoch.to_be_bytes());
            preimage.extend_from_slice(b"scp-pseudonym-v2");
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&identity_seed)
            .expect("HMAC accepts any key length");
        mac.update(&preimage);
        mac.finalize().into_bytes().into()
    }

    /// How many calls to `method` reached the fake behind `custody`.
    pub fn fake_calls(custody: &PyCallbackKeyCustody, method: &str) -> usize {
        Python::with_gil(|py| {
            custody
                .provider
                .obj
                .bind(py)
                .getattr("calls")
                .and_then(|calls| calls.call_method1("get", (method, 0)))
                .and_then(|n| n.extract())
                .expect("fake call count")
        })
    }

    /// Drops `key_id` inside the fake itself, behind the adapter's back.
    pub fn fake_forget(custody: &PyCallbackKeyCustody, key_id: u64) {
        Python::with_gil(|py| {
            custody
                .provider
                .obj
                .bind(py)
                .call_method1("destroy_key", (key_id.to_string(),))
                .expect("fake destroy");
        });
    }

    /// The compressed pseudonym point the fake returns for a context seed.
    pub fn fake_pseudonym_point(context_seed: &[u8; 32]) -> [u8; 33] {
        scp_crypto::pseudonym::pseudonym_from_context_seed(context_seed).to_compressed()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::test_fakes::{
        fake_calls, fake_context_seed, fake_forget, fake_pseudonym_point, fake_py_custody,
        fake_py_custody_of,
    };
    use super::*;

    /// A `FfiKeyCustody::Callback` over a fresh instance of the named fake.
    fn fake_callback_custody_of(class: &std::ffi::CStr) -> FfiKeyCustody {
        FfiKeyCustody::Callback(fake_py_custody_of(class, None))
    }

    /// Builds a `FfiKeyCustody::Callback` wrapping a fresh fault-free fake.
    fn fake_callback_custody() -> FfiKeyCustody {
        FfiKeyCustody::Callback(fake_py_custody(None))
    }

    /// A `P256Custody` host object and a `PyCallbackKeyCustody` over it and
    /// `registry`.
    fn p256_over(
        registry: scp_ffi_common::callback_custody::CallbackKeyRegistry,
    ) -> (PyCallbackKeyCustody, Py<PyAny>) {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let host = super::test_fakes::fake_custody_module(py)
                .getattr("P256Custody")
                .and_then(|cls| cls.call0())
                .expect("P256Custody host")
                .unbind();
            let provider =
                PyKeyCustodyProvider::new(py, host.clone_ref(py)).expect("valid provider");
            (PyCallbackKeyCustody::new(provider, registry), host)
        })
    }

    /// The `(message, context)` pairs the fake host `host` was asked to sign.
    fn host_signed(host: &Py<PyAny>) -> Vec<(Vec<u8>, String)> {
        Python::with_gil(|py| host.bind(py).getattr("signed").and_then(|s| s.extract()))
            .expect("signed log")
    }

    /// A host-callback custody mints no key-event key and signs no change
    /// or probe: each is `Unsupported` with no host call
    /// (`17-persistence-and-storage.md` §17.8). A key-event record an
    /// earlier store holds refuses `sign` with no host call, even while the
    /// host reports that key as a composite signing key: the custody record,
    /// not the host's word, types a key.
    #[tokio::test]
    async fn key_events_are_refused_without_host_call() {
        let (custody, host) =
            p256_over(scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded_in_memory());
        assert!(matches!(
            custody.generate_key_event_keypair().await,
            Err(PlatformError::Unsupported(_))
        ));
        let change =
            scp_testing::conformance::key_custody::inception_change().expect("signing change");
        assert!(matches!(
            custody
                .sign_change(&KeyHandle::new(1), &change, SignatureContext::Root)
                .await,
            Err(KeyEventSignError::Unsupported(_))
        ));
        let probe = CustodyProbe::fresh().expect("probe nonce");
        assert!(matches!(
            custody.sign_probe(&KeyHandle::new(1), &probe).await,
            Err(KeyEventSignError::Unsupported(_))
        ));
        assert_eq!(fake_calls(&custody, "generate_keypair"), 0);
        assert_eq!(fake_calls(&custody, "sign_composite"), 0);

        let key_id: String = Python::with_gil(|py| {
            host.bind(py)
                .call_method1("generate_keypair", ("composite-signing", "operational"))
                .and_then(|id| id.extract())
        })
        .expect("host mint");
        let key = KeyHandle::new(key_id.parse().expect("numeric key id"));
        let registry =
            scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded_in_memory_holding(&[(
                key,
                KeyType::CompositeKeyEvent,
                scp_platform::KeyRole::Operational,
            )])
            .await
            .expect("record");
        let provider = Python::with_gil(|py| PyKeyCustodyProvider::new(py, host.clone_ref(py)))
            .expect("valid provider");
        let rebuilt = PyCallbackKeyCustody::new(provider, registry);
        let refused = rebuilt
            .sign_composite(&key, &[0x5a; 32], SignatureContext::Root)
            .await;
        assert!(
            matches!(
                refused,
                Err(PlatformError::WrongKeyType {
                    expected: KeyType::CompositeSigning,
                    actual: KeyType::CompositeKeyEvent,
                })
            ),
            "{refused:?}"
        );
        assert_eq!(
            fake_calls(&rebuilt, "sign_composite"),
            0,
            "the refusal makes no host call"
        );
    }

    /// The host's `sign_composite` receives the whole message and the §9.5 context
    /// string, and answers through `sign_with_composite_seed`; the field the
    /// bridge returns verifies over that message under that context and the
    /// key `get_public_key` reports, and not under another context.
    #[tokio::test]
    async fn ffi_custody_callback_composite_sign_passes_message_and_context() {
        let (custody, host) =
            p256_over(scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded_in_memory());
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("callback generate composite");
        let pk = custody.public_key(&handle).await.expect("public_key");
        assert_eq!(pk.as_bytes().len(), scp_crypto::composite::PUBLIC_KEY_LEN);
        let pk = scp_crypto::composite::CompositePublicKey::from_bytes(pk.as_bytes())
            .expect("composite key");
        let message = b"a whole preimage, never a digest".to_vec();
        let sig = custody
            .sign_composite(&handle, &message, SignatureContext::Active)
            .await
            .expect("composite sign");
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
        scp_crypto::composite::verify(&pk, &message, SignatureContext::Active, sig.signature())
            .expect("verifies under the context given");
        assert!(
            scp_crypto::composite::verify(&pk, &message, SignatureContext::Host, sig.signature())
                .is_err()
        );
        assert_eq!(
            host_signed(&host),
            vec![(message, "SCP-ACTIVE-SIGNATURE-V1".to_owned())]
        );
        // The recovery context belongs to SLH-DSA: refused before any host call.
        assert!(matches!(
            custody
                .sign_composite(&handle, b"m", SignatureContext::Recovery)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(fake_calls(&custody, "sign_composite"), 1);
        let enc = scp_testing::conformance::key_custody::test_helpers::mlkem1024p384_enc()
            .expect("an enc");
        assert!(matches!(
            custody.decapsulate(&handle, &enc).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning
            })
        ));
        custody.destroy_key(&handle).await.expect("destroy");
    }

    /// `composite_public_key` and `sign_with_composite_seed`, the exports a
    /// host with no composite signer calls, derive the key §9.5 names for
    /// the seed and sign under the context string given; a short seed, the
    /// all-zero seed and an unregistered context are refused.
    #[test]
    fn composite_host_exports_sign_with_the_seed_given() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let seed = [0x31u8; 32];
            let public = py_composite_public_key(py, seed.to_vec()).expect("public key");
            let public = scp_crypto::composite::CompositePublicKey::from_bytes(public.as_bytes())
                .expect("composite key");
            let field = py_sign_with_composite_seed(
                py,
                seed.to_vec(),
                b"msg".to_vec(),
                "SCP-HOST-SIGNATURE-V1",
            )
            .expect("sign");
            let field = ScpSignature::decode(field.as_bytes()).expect("signature field");
            scp_crypto::composite::verify(
                &public,
                b"msg",
                SignatureContext::Host,
                field.signature(),
            )
            .expect("verifies");
            assert!(py_composite_public_key(py, vec![0x31; 31]).is_err());
            assert!(py_composite_public_key(py, vec![0; 32]).is_err());
            assert!(
                py_sign_with_composite_seed(py, seed.to_vec(), b"msg".to_vec(), "SCP-NOPE")
                    .is_err()
            );
        });
    }

    /// The testing key-event exports hold the seed in Rust and sign the
    /// whole preimage under the context string given.
    #[cfg(feature = "testing")]
    #[test]
    fn testing_key_event_exports_sign_with_a_rust_held_seed() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let seed = py_testing_key_event_seed_generate("composite").expect("seed");
            assert_eq!(seed.kind(), "composite");
            let public = scp_crypto::composite::CompositePublicKey::from_bytes(
                seed.public_key(py).as_bytes(),
            )
            .expect("composite key");
            let field =
                py_testing_sign_key_event(py, &seed, b"preimage".to_vec(), "SCP-ROOT-SIGNATURE-V1")
                    .expect("sign");
            let field = ScpSignature::decode(field.as_bytes()).expect("signature field");
            scp_crypto::composite::verify(
                &public,
                b"preimage",
                SignatureContext::Root,
                field.signature(),
            )
            .expect("verifies");
            assert!(
                py_testing_sign_key_event(
                    py,
                    &seed,
                    b"preimage".to_vec(),
                    "SCP-RECOVERY-SIGNATURE-V1"
                )
                .is_err()
            );
            let recovery = py_testing_key_event_seed_generate("recovery").expect("seed");
            assert_eq!(recovery.public_key(py).as_bytes().len(), 48);
            assert!(py_testing_key_event_seed_generate("p256").is_err());
            assert_eq!(
                recovery.__repr__(),
                "TestingKeyEventSeed { kind: Recovery, .. }"
            );
        });
    }

    /// A host call runs on tokio's blocking pool, not on the thread polling
    /// the custody future. On a single-thread runtime, while the host's
    /// `decapsulate` sleeps for 2 s, a 200 ms budget around the call fires
    /// within 1 s: the runtime bounds every wrapping-key custody call the
    /// same way with its custody budget, whose timeout is `SCP-CRYPTO-4062`.
    /// Another task on that thread runs meanwhile, and once the host is quick
    /// again the same custody answers.
    #[tokio::test]
    async fn a_sleeping_host_call_leaves_the_polling_thread_free() {
        const SLEEPY_DECAPSULATE_PY: &std::ffi::CStr = c"
import time
from fake_custody import P256Custody

class SleepyDecapsulateCustody(P256Custody):
    def __init__(self):
        super().__init__()
        self.sleep = 0.0

    def decapsulate(self, key_id, enc):
        time.sleep(self.sleep)
        return super().decapsulate(key_id, enc)
";
        let (custody, host) = Python::with_gil(|py| {
            super::test_fakes::fake_custody_module(py);
            let host = PyModule::from_code(
                py,
                SLEEPY_DECAPSULATE_PY,
                c"sleepy_decapsulate.py",
                c"sleepy_decapsulate",
            )
            .and_then(|module| module.getattr("SleepyDecapsulateCustody"))
            .and_then(|cls| cls.call0())
            .expect("sleepy host")
            .unbind();
            let provider =
                PyKeyCustodyProvider::new(py, host.clone_ref(py)).expect("valid provider");
            (
                PyCallbackKeyCustody::new(
                    provider,
                    scp_ffi_common::callback_custody::CallbackKeyRegistry::recorded_in_memory(),
                ),
                host,
            )
        });
        let handle = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .expect("generate hpke-mlkem1024-p384");
        let public = custody.public_key(&handle).await.expect("public_key");
        let (enc, _) =
            scp_testing::conformance::key_custody::test_helpers::mlkem1024p384_encapsulate(
                public.as_bytes(),
            )
            .expect("encapsulate");
        Python::with_gil(|py| host.bind(py).setattr("sleep", 2.0)).expect("slow the host");

        let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let other = tokio::spawn({
            let ran = std::sync::Arc::clone(&ran);
            async move { ran.store(true, std::sync::atomic::Ordering::SeqCst) }
        });
        let started = std::time::Instant::now();
        let budget = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            custody.decapsulate(&handle, &enc),
        )
        .await;
        let waited = started.elapsed();
        assert!(budget.is_err(), "the budget fires while the host sleeps");
        assert!(waited < std::time::Duration::from_secs(1), "{waited:?}");
        assert!(
            ran.load(std::sync::atomic::Ordering::SeqCst),
            "another task on the polling thread ran during the host call"
        );
        other.await.expect("the other task");

        Python::with_gil(|py| host.bind(py).setattr("sleep", 0.0)).expect("speed the host");
        assert!(
            custody.decapsulate(&handle, &enc).await.is_ok(),
            "a quick host answers"
        );
    }

    /// The bridge drives the host's `decapsulate` callback: an HPKE seal to
    /// a key the Python host generated (its 32-byte seed behind the bridge's
    /// helpers) opens under the secret the callback returns, and a malformed
    /// `enc` or a signing key never reaches the host. Fails if the adapter
    /// calls another host method, forwards an unchecked `enc`, or skips the
    /// type check.
    #[tokio::test]
    async fn ffi_custody_callback_decapsulate_returns_the_hosts_secret() {
        let (custody, host) = super::test_fakes::p256_py_custody_and_host();
        let handle = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .expect("callback generate hpke-mlkem1024-p384");
        let public = custody.public_key(&handle).await.expect("public_key");
        let (enc, expected) =
            scp_testing::conformance::key_custody::test_helpers::mlkem1024p384_encapsulate(
                public.as_bytes(),
            )
            .expect("encapsulate");
        let shared = custody
            .decapsulate(&handle, &enc)
            .await
            .expect("decapsulate through the host");
        assert!(
            *shared.as_bytes() == expected,
            "the host's secret is returned intact"
        );
        let calls = |m: &str| -> usize {
            Python::with_gil(|py| {
                host.bind(py)
                    .getattr("calls")
                    .and_then(|c| c.call_method1("get", (m, 0)))
                    .and_then(|n| n.extract())
                    .expect("call count")
            })
        };
        assert_eq!(calls("decapsulate"), 1);
        assert!(matches!(
            custody.decapsulate(&handle, &enc[..1664]).await,
            Err(PlatformError::InvalidEnc(_))
        ));
        let signing = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("generate composite");
        assert!(matches!(
            custody.decapsulate(&signing, &enc).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::HpkeMlKem1024P384,
                actual: KeyType::CompositeSigning,
            })
        ));
        assert_eq!(calls("decapsulate"), 1, "no refused call reached the host");
        assert!(matches!(
            custody.sign(&handle, &[0u8; 32]).await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::Ed25519,
                actual: KeyType::HpkeMlKem1024P384
            })
        ));
        assert!(matches!(
            custody
                .sign_composite(&handle, &[0u8; 32], SignatureContext::Active)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::HpkeMlKem1024P384
            })
        ));
    }

    #[tokio::test]
    async fn ffi_custody_callback_rejects_bad_p256_host_returns() {
        let custody = fake_callback_custody_of(c"BadP256Custody");
        // A 32-byte public key for an hpke-mlkem1024-p384 key fails
        // generation.
        assert!(matches!(
            custody.generate_keypair(KeyType::HpkeMlKem1024P384).await,
            Err(PlatformError::CustodyError(_))
        ));
        // A composite signature field that does not verify is an error,
        // never a value.
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite key with a valid public key");
        assert!(matches!(
            custody
                .sign_composite(&handle, &[1u8; 32], SignatureContext::Active)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
    }

    /// Every wrong-length or changed host return reaching the shared
    /// flows is a `CustodyError`, never a value.
    #[tokio::test]
    async fn ffi_custody_callback_rejects_wrong_length_host_returns() {
        let custody = fake_callback_custody_of(c"WrongLengthCustody");
        let kem = custody
            .generate_keypair(KeyType::HpkeMlKem1024P384)
            .await
            .expect("MLKEM1024-P384 key");
        let public = custody.public_key(&kem).await.expect("public_key");
        let (enc, _) =
            scp_testing::conformance::key_custody::test_helpers::mlkem1024p384_encapsulate(
                public.as_bytes(),
            )
            .expect("encapsulate");
        assert!(matches!(
            custody.decapsulate(&kem, &enc).await,
            Err(PlatformError::CustodyError(_))
        ));

        // A 31-byte Ed25519 public key fails generation itself, and the
        // rejected host key is destroyed rather than orphaned.
        let FfiKeyCustody::Callback(inner) = &custody else {
            unreachable!("callback custody")
        };
        let destroys = fake_calls(inner, "destroy_key");
        match custody.generate_keypair(KeyType::Ed25519).await {
            Err(PlatformError::CustodyError(_)) => {}
            other => panic!("expected CustodyError, got {other:?}"),
        }
        assert_eq!(fake_calls(inner, "destroy_key"), destroys + 1);

        // Generation sees the key's own composite public key; every later
        // fetch returns another valid composite key, so only the change is
        // rejected.
        let p = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite key validated at generation");
        assert!(matches!(
            custody.public_key(&p).await,
            Err(PlatformError::CustodyError(_))
        ));

        // A composite signature one byte short is refused.
        let fresh = fake_callback_custody_of(c"WrongLengthCustody");
        let signer = fresh
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("composite key");
        assert!(matches!(
            fresh
                .sign_composite(&signer, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
    }

    #[tokio::test]
    async fn ffi_custody_callback_delegates_generate_sign_pubkey_type() {
        let custody = fake_callback_custody();
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("callback generate keypair");
        let pk = custody
            .public_key(&handle)
            .await
            .expect("callback public_key");
        assert_eq!(
            pk.as_bytes().len(),
            scp_crypto::composite::PUBLIC_KEY_LEN,
            "fake provider returns the 2,689-byte composite public key"
        );
        let sig = custody
            .sign_composite(&handle, b"test data", SignatureContext::MlsSignContent)
            .await
            .expect("callback sign");
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES,
            "fake provider returns the 4,732-byte signature field"
        );
        let ed = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("callback generate Ed25519");
        assert_eq!(
            custody
                .public_key(&ed)
                .await
                .expect("public")
                .as_bytes()
                .len(),
            32
        );
        assert!(matches!(
            custody
                .sign_composite(&ed, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::CompositeSigning,
                actual: KeyType::Ed25519
            })
        ));
        // `sign` is the Ed25519 signature, which verifies under the key the
        // host reports; it refuses the composite key.
        let ed_sig = custody.sign(&ed, b"m").await.expect("Ed25519 sign");
        let ed_public: [u8; 32] = custody
            .public_key(&ed)
            .await
            .expect("public")
            .as_bytes()
            .try_into()
            .expect("32 bytes");
        ed25519_dalek::VerifyingKey::from_bytes(&ed_public)
            .expect("an Ed25519 key")
            .verify_strict(
                b"m",
                &ed25519_dalek::Signature::from_slice(ed_sig.as_bytes()).expect("64 bytes"),
            )
            .expect("verifies");
        assert!(matches!(
            custody.sign(&handle, b"m").await,
            Err(PlatformError::WrongKeyType {
                expected: KeyType::Ed25519,
                actual: KeyType::CompositeSigning
            })
        ));
        assert_eq!(
            custody.custody_type(&handle),
            CustodyType::Software,
            "fake provider reports software custody"
        );
    }

    /// v1: the bridge returns the host's exact point and its routing id.
    #[tokio::test]
    async fn ffi_custody_callback_derive_pseudonym_returns_host_point() {
        let custody = fake_callback_custody();
        let handle = custody
            .generate_identity_keypair()
            .await
            .expect("callback generate keypair");
        let pseudo = custody
            .derive_pseudonym(&handle, b"context-xyz")
            .await
            .expect("callback derive_pseudonym");
        let expected = fake_pseudonym_point(&fake_context_seed(handle.id(), b"context-xyz", None));
        assert_eq!(pseudo.public_key().to_compressed(), expected);
        assert_eq!(
            pseudo.routing_id(),
            &scp_crypto::pseudonym::pseudonym_routing_id(
                &scp_crypto::p256::P256PublicKey::from_sec1(&expected).expect("valid point")
            )
        );
    }

    /// The routing id of a host's pseudonym is §25.19 Vector 30's v1 routing id
    /// when the host returns Vector 30's v1 point.
    #[tokio::test]
    async fn callback_pseudonym_routing_id_is_spec_25_19_vector_30() {
        let custody = FfiKeyCustody::Callback(fake_py_custody(Some("vector30")));
        let handle = custody
            .generate_identity_keypair()
            .await
            .expect("identity key");
        let pseudo = custody
            .derive_pseudonym(&handle, b"context-alpha")
            .await
            .expect("derive");
        assert_eq!(
            hex::encode(pseudo.routing_id()),
            "b7faa05dea2cef1b7aff6a48fa5b7b9ffe217b25f3152d78d597bb9078e98307"
        );
    }

    #[tokio::test]
    async fn ffi_custody_callback_rotatable_pseudonym_threads_epoch() {
        // The rotatable path must call the provider's
        // `derive_rotatable_pseudonym(key_id, context_id, epoch)` directly,
        // passing the RAW context_id and the epoch as a separate argument — NOT
        // a bridge-synthesized `context_id || BE64(epoch) || "scp-pseudonym-v2"`
        // preimage fed into v1 `derive_pseudonym`. The fake provider computes
        // the canonical v2 preimage itself; this test reproduces that preimage
        // out-of-band and confirms the bridge delivered the exact same inputs.
        let custody = fake_callback_custody();
        let handle = custody
            .generate_identity_keypair()
            .await
            .expect("callback generate keypair");
        let pseudo = custody
            .derive_rotatable_pseudonym(&handle, b"context-xyz", 7)
            .await
            .expect("callback derive_rotatable_pseudonym");
        let expected =
            fake_pseudonym_point(&fake_context_seed(handle.id(), b"context-xyz", Some(7)));
        assert_eq!(
            pseudo.public_key().to_compressed(),
            expected,
            "bridge must pass raw context_id + epoch (canonical v2), not a \
             double-domain-appended preimage"
        );
    }

    /// A host exception whose `code` is `SCP-CRYPTO-4006` is key-not-found, and
    /// one whose `code` is the generic `SCP-CRYPTO-4001` is a custody error;
    /// the bridge reports them as `SCP-CRYPTO-4006` and `SCP-CRYPTO-4060`.
    #[tokio::test]
    async fn callback_host_exception_codes_map_to_typed_errors() {
        use scp_ffi_common::error_codes as codes;
        let custody = fake_callback_custody();
        let identity = custody
            .generate_identity_keypair()
            .await
            .expect("identity key");
        custody
            .destroy_key(&identity)
            .await
            .expect("destroy identity");
        let err = custody
            .derive_pseudonym(&identity, b"ctx")
            .await
            .expect_err("destroyed identity");
        assert!(matches!(err, PlatformError::KeyNotFound), "{err:?}");
        match crate::error::ScpPyError::from(err) {
            crate::error::ScpPyError::CryptoError { code, .. } => {
                assert_eq!(code, codes::CRYPTO_4006);
            }
            other => panic!("expected CRYPTO_4006, got {other:?}"),
        }

        let custody = FfiKeyCustody::Callback(fake_py_custody(Some("sign_4001")));
        let identity = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("identity key");
        let err = custody
            .sign_composite(&identity, b"message", SignatureContext::Active)
            .await
            .expect_err("host 4001");
        match &err {
            PlatformError::CustodyError(m) => {
                assert!(
                    m.contains(codes::CRYPTO_4001) && m.contains("hsm offline"),
                    "{m}"
                );
            }
            other => panic!("4001 must be a custody error, got {other:?}"),
        }
        match crate::error::ScpPyError::from(err) {
            crate::error::ScpPyError::CryptoError { code, .. } => {
                assert_eq!(code, codes::CRYPTO_4060);
            }
            other => panic!("expected CRYPTO_4060, got {other:?}"),
        }
    }

    /// Asserts that `err` is the `CustodyError` variant; tests assert the
    /// variant, never the message text.
    fn assert_custody_error(err: &PlatformError) {
        assert!(
            matches!(err, PlatformError::CustodyError(_)),
            "expected CustodyError, got {err:?}"
        );
    }

    /// A host still returning a 32-byte (Ed25519-era) pseudonym fails as a
    /// rejected pseudonym that names the point length.
    #[tokio::test]
    async fn ffi_custody_callback_legacy_32_byte_pseudonym_is_rejected() {
        let custody = FfiKeyCustody::Callback(fake_py_custody(Some("legacy32")));
        let handle = custody.generate_identity_keypair().await.expect("key");
        match custody
            .derive_pseudonym(&handle, b"ctx")
            .await
            .expect_err("legacy 32-byte key")
        {
            PlatformError::PseudonymRejected(m) => assert!(m.contains("got 32 bytes"), "{m}"),
            other => panic!("expected PseudonymRejected, got {other:?}"),
        }
    }

    /// A derive method that returns the retired `(point, key_id)` tuple
    /// fails as a custody error whose text names the bytes it must return.
    #[tokio::test]
    async fn ffi_custody_callback_derive_tuple_names_expected_shape() {
        let custody = FfiKeyCustody::Callback(fake_py_custody(Some("tuple")));
        let handle = custody.generate_identity_keypair().await.expect("key");
        for err in [
            custody
                .derive_pseudonym(&handle, b"ctx")
                .await
                .expect_err("tuple from derive_pseudonym"),
            custody
                .derive_rotatable_pseudonym(&handle, b"ctx", 0)
                .await
                .expect_err("tuple from derive_rotatable_pseudonym"),
        ] {
            match &err {
                PlatformError::CustodyError(m) => assert!(
                    m.contains("expected bytes: the 33-byte compressed P-256 pseudonym point"),
                    "{m}"
                ),
                other => panic!("expected CustodyError, got {other:?}"),
            }
        }
    }

    /// A key id must be the canonical decimal form of a `u64`: `"007"` from
    /// `generate_keypair` is the custody error `SCP-CRYPTO-4060`.
    #[tokio::test]
    async fn ffi_custody_callback_non_canonical_key_ids_are_rejected() {
        use scp_ffi_common::error_codes as codes;
        let custody = FfiKeyCustody::Callback(fake_py_custody(Some("noncanonical_keypair")));
        let err = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect_err("\"007\" from generate_keypair");
        assert_custody_error(&err);
        match crate::error::ScpPyError::from(err) {
            crate::error::ScpPyError::CryptoError { code, message } => {
                assert_eq!(code, codes::CRYPTO_4060);
                assert!(message.contains("non-canonical key_id"), "{message}");
            }
            other => panic!("expected CRYPTO_4060, got {other:?}"),
        }
    }

    /// `generate_keypair` asks the host for an operational key and
    /// `generate_identity_keypair` for an identity: the host records the role
    /// string the bridge passed.
    #[tokio::test]
    async fn ffi_custody_callback_passes_each_role_to_the_host() {
        let (adapter, host) = super::test_fakes::fake_py_custody_and_host(None);
        let operational = adapter
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("operational key");
        let identity = adapter
            .generate_identity_keypair()
            .await
            .expect("identity key");
        let role = |h: KeyHandle| {
            Python::with_gil(|py| {
                host.bind(py)
                    .getattr("_roles")
                    .and_then(|roles| roles.get_item(h.id().to_string()))
                    .and_then(|role| role.extract::<String>())
                    .expect("recorded role")
            })
        };
        assert_eq!(role(operational), "operational");
        assert_eq!(role(identity), "identity");
    }

    /// The adapter drops a handle's cache entry only after the host
    /// confirms the destroy: a probe the host's `destroy_key` calls reads the
    /// adapter's registry and still finds the entry, and once the destroy
    /// returns the entry is gone. Dropping the entry before the host call
    /// fails this.
    #[tokio::test]
    async fn ffi_custody_callback_unbinds_after_the_host_destroy() {
        use pyo3::types::{PyCFunction, PyDict, PyTuple};
        let (adapter, host) = super::test_fakes::fake_py_custody_and_host(None);
        let custody = std::sync::Arc::new(adapter);
        let bound_during_host_destroy = std::sync::Arc::new(std::sync::Mutex::new(None::<bool>));
        let (probe_adapter, probe_seen) = (
            std::sync::Arc::downgrade(&custody),
            bound_during_host_destroy.clone(),
        );
        Python::with_gil(|py| {
            let probe = PyCFunction::new_closure(
                py,
                None,
                None,
                move |args: &Bound<'_, PyTuple>, _kwargs: Option<&Bound<'_, PyDict>>| {
                    let (key_id,): (String,) = args.extract()?;
                    let custody = probe_adapter
                        .upgrade()
                        .expect("adapter is alive during destroy");
                    let handle = KeyHandle::new(key_id.parse().expect("numeric key id"));
                    *probe_seen.lock().expect("probe mutex") =
                        Some(custody.registry.get(&handle).expect("lock").is_some());
                    PyResult::Ok(())
                },
            )
            .expect("probe function");
            host.bind(py).setattr("probe", probe).expect("set probe");
        });

        let key = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("operational key");
        assert!(custody.registry.get(&key).expect("lock").is_some());
        custody.destroy_key(&key).await.expect("destroy");
        assert_eq!(
            *bound_during_host_destroy.lock().expect("probe mutex"),
            Some(true),
            "the entry was dropped before the host confirmed the destroy"
        );
        assert_eq!(custody.registry.get(&key).expect("lock"), None);
    }

    /// Only an identity key derives a pseudonym: an operational key
    /// is `NotIdentityKey` for both derivations. A handle the adapter never
    /// minted is looked up through `get_public_key` by every entry point, so
    /// a host without it (the fake raises `KeyNotFoundError`) fails each one
    /// with `KeyNotFound`.
    #[tokio::test]
    async fn ffi_custody_callback_operational_and_unknown_handles() {
        let custody = fake_callback_custody();
        let identity = custody.generate_identity_keypair().await.expect("key");
        custody
            .derive_pseudonym(&identity, b"ctx")
            .await
            .expect("an identity derives");
        let operational = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("key");
        assert!(matches!(
            custody.derive_pseudonym(&operational, b"ctx").await,
            Err(PlatformError::NotIdentityKey)
        ));
        assert!(matches!(
            custody
                .derive_rotatable_pseudonym(&operational, b"ctx", 1)
                .await,
            Err(PlatformError::NotIdentityKey)
        ));

        let unknown = KeyHandle::new(4242);
        assert!(matches!(
            custody.sign(&unknown, &[0u8; 32]).await,
            Err(PlatformError::KeyNotFound)
        ));
        assert!(matches!(
            custody.public_key(&unknown).await,
            Err(PlatformError::KeyNotFound)
        ));
        let enc = scp_testing::conformance::key_custody::test_helpers::mlkem1024p384_enc()
            .expect("an enc");
        assert!(matches!(
            custody.decapsulate(&unknown, &enc).await,
            Err(PlatformError::KeyNotFound)
        ));
        assert!(matches!(
            custody.derive_pseudonym(&unknown, b"ctx").await,
            Err(PlatformError::KeyNotFound)
        ));
        assert!(matches!(
            custody
                .derive_rotatable_pseudonym(&unknown, b"ctx", 1)
                .await,
            Err(PlatformError::KeyNotFound)
        ));
    }

    /// 4,732 junk bytes from the host's `sign_composite` are a `CustodyError`, never
    /// a signature: the bridge verifies every composite host signature.
    #[tokio::test]
    async fn ffi_custody_callback_junk_composite_signature_is_refused() {
        let junk = fake_py_custody(Some("junk_sig"));
        let key = junk
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("key");
        assert!(matches!(
            junk.sign_composite(&key, b"message", SignatureContext::Active)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(
            fake_calls(&junk, "sign_composite"),
            1,
            "the junk came from the host"
        );
    }

    /// An Ed25519 host signature passes `verify_strict` under the
    /// registered key; 64 junk bytes from the host are a `CustodyError`,
    /// never a signature.
    #[tokio::test]
    async fn ffi_custody_callback_ed25519_signatures_verify() {
        use ed25519_dalek::Verifier;
        let custody = fake_py_custody(None);
        let key = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("key");
        let public: [u8; 32] = custody
            .public_key(&key)
            .await
            .expect("public key")
            .as_bytes()
            .try_into()
            .expect("32 bytes");
        let sig: [u8; 64] = custody
            .sign(&key, b"message")
            .await
            .expect("sign")
            .as_bytes()
            .try_into()
            .expect("64 bytes");
        ed25519_dalek::VerifyingKey::from_bytes(&public)
            .expect("key")
            .verify(b"message", &ed25519_dalek::Signature::from_bytes(&sig))
            .expect("the fake signs real Ed25519");

        let junk = fake_py_custody(Some("junk_sig"));
        let key = junk.generate_keypair(KeyType::Ed25519).await.expect("key");
        assert!(matches!(
            junk.sign(&key, b"message").await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(fake_calls(&junk, "sign"), 1, "the junk came from the host");
    }

    /// A host `KeyNotFoundError` from `sign` reaches the caller as
    /// `KeyNotFound`; any other exception (here `ConnectionError`) stays a
    /// `CustodyError`. Both come from the host `sign` call.
    #[tokio::test]
    async fn ffi_custody_callback_maps_host_not_found_through_sign() {
        let custody = fake_py_custody(None);
        let key = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("key");
        fake_forget(&custody, key.id());
        assert!(matches!(
            custody.sign(&key, b"m").await,
            Err(PlatformError::KeyNotFound)
        ));
        assert_eq!(fake_calls(&custody, "sign"), 1);

        let transport = fake_py_custody(Some("transport"));
        let key = transport
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("key");
        assert!(matches!(
            transport.sign(&key, b"m").await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(fake_calls(&transport, "sign"), 1);
    }

    /// The `sign_composite` twin of
    /// `ffi_custody_callback_maps_host_not_found_through_sign`.
    #[tokio::test]
    async fn ffi_custody_callback_maps_host_not_found_through_sign_composite() {
        let custody = fake_py_custody(None);
        let key = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("key");
        fake_forget(&custody, key.id());
        assert!(matches!(
            custody
                .sign_composite(&key, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::KeyNotFound)
        ));
        assert_eq!(fake_calls(&custody, "sign_composite"), 1);

        let transport = fake_py_custody(Some("transport"));
        let key = transport
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("key");
        assert!(matches!(
            transport
                .sign_composite(&key, b"m", SignatureContext::Active)
                .await,
            Err(PlatformError::CustodyError(_))
        ));
        assert_eq!(fake_calls(&transport, "sign_composite"), 1);
    }

    /// An operational Ed25519 key is not a derive source; the host is
    /// never asked to derive from it.
    #[tokio::test]
    async fn ffi_custody_callback_derivation_needs_an_identity_key() {
        let custody = fake_py_custody(None);
        let operational = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("key");
        assert!(matches!(
            custody.derive_pseudonym(&operational, b"ctx").await,
            Err(PlatformError::NotIdentityKey)
        ));
        assert!(matches!(
            custody
                .derive_rotatable_pseudonym(&operational, b"ctx", 1)
                .await,
            Err(PlatformError::NotIdentityKey)
        ));
        assert_eq!(fake_calls(&custody, "derive_pseudonym"), 0);
        assert_eq!(fake_calls(&custody, "derive_rotatable_pseudonym"), 0);
    }

    #[tokio::test]
    async fn ffi_custody_callback_import_is_unsupported() {
        let custody = fake_callback_custody();
        let seed = zeroize::Zeroizing::new([7u8; 32]);
        assert!(
            matches!(
                custody.import_ed25519_signing_key(&seed).await,
                Err(PlatformError::Unsupported(_))
            ),
            "callback custody must reject raw seed import (no protocol method)"
        );
    }

    #[tokio::test]
    async fn ffi_custody_callback_generates_ephemeral_seed_locally() {
        // The pre-rotation seed is minted locally via OsRng — NOT delegated to
        // the Python provider — so it succeeds even though the provider has no
        // ephemeral-seed method. This is what lets `dht.create` complete with
        // callback custody. Two draws must differ (CSPRNG, not constant).
        let custody = fake_callback_custody();
        let a = custody
            .generate_ephemeral_ed25519_seed()
            .await
            .expect("local ephemeral seed");
        let b = custody
            .generate_ephemeral_ed25519_seed()
            .await
            .expect("local ephemeral seed");
        assert_ne!(*a, *b, "OsRng-backed seeds must not repeat");
    }

    #[test]
    fn py_provider_rejects_missing_methods() {
        Python::with_gil(|py| {
            let module = PyModule::from_code(
                py,
                c"class Incomplete:\n    def sign(self, k, m):\n        return b''\n",
                c"incomplete.py",
                c"incomplete",
            )
            .expect("module compiles");
            let obj = module
                .getattr("Incomplete")
                .expect("class")
                .call0()
                .expect("instance")
                .unbind();
            let err = PyKeyCustodyProvider::new(py, obj)
                .expect_err("incomplete provider must be rejected");
            assert!(
                matches!(err, PlatformError::CustodyError(_)),
                "missing-method rejection is a CustodyError"
            );
        });
    }

    #[tokio::test]
    #[cfg(feature = "testing")]
    async fn ffi_custody_in_memory_generates_and_signs() {
        let custody = FfiKeyCustody::InMemory(InMemoryKeyCustody::new());
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("generate keypair");
        let sig = custody
            .sign_composite(&handle, b"test data", SignatureContext::Active)
            .await
            .expect("sign");
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
    }

    #[tokio::test]
    async fn ffi_custody_file_generates_and_signs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test_keys.bin");
        let file_kc =
            FileKeyCustody::open(&path, "test-passphrase", tokio::runtime::Handle::current())
                .await
                .expect("FileKeyCustody::open");
        let custody = FfiKeyCustody::File(file_kc);
        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("generate keypair");
        let sig = custody
            .sign_composite(&handle, b"test data", SignatureContext::Active)
            .await
            .expect("sign");
        assert_eq!(
            sig.as_bytes().len(),
            scp_crypto::signature_field::SCP_SIGNATURE_BYTES
        );
        // The file custody never mints a key-event key (§17.8).
        assert!(matches!(
            custody.generate_key_event_keypair().await,
            Err(PlatformError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn ffi_custody_file_custody_type_is_software() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test_keys_type.bin");
        let file_kc =
            FileKeyCustody::open(&path, "test-passphrase", tokio::runtime::Handle::current())
                .await
                .expect("FileKeyCustody::open");
        let custody = FfiKeyCustody::File(file_kc);
        let handle = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("generate keypair");
        assert_eq!(custody.custody_type(&handle), CustodyType::Software);
    }

    #[tokio::test]
    #[cfg(feature = "testing")]
    async fn ffi_custody_in_memory_custody_type_is_in_memory() {
        let custody = FfiKeyCustody::InMemory(InMemoryKeyCustody::new());
        let handle = custody
            .generate_keypair(KeyType::Ed25519)
            .await
            .expect("generate keypair");
        assert_eq!(custody.custody_type(&handle), CustodyType::InMemory);
    }

    #[tokio::test]
    async fn ffi_custody_file_destroy_key_prevents_sign() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test_keys_destroy.bin");
        let file_kc = FileKeyCustody::open(&path, "passphrase", tokio::runtime::Handle::current())
            .await
            .expect("FileKeyCustody::open");
        let custody = FfiKeyCustody::File(file_kc);

        let handle = custody
            .generate_keypair(KeyType::CompositeSigning)
            .await
            .expect("generate keypair");
        custody.destroy_key(&handle).await.expect("destroy key");
        let result = custody
            .sign_composite(&handle, b"test", SignatureContext::Active)
            .await;
        assert!(result.is_err(), "signing with destroyed key should fail");
    }
}
