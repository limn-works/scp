//! `#[pyclass]` wrapper exposing [`PyBridgeInstance`] to Python as `SCP`.
//!
//! The `SCP` class is the Python SDK's sole user-facing entry point.
//! Each `SCP` instance owns its own [`PyBridgeInstance`] with a unique
//! monotonic `instance_id`, so handles issued by one instance are
//! rejected by others via
//! [`scp_ffi_common::bridge_instance::HandleAffinityError`].
//!
//! ```python
//! from scp_sdk import SCP
//!
//! # Storage selection is required — there is no default (spec §17.6).
//! scp = SCP({"type": "in_memory"})   # explicit dev/test in-memory storage
//! scp.shutdown(1000)                 # graceful shutdown (milliseconds)
//! ```
//!
//! Phase D (#1695) deleted the default-instance infrastructure: there is
//! no longer a `DEFAULT_BRIDGE_INSTANCE` static or `default_instance()`
//! factory. Every operation routes through an explicit `SCP` instance.

use std::sync::Arc;
use std::time::Duration;

use pyo3::prelude::*;
use pyo3::types::PyDict;
use scp_ffi_common::bridge_instance::{
    BridgeInstanceCore, ShutdownError, ShutdownOutcome, SuspendError, SuspendFailureClass,
    classify_suspend_failure, sdk_shutdown_result,
};

use crate::error::ScpPyError;
use crate::runtime::{PyBridgeInstance, SqliteKeyMaterial, StorageConfig};

/// Python-facing `SCP` instance.
///
/// A thin wrapper around `Arc<PyBridgeInstance>`. `frozen` because the
/// wrapper itself is immutable — all mutation happens through the interior
/// atomics/mutexes of `CoreFields` and the typed fields on
/// `PyBridgeInstance`, which is safe under concurrent Python calls.
#[pyclass(name = "SCP", frozen)]
pub struct PyScp {
    pub(crate) inner: Arc<PyBridgeInstance>,
}

#[pymethods]
impl PyScp {
    /// Constructs a new `SCP` instance configured by a storage-config dict.
    ///
    /// Storage selection is MANDATORY and fail-closed (spec §17.6): there
    /// is no zero-argument constructor and no default backend. Bare
    /// `SCP()` raises `TypeError` (the `config` argument is required);
    /// passing a dict whose `type` is missing or unrecognised raises
    /// `ValidationError`.
    ///
    /// Accepted shapes:
    /// - `{"type": "in_memory"}` — encrypted in-memory storage (ephemeral,
    ///   development/test only).
    /// - `{"type": "sqlite", "path": "/path/to/dir", "key": b"\x00..."}`
    ///   — SQLCipher-encrypted storage at `{path}/scp.db`. `key` must be a
    ///   `bytes` object holding raw encryption key material (32 bytes
    ///   recommended).
    /// - `{"type": "sqlite", "path": "/path/to/dir", "passphrase": "..."}`
    ///   — SQLCipher-encrypted storage whose key is derived from a passphrase
    ///   via Argon2id (with a persisted per-database salt sidecar). `passphrase`
    ///   must be a `str`.
    ///
    /// For the `sqlite` type, exactly ONE of `key` or `passphrase` must be
    /// supplied — both-present or neither raises `ValidationError`.
    ///
    /// Each call produces a brand-new instance with a fresh monotonic
    /// `instance_id`, a fresh `CancellationToken`, and an empty
    /// `JoinSet`. Handles issued against this instance are incompatible
    /// with any other instance — the affinity check at every FFI entry
    /// point surfaces a mismatch as `PermissionError` (`SCP-PERM-3030`).
    /// Phase D (#1695, ADR-048) deleted the prior `default_instance()`
    /// factory and `DEFAULT_BRIDGE_INSTANCE` static; there is no
    /// process-global bridge anymore.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` if `config["type"]` is missing or not a
    /// recognised storage variant, or if required fields for the selected
    /// variant are missing or wrongly typed (including supplying both or
    /// neither of `key`/`passphrase` for `sqlite`).
    #[new]
    pub fn new(py: Python<'_>, config: &Bound<'_, PyDict>) -> PyResult<Self> {
        Self::build_from_config(py, config)
    }

    /// Constructs a new `SCP` instance configured by a storage-config dict.
    ///
    /// Alias for the constructor (`SCP(config)`) — retained so the SDK
    /// wrapper and existing callers can spell the storage selection as
    /// `SCP.with_storage({...})`. Both surfaces fold into the same
    /// fail-closed dict parser; there is no behavioural difference.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` under the same conditions as the
    /// constructor.
    #[staticmethod]
    pub fn with_storage(py: Python<'_>, config: &Bound<'_, PyDict>) -> PyResult<Self> {
        Self::build_from_config(py, config)
    }
}

// Non-pyo3 impl block for the storage-config parser. Not annotated with
// `#[pymethods]`, so it does not become a Python attribute — it is the
// shared fail-closed dict parser that both the `#[new]` constructor and
// the `with_storage` staticmethod delegate to (spec §17.6 — storage
// selection is mandatory; bare `SCP()` is a `TypeError` because `config`
// is a required positional argument).
impl PyScp {
    /// Parses a storage-config dict into a [`StorageConfig`] and builds the
    /// bridge instance. Fail-closed: a missing or unknown `type`, or
    /// malformed `sqlite` key material, is a `ValidationError`.
    fn build_from_config(_py: Python<'_>, config: &Bound<'_, PyDict>) -> PyResult<Self> {
        let storage_type: String = match config.get_item("type")? {
            Some(v) => v.extract()?,
            None => {
                // Storage selection is mandatory (spec §17.6): a missing
                // `type` is the selection-required case, carried by
                // SCP-STORAGE-8000 rather than the generic validation code.
                return Err(ScpPyError::ValidationError {
                    message: "SCP storage selection is required: missing key 'type' — expected \
                     {\"type\": \"in_memory\"} (development) or \
                     {\"type\": \"sqlite\", \"path\": ..., \"key\"|\"passphrase\": ...} \
                     (production). There is no default storage."
                        .to_owned(),
                    code: scp_ffi_common::error_codes::STORAGE_8000.to_owned(),
                }
                .into());
            }
        };
        let cfg = match storage_type.as_str() {
            "in_memory" => StorageConfig::InMemory,
            "sqlite" => {
                let path_str: String = match config.get_item("path")? {
                    Some(v) => v.extract()?,
                    None => {
                        return Err(ScpPyError::validation(
                            "SCP.with_storage(sqlite): missing required key 'path' (directory for scp.db)"
                                .to_owned(),
                        )
                        .into());
                    }
                };
                // Defense-in-depth: validate path string at FFI boundary
                // (matches the project pattern for every other caller-supplied
                // string — DID, relay URL, outlet name, etc.). #1543 PR-C
                // security review found this was the lone unvalidated string
                // input. See crates/scp-ffi/common/src/validate.rs.
                scp_ffi_common::validate::validate_storage_path(&path_str).map_err(|e| {
                    ScpPyError::validation(format!(
                        "SCP.with_storage(sqlite): invalid 'path' — {}",
                        e.message
                    ))
                })?;
                // Exactly ONE of `key` (raw bytes) or `passphrase` (str) must
                // be supplied — the `SqliteKeyMaterial` sum type enforces mutual
                // exclusion at the type level; here we enforce it at the dict
                // boundary (spec §17.6). The passphrase is moved into
                // `Zeroizing` immediately so it never lingers in an un-wiped
                // `String`.
                let key_item = config.get_item("key")?;
                let passphrase_item = config.get_item("passphrase")?;
                let key_material = match (key_item, passphrase_item) {
                    (Some(_), Some(_)) => {
                        return Err(ScpPyError::validation(
                            "SCP.with_storage(sqlite): supply exactly one of 'key' or 'passphrase', not both"
                                .to_owned(),
                        )
                        .into());
                    }
                    (None, None) => {
                        return Err(ScpPyError::validation(
                            "SCP.with_storage(sqlite): missing key material — supply either 'key' (raw encryption key bytes) or 'passphrase' (str)"
                                .to_owned(),
                        )
                        .into());
                    }
                    (Some(key_val), None) => {
                        let key_bytes: Vec<u8> = key_val.extract().map_err(|e| {
                            ScpPyError::validation(format!(
                                "SCP.with_storage(sqlite): 'key' must be bytes — {e}"
                            ))
                        })?;
                        SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(key_bytes))
                    }
                    (None, Some(pass_val)) => {
                        let passphrase: String = pass_val.extract().map_err(|e| {
                            ScpPyError::validation(format!(
                                "SCP.with_storage(sqlite): 'passphrase' must be a str — {e}"
                            ))
                        })?;
                        SqliteKeyMaterial::Passphrase(zeroize::Zeroizing::new(passphrase))
                    }
                };
                StorageConfig::Sqlite {
                    path: std::path::PathBuf::from(path_str),
                    key: key_material,
                }
            }
            other => {
                // An unknown `type` value is a storage-SELECTION error, not a
                // within-variant field validation — surface the same selection
                // code as a missing `type` (spec §17.6, `SCP-STORAGE-8000`).
                return Err(ScpPyError::ValidationError {
                    message: format!(
                        "SCP storage selection is invalid: unknown 'type' {other:?} — expected \
                         \"in_memory\" (development) or \"sqlite\" (production). \
                         There is no default storage."
                    ),
                    code: scp_ffi_common::error_codes::STORAGE_8000.to_owned(),
                }
                .into());
            }
        };
        // FAIL CLOSED (spec §17.6): a failed durable-backend open raises
        // `ValidationError` carrying `SCP-STORAGE-8004`, or `SCP-STORAGE-8005`
        // when another store still holds the directory's lock, and a refused
        // release pointer raises `IdentityError` carrying `SCP-IDENT-1138`
        // (spec 09 §9.6.4) — the classes and codes the NAPI and `UniFFI`
        // bridges raise for the same failures.
        let bi = PyBridgeInstance::with_storage_py(cfg).map_err(ScpPyError::from)?;
        Ok(Self {
            inner: Arc::new(bi),
        })
    }
}

#[pymethods]
impl PyScp {
    /// Returns the monotonic identifier for this instance.
    #[getter]
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.inner.core.instance_id()
    }

    /// Suspends the instance for mobile backgrounding.
    ///
    /// Flushes every context snapshot, then disconnects transport (clears
    /// the relay connection) and marks the instance as suspended. Context
    /// state is preserved. Transport-dependent operations will fail until
    /// [`PyScp::resume`] is called.
    ///
    /// `timeout_millis` bounds the call, in milliseconds.
    ///
    /// # Errors
    ///
    /// Raises `ValidationError` with `SCP-STORAGE-8014` when a context
    /// snapshot did not persist or the flush missed the deadline, and
    /// `TransportError` with `SCP-TRANS-5001` when the transport lock is
    /// poisoned. The instance stays running on either error.
    pub fn suspend(&self, py: Python<'_>, timeout_millis: u64) -> PyResult<()> {
        let inner = Arc::clone(&self.inner);
        let deadline = Duration::from_millis(timeout_millis);
        // Release the GIL while the flush runs on the tokio runtime.
        let result = crate::actor_wait::block_on_released(py, async move {
            BridgeInstanceCore::suspend(inner, deadline).await
        })?;
        sdk_suspend(result)?;
        Ok(())
    }

    /// Resumes a suspended bridge instance.
    ///
    /// Clears the suspended flag, then runs the async work in the
    /// `BridgeInstanceCore::resume` default body (transport reconnect
    /// from pending relay URLs, persisted-context restoration). The
    /// caller does not need to re-establish the relay connection
    /// explicitly — resume replays the pending relay URLs automatically.
    ///
    /// # Errors
    ///
    /// Raises `ContextError` (code `SCP-CTX-2000`) if the instance has
    /// been permanently shut down.
    pub fn resume(&self, py: Python<'_>) -> PyResult<()> {
        let inner = Arc::clone(&self.inner);
        // Release the GIL while we drive the tokio runtime. The
        // `BridgeInstanceCore::resume` default body performs async work
        // (transport reconnect, context restore) that must not block the
        // Python interpreter.
        crate::actor_wait::block_on_released(py, async move {
            BridgeInstanceCore::resume(inner).await
        })?
        .map_err(|e| ScpPyError::ContextError {
            message: format!("resume failed: {e}"),
            code: scp_ffi_common::error_codes::CTX_2000.to_owned(),
        })?;
        Ok(())
    }

    /// Shuts the instance down with a graceful deadline for in-flight tasks.
    ///
    /// Delegates to [`PyBridgeInstance::shutdown`] via the
    /// [`BridgeInstanceCore`] trait, which awaits in-flight tasks up to
    /// `timeout_millis`.
    ///
    /// The timeout unit is **milliseconds** — unified across all Rust
    /// bridges so the Python, TypeScript, Swift, and Kotlin SDKs can
    /// share a single conversion surface.
    ///
    /// # Errors
    ///
    /// Raises `RuntimeError` if the tokio runtime is not initialized.
    /// Raises `ValidationError` with `SCP-STORAGE-8005` when the durable store
    /// still holds its advisory lock after the call, and with
    /// `SCP-STORAGE-8015` when the store was released but a context snapshot
    /// did not persist (the flush failed or missed the deadline). The
    /// instance is shut down either way.
    pub fn shutdown(&self, py: Python<'_>, timeout_millis: u64) -> PyResult<()> {
        let timeout = Duration::from_millis(timeout_millis);
        let inner = Arc::clone(&self.inner);
        // Release the GIL while we drive the tokio runtime — shutdown may
        // drain tasks for up to `timeout_millis`, and we must not block the
        // Python interpreter meanwhile.
        crate::actor_wait::block_on_released(py, async {
            async move { sdk_shutdown(inner.shutdown(timeout).await) }.await
        })??;
        Ok(())
    }

    fn __repr__(&self) -> String {
        format!("SCP(instance_id={})", self.inner.core.instance_id())
    }
}

// Non-pyo3 impl block — exposes internals for Rust consumers (integration
// tests and downstream bridge glue). Items here do NOT become Python
// attributes because they're not annotated with `#[pymethods]`.
impl PyScp {
    /// Returns a shared reference to this instance's `PyBridgeInstance`.
    ///
    /// Useful for Rust-side code (integration tests, crate-internal glue)
    /// that needs to pass the same `PyBridgeInstance` to `runtime::*`
    /// helpers that this `PyScp` services. Python code should never see
    /// this — it is not `#[pymethods]`.
    #[must_use]
    pub const fn bridge_instance(&self) -> &Arc<PyBridgeInstance> {
        &self.inner
    }

    /// Constructs a `PyScp` that wraps an existing `PyBridgeInstance`.
    ///
    /// Used by integration tests that need the same `PyBridgeInstance`
    /// for both `runtime::*` helpers (which take `&PyBridgeInstance`) and
    /// `PyScp::*` methods (which route through `self.inner`). Production
    /// code should use [`PyScp::new`] or [`PyScp::with_storage`] instead.
    #[must_use]
    pub const fn from_bridge_instance(inner: Arc<PyBridgeInstance>) -> Self {
        Self { inner }
    }

    /// Constructs a `PyScp` with explicit in-memory storage, for Rust-side
    /// tests only.
    ///
    /// The public constructor (`SCP(config)`) requires a storage-config
    /// dict and a GIL; Rust integration/unit tests want a one-liner that
    /// selects in-memory storage without building a `PyDict`. This wraps
    /// the equivalent of `SCP({"type": "in_memory"})` — an explicit
    /// dev/test selection, NOT a silent default (spec §17.6).
    ///
    /// In-memory construction is infallible (it cannot perform any I/O), so
    /// this never returns an error and never panics.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new_in_memory_for_test() -> Self {
        Self {
            inner: Arc::new(PyBridgeInstance::new_in_memory_for_test()),
        }
    }
}

/// Maps a bridge suspend result to the SDK result: the class
/// [`classify_suspend_failure`] names picks the [`ScpPyError`] variant. A
/// storage code rides `ValidationError`, as `SCP-STORAGE-8005` does, and the
/// Python SDK maps it by its prefix.
fn sdk_suspend(result: Result<(), SuspendError>) -> Result<(), ScpPyError> {
    result.map_err(|e| {
        let (class, code) = classify_suspend_failure(&e);
        let message = format!("suspend failed: {e}");
        let code = code.to_owned();
        match class {
            SuspendFailureClass::Storage => ScpPyError::ValidationError { message, code },
            SuspendFailureClass::Transport => ScpPyError::TransportError { message, code },
        }
    })
}

/// Maps a bridge shutdown result to the SDK result (spec §17.6 "One Opener
/// per Durable Directory"): the storage code [`sdk_shutdown_result`] names
/// (`SCP-STORAGE-8005` for a store left holding its advisory lock,
/// `SCP-STORAGE-8015` for a flush that failed) rides `ValidationError`.
fn sdk_shutdown(result: Result<ShutdownOutcome, ShutdownError>) -> Result<(), ScpPyError> {
    sdk_shutdown_result(result).map_err(|failure| ScpPyError::ValidationError {
        message: failure.message,
        code: failure.code.to_owned(),
    })
}

#[cfg(test)]
mod sdk_shutdown_tests {
    use super::*;
    use scp_ffi_common::bridge_instance::ShutdownFlush;
    use scp_ffi_common::error_codes as codes;
    use scp_ffi_common::error_codes::STORAGE_8005;

    #[test]
    fn suspend_failures_map_to_their_variants() {
        let storage_failures = [
            SuspendError::FlushFailed(scp_core::context::ContextError::PersistenceFailed(
                "disk full".to_owned(),
            )),
            SuspendError::DeadlineElapsed {
                deadline: Duration::from_millis(5),
            },
            SuspendError::Interrupted,
        ];
        for failure in storage_failures {
            let mapped = sdk_suspend(Err(failure));
            assert!(
                matches!(&mapped, Err(ScpPyError::ValidationError { code, .. }) if code == codes::STORAGE_8014),
                "{mapped:?}"
            );
        }
        let lock = sdk_suspend(Err(SuspendError::TransportLock(
            scp_ffi_common::bridge_instance::TransportLockError::Poisoned,
        )));
        assert!(
            matches!(&lock, Err(ScpPyError::TransportError { code, .. }) if code == codes::TRANS_5001),
            "{lock:?}"
        );
        assert!(sdk_suspend(Ok(())).is_ok());
    }

    #[test]
    fn store_left_locked_raises_storage_8005() {
        let timed_out = sdk_shutdown(Ok(ShutdownOutcome::TimedOut {
            aborted_tasks: 0,
            panicked_tasks: 0,
            drain: scp_ffi_common::bridge_instance::DrainState::Panicked,
            durable_store_open: true,
            flush: ShutdownFlush::Flushed,
        }));
        assert!(
            matches!(&timed_out, Err(ScpPyError::ValidationError { code, .. }) if code == STORAGE_8005),
            "{timed_out:?}"
        );
        let refused = sdk_shutdown(Err(ShutdownError::DurableStoreClose {
            error: scp_platform::PlatformError::StorageError("close refused".to_owned()),
            flush: scp_ffi_common::bridge_instance::ShutdownFlush::Flushed,
        }));
        assert!(
            matches!(&refused, Err(ScpPyError::ValidationError { code, .. }) if code == STORAGE_8005),
            "{refused:?}"
        );
        let repeat = sdk_shutdown(Err(ShutdownError::AlreadyShutDown {
            durable_store_open: true,
        }));
        assert!(
            matches!(&repeat, Err(ScpPyError::ValidationError { code, .. }) if code == STORAGE_8005),
            "{repeat:?}"
        );
    }

    /// A shutdown that released the store but whose flush failed or timed
    /// out raises `SCP-STORAGE-8015`; one that also left the store locked
    /// raises `SCP-STORAGE-8005`, which wins, as does a cancelled shutdown.
    #[test]
    fn failed_flush_raises_storage_8015() {
        let failed = sdk_shutdown(Ok(ShutdownOutcome::GracefulWithin {
            elapsed: Duration::ZERO,
            panicked_tasks: 0,
            flush: ShutdownFlush::Failed {
                message: "disk full".to_owned(),
            },
        }));
        assert!(
            matches!(&failed, Err(ScpPyError::ValidationError { code, .. }) if code == codes::STORAGE_8015),
            "{failed:?}"
        );
        let late = sdk_shutdown(Ok(ShutdownOutcome::TimedOut {
            aborted_tasks: 0,
            panicked_tasks: 0,
            drain: scp_ffi_common::bridge_instance::DrainState::Finished,
            durable_store_open: false,
            flush: ShutdownFlush::TimedOut,
        }));
        assert!(
            matches!(&late, Err(ScpPyError::ValidationError { code, .. }) if code == codes::STORAGE_8015),
            "{late:?}"
        );
        let locked = sdk_shutdown(Ok(ShutdownOutcome::TimedOut {
            aborted_tasks: 0,
            panicked_tasks: 0,
            drain: scp_ffi_common::bridge_instance::DrainState::Panicked,
            durable_store_open: true,
            flush: ShutdownFlush::Failed {
                message: "disk full".to_owned(),
            },
        }));
        assert!(
            matches!(&locked, Err(ScpPyError::ValidationError { code, .. }) if code == codes::STORAGE_8005),
            "{locked:?}"
        );
        let cut = sdk_shutdown(Err(ShutdownError::Interrupted { flush: None }));
        assert!(
            matches!(&cut, Err(ScpPyError::ValidationError { code, .. }) if code == codes::STORAGE_8005),
            "{cut:?}"
        );
    }

    #[test]
    fn released_store_reports_success() {
        assert!(
            sdk_shutdown(Ok(ShutdownOutcome::GracefulWithin {
                elapsed: Duration::ZERO,
                panicked_tasks: 0,
                flush: ShutdownFlush::Flushed,
            }))
            .is_ok()
        );
        assert!(
            sdk_shutdown(Ok(ShutdownOutcome::GracefulWithin {
                elapsed: Duration::ZERO,
                panicked_tasks: 0,
                flush: ShutdownFlush::Skipped,
            }))
            .is_ok()
        );
        assert!(
            sdk_shutdown(Err(ShutdownError::AlreadyShutDown {
                durable_store_open: false
            }))
            .is_ok()
        );
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    use crate::scp::PyScp;

    /// Build the `{"type": "sqlite", "path": dir}` dict shared by the parse
    /// tests; the caller adds `key`/`passphrase` as needed.
    fn sqlite_dict<'py>(py: Python<'py>, dir: &str) -> Bound<'py, PyDict> {
        let dict = PyDict::new(py);
        dict.set_item("type", "sqlite").expect("set type");
        dict.set_item("path", dir).expect("set path");
        dict
    }

    /// Parity with the NAPI passphrase parse: a `sqlite` config carrying a
    /// `passphrase` (and no `key`) constructs successfully — the dict path
    /// wires the passphrase through to `SqliteStorage::with_passphrase`.
    #[test]
    fn with_storage_sqlite_passphrase_constructs() {
        pyo3::prepare_freethreaded_python();
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_str().expect("utf8 path").to_owned();
        Python::with_gil(|py| {
            let dict = sqlite_dict(py, &dir);
            dict.set_item("passphrase", "correct horse battery staple")
                .expect("set passphrase");
            let result = PyScp::with_storage(py, &dict);
            assert!(
                result.is_ok(),
                "sqlite + passphrase must construct: {:?}",
                result.err()
            );
        });
    }

    /// Parity with the NAPI raw-key parse: a `sqlite` config carrying `key`
    /// bytes (and no `passphrase`) constructs successfully.
    #[test]
    fn with_storage_sqlite_raw_key_constructs() {
        pyo3::prepare_freethreaded_python();
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_str().expect("utf8 path").to_owned();
        Python::with_gil(|py| {
            let dict = sqlite_dict(py, &dir);
            dict.set_item("key", vec![0x11_u8; 32]).expect("set key");
            let result = PyScp::with_storage(py, &dict);
            assert!(
                result.is_ok(),
                "sqlite + raw key must construct: {:?}",
                result.err()
            );
        });
    }

    /// Supplying BOTH `key` and `passphrase` for `sqlite` is a `ValidationError`
    /// (exactly-one-of enforcement at the dict boundary, spec §17.6).
    #[test]
    fn with_storage_sqlite_both_key_and_passphrase_rejected() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let dict = sqlite_dict(py, "/tmp/scp-test-both");
            dict.set_item("key", vec![0x22_u8; 32]).expect("set key");
            dict.set_item("passphrase", "also-a-passphrase")
                .expect("set passphrase");
            // `PyScp` does not implement `Debug`, so match on the `Result`
            // rather than using `expect_err`.
            let msg = match PyScp::with_storage(py, &dict) {
                Ok(_) => panic!("both key and passphrase must be rejected"),
                Err(err) => err.to_string(),
            };
            assert!(
                msg.contains("exactly one of 'key' or 'passphrase'"),
                "error must explain the exactly-one constraint: {msg}"
            );
        });
    }

    /// Supplying NEITHER `key` nor `passphrase` for `sqlite` is a
    /// `ValidationError`.
    #[test]
    fn with_storage_sqlite_neither_key_nor_passphrase_rejected() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let dict = sqlite_dict(py, "/tmp/scp-test-neither");
            // `PyScp` does not implement `Debug`, so match on the `Result`
            // rather than using `expect_err`.
            let msg = match PyScp::with_storage(py, &dict) {
                Ok(_) => panic!("missing key material must be rejected"),
                Err(err) => err.to_string(),
            };
            assert!(
                msg.contains("missing key material"),
                "error must explain the missing key material: {msg}"
            );
        });
    }

    /// Storage selection is mandatory (spec §17.6): a config dict missing
    /// the `type` key is rejected, and the error carries the storage
    /// selection-required code `SCP-STORAGE-8000`.
    #[test]
    fn missing_type_is_rejected_with_storage_8000() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            // No "type" key at all — the mandatory selection is absent.
            let msg = match PyScp::with_storage(py, &dict) {
                Ok(_) => panic!("missing storage 'type' must be rejected — no default"),
                Err(err) => err.to_string(),
            };
            assert!(
                msg.contains(scp_ffi_common::error_codes::STORAGE_8000),
                "missing-selection error must carry SCP-STORAGE-8000: {msg}"
            );
        });
    }

    /// The explicit `{"type": "in_memory"}` dev path constructs successfully
    /// and yields a live instance with a non-zero monotonic id (it can run a
    /// real operation — reading `instance_id`).
    #[test]
    fn in_memory_dict_constructs_and_is_live() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("type", "in_memory").expect("set type");
            let scp = match PyScp::with_storage(py, &dict) {
                Ok(scp) => scp,
                Err(err) => panic!("in_memory selection must construct: {err}"),
            };
            assert!(
                scp.instance_id() > 0,
                "constructed instance must expose a live, non-zero instance_id"
            );
        });
    }

    /// An unknown storage `type` is a storage-SELECTION error: rejected
    /// fail-closed (spec §17.6) and carrying the same `SCP-STORAGE-8000`
    /// code as a missing `type`, not a generic field-validation code.
    #[test]
    fn unknown_type_is_rejected_with_storage_8000() {
        pyo3::prepare_freethreaded_python();
        Python::with_gil(|py| {
            let dict = PyDict::new(py);
            dict.set_item("type", "redis").expect("set type");
            let msg = match PyScp::with_storage(py, &dict) {
                Ok(_) => panic!("unknown storage type must be rejected"),
                Err(err) => err.to_string(),
            };
            assert!(
                msg.contains(scp_ffi_common::error_codes::STORAGE_8000),
                "unknown-selection error must carry SCP-STORAGE-8000: {msg}"
            );
        });
    }

    // -----------------------------------------------------------------------
    // ADR-062 §Decision 6 / SCP-CAPINJECT-006 — shipped-build fail-closed proofs.
    //
    // These run in the shipped (no-`testing`) test lane (`cargo test -p scp-ffi`
    // with the crate's own `testing` feature OFF), where this PyO3 bridge's own
    // `identity_create` / device-attestation *verify* arms select the fail-closed
    // path. They are the AC5 (create → SCP-IDENT-1100) and AC3 (verify →
    // SCP-IDENT-1016) per-bridge assertions, independent of the scp-identity
    // `config.rs` and scp-node proofs. Gated `#[cfg(not(feature = "testing"))]`.
    // -----------------------------------------------------------------------

    /// Sets a temp `HOME` and `SCP_KEY_PASSPHRASE` so `encrypted_file` custody
    /// resolves its inputs. nextest runs each test in its own process, so these
    /// env mutations do not leak into sibling tests.
    #[cfg(not(feature = "testing"))]
    fn encrypted_file_env() -> tempfile::TempDir {
        pyo3::prepare_freethreaded_python();
        crate::init_runtime().expect("runtime init");
        let tmp = tempfile::tempdir().expect("tempdir");
        // SAFETY: single-threaded test process (nextest process-per-test); no
        // other thread reads the environment concurrently.
        unsafe {
            std::env::set_var("HOME", tmp.path());
            std::env::set_var("SCP_KEY_PASSPHRASE", "fail-closed-test-passphrase");
        }
        tmp
    }

    /// Asserts a shipped create call refused with `SCP-IDENT-1100`, never the
    /// superseded `SCP-IDENT-1059`, and created no `$HOME/.scp`.
    #[cfg(not(feature = "testing"))]
    fn assert_refused_with_ident_1100<T>(op: &str, result: PyResult<T>, home: &std::path::Path) {
        let msg = match result {
            Ok(_) => panic!(
                "shipped {op} must FAIL CLOSED: the in-memory pre-rotation \
                 nullifier must not be minted on a production path"
            ),
            Err(err) => err.to_string(),
        };
        assert!(
            msg.contains(scp_ffi_common::error_codes::IDENT_1100),
            "shipped {op} must fail closed with SCP-IDENT-1100, got: {msg}"
        );
        assert!(
            !msg.contains(scp_ffi_common::error_codes::IDENT_1059),
            "shipped {op} must not return the superseded SCP-IDENT-1059: {msg}"
        );
        let key_dir = home.join(".scp");
        assert!(
            !key_dir.exists(),
            "a refused {op} must not create {}",
            key_dir.display()
        );
    }

    /// AC5: on a shipped build the production `identity_create` path fails closed
    /// with [`IDENT_1100`](scp_ffi_common::error_codes::IDENT_1100) before any
    /// key exists. `encrypted_file` custody is used because `in_memory` custody
    /// is itself severed on shipped builds. The refusal runs after its inputs
    /// resolve and before the key directory or key file is created.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn identity_create_fails_closed_with_ident_1100() {
        let tmp = encrypted_file_env();
        Python::with_gil(|py| {
            let scp = PyScp::new_in_memory_for_test();
            assert_refused_with_ident_1100(
                "identity_create",
                scp.identity_create(py, "encrypted_file", None),
                tmp.path(),
            );
        });
    }

    /// The agent-key create path refuses on a shipped build with
    /// `SCP-IDENT-1100`, before the key directory exists.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn identity_create_with_agent_key_fails_closed_with_ident_1100() {
        let tmp = encrypted_file_env();
        Python::with_gil(|py| {
            let scp = PyScp::new_in_memory_for_test();
            assert_refused_with_ident_1100(
                "identity_create_with_agent_key",
                scp.identity_create_with_agent_key(py, "encrypted_file"),
                tmp.path(),
            );
        });
    }

    /// The callback-custody create path refuses on a shipped build with
    /// `SCP-IDENT-1100` before it calls the provider: every provider method
    /// raises, so a call would surface a custody error in place of 1100. The
    /// instance has `SQLCipher` storage, because callback custody over storage
    /// that does not persist is refused earlier with `SCP-STORAGE-8000`.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn identity_create_with_custody_fails_closed_with_ident_1100() {
        let tmp = encrypted_file_env();
        Python::with_gil(|py| {
            let module = pyo3::types::PyModule::from_code(
                py,
                c"class Provider:\n    def _refuse(self, *a):\n        raise RuntimeError('provider called')\n    sign = get_public_key = destroy_key = generate_keypair = _refuse\n    dh_agree = decapsulate = derive_pseudonym = derive_rotatable_pseudonym = custody_type = _refuse\n",
                c"refusing_provider.py",
                c"refusing_provider",
            )
            .expect("provider module compiles");
            let provider = module
                .getattr("Provider")
                .and_then(|cls| cls.call0())
                .expect("provider instance")
                .unbind();
            let scp = PyScp {
                inner: std::sync::Arc::new(
                    crate::runtime::PyBridgeInstance::sqlite_for_test(tmp.path())
                        .expect("sqlite storage opens"),
                ),
            };
            assert_refused_with_ident_1100(
                "identity_create_with_custody",
                scp.identity_create_with_custody(py, provider),
                tmp.path(),
            );
        });
    }

    /// AC3: on a shipped build the device-attestation *verify* op fails closed
    /// with [`IDENT_1016`](scp_ffi_common::error_codes::IDENT_1016) — an honest
    /// "no production backend" error, never a silently-valid `true` (spec §9:187,
    /// ADR-062 §Decision 3). This is the free-function verify surface, which fails
    /// closed with no identity/DHT/custody precondition.
    #[cfg(not(feature = "testing"))]
    #[test]
    fn verify_device_attestation_fails_closed() {
        let msg = match crate::identity::identity_verify_device_attestation(
            "did:dht:z6MkExampleShippedBuild",
            "dGVzdC10b2tlbg==",
        ) {
            Ok(_) => panic!(
                "shipped device-attestation verify must FAIL CLOSED — never return a \
                 silently-valid result without a real backend"
            ),
            Err(err) => err.to_string(),
        };
        assert!(
            msg.contains(scp_ffi_common::error_codes::IDENT_1016),
            "shipped verify must fail closed with SCP-IDENT-1016, got: {msg}"
        );
    }
}
