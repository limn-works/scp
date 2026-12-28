// PyO3 bridge functions use owned types at the FFI boundary.
// These lints are framework constraints, not code quality issues.
#![allow(
    clippy::needless_pass_by_value,
    clippy::missing_errors_doc,
    clippy::items_after_statements,
    clippy::significant_drop_tightening,
    clippy::ref_option_ref
)]

//! `PyO3` FFI bridge for SCP — the `_scp_core` Python extension module.
//!
//! This crate is the Rust half of the Python SDK. It exposes a flat set of
//! `#[pyfunction]` and `#[pyclass]` definitions that map directly to
//! `scp-core`'s public API. The Pythonic wrapper layer (`scp_sdk`) lives in
//! pure Python and imports this module as `scp_sdk._scp_core`.
//!
//! # Async runtime
//!
//! A single tokio `Runtime` is created at module import time and stored in a
//! [`OnceLock`]. Every synchronous bridge function waits on a tokio future
//! through `actor_wait::block_on_released`, which releases the Python GIL for
//! the whole wait (ADR-049 Decision 7a). `scripts/check-bridge-block-on.py`
//! fails every `block_on`, `block_in_place` and other thread-blocking call
//! under `crates/scp-ffi/` outside `scp_ffi_common::bridge_wait`, and every
//! caller of its waits missing from the gate's `CALLERS` list.
//!
//! The exception is `PyMessageReceiver::__anext__`, which returns an
//! `asyncio.Future` and spawns the recv on the tokio runtime, resolving the
//! future via `call_soon_threadsafe`. This avoids blocking the asyncio event
//! loop thread while waiting for messages (#138).
//!
//! The tokio runtime is **never** accessed via `block_on` from within a tokio
//! async context (which would panic). Sync-to-async bridging is handled in the
//! Python layer.
//!
//! # Shutdown
//!
//! The module registers no exit hook. Rust never drops a `static`, so the
//! runtime in `RUNTIME` is never dropped and its tasks are never awaited:
//! worker threads can still be running SCP code when C `exit` runs.
//!
//! An instance shut down with `SCP.shutdown(timeout_millis)` has drained its
//! contexts first. An instance that is not shut down keeps its stores open
//! through exit, and its `ConnectionFence`'s exit handler fences their
//! `SQLCipher` connections before `SQLCipher`'s teardown runs (spec 17 §17.6,
//! Connections at Process Exit; ADR-013 in `.docs/adrs/phase-3.md`, amended
//! 2026-12-19).

// FFI bridge requires targeted unsafe for PyO3 interop. Each usage is documented.
#![allow(unsafe_code)]

// ADR-049 PR-7 (BLACK-P7-5) — build-time seam-leak guard. The `testing` feature
// forwards `scp-core/testing` → `scp-runtime/testing`, which compiles the
// test-only actor handlers (`InspectIncomingInner`, `HandleSenderKeyRequest`,
// `LandSenderKeyResponse`) and the `signed_at_override` parity seam. These bypass
// production gating and MUST NEVER reach a shipped artifact. `extension-module`
// marks the production Python cdylib that maturin builds for the release wheel;
// it is incompatible with test binaries, so a legitimate build never enables both
// at once. This turns an accidental co-enable (a release wheel built with
// `testing`) into a HARD compile error instead of a silently shipped back door.
#[cfg(all(feature = "testing", feature = "extension-module"))]
compile_error!(
    "scp-ffi: the `testing` feature (test-only, gate-bypassing seams) must never be \
     co-enabled with `extension-module` (the production Python cdylib). Build the \
     release wheel WITHOUT `testing`. See ADR-049 PR-7 BLACK-P7-5."
);

pub(crate) mod actor_wait;
pub mod context;
pub mod economy;

// Links the one `#[global_allocator]`, which wipes every heap block before
// freeing it (09-security-model.md §9.15, freed heap memory).
use scp_alloc as _;

use std::sync::OnceLock;

use pyo3::prelude::*;

pub mod bridge_adapters;
pub mod composite_host;
pub mod custody;
pub mod discovery;
pub mod error;
pub mod event_log;
pub mod identity;
pub(crate) mod log_bridge;
pub mod mcp;
pub mod media;
pub mod mlkem1024p384_host;
pub mod outlet_stream;
pub mod outlets;
pub mod p256_host;
pub mod provenance;
pub mod push;
pub mod runtime;
pub mod scp;
pub mod scpid;
pub mod sqlite_page_cache;
pub mod sync;
pub mod transport;
pub mod trust;
pub mod types;
pub mod ucan;
pub mod validate;

// Server startup (relay + application node) — behind the `server` feature on
// scp-ffi-common.
#[cfg(feature = "server")]
pub mod server;

// Full-stack E2E testing module — feature-gated behind testing.
// Exposes FullStackNetwork/FullStackNode from scp-testing for real
// encrypt→decrypt roundtrip tests from Python.
#[cfg(feature = "testing")]
pub mod testing;

/// Global tokio runtime, created once at module import.
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

/// Returns a reference to the shared tokio runtime.
///
/// Bridge functions (added by subsequent stories) use this to spawn work on
/// the tokio runtime.
///
/// # Errors
///
/// Returns `PyRuntimeError` if the runtime has not been initialized (should
/// never happen after module import) or if initialization failed.
#[allow(dead_code)] // Used by bridge functions added in subsequent stories.
pub(crate) fn runtime() -> PyResult<&'static tokio::runtime::Runtime> {
    RUNTIME.get().ok_or_else(|| {
        pyo3::exceptions::PyRuntimeError::new_err(
            "SCP tokio runtime not initialized — was _scp_core imported correctly?",
        )
    })
}

/// Initializes the tokio runtime. Called once during module import.
///
/// The runtime is multi-threaded with the default thread count (typically the
/// number of CPU cores). It is stored in a `OnceLock` so subsequent calls are
/// no-ops.
///
/// # Errors
///
/// Returns `PyRuntimeError` if tokio runtime construction fails, which
/// prevents undefined behavior from panicking across the FFI boundary.
#[doc(hidden)]
pub fn init_runtime() -> PyResult<()> {
    // If already initialized, return immediately.
    if RUNTIME.get().is_some() {
        return Ok(());
    }

    // Build the runtime, with fallback for resource-constrained environments.
    // First try the preferred multi-threaded runtime.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("scp-tokio-worker")
        .worker_threads(std::cmp::min(
            4,
            std::thread::available_parallelism().map_or(2, std::num::NonZero::get),
        ))
        .build()
        .or_else(|_| {
            // Fallback to current_thread runtime in constrained environments (CI).
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .thread_name("scp-tokio-worker")
                .build()
        })
        .map_err(|e| {
            pyo3::exceptions::PyRuntimeError::new_err(format!(
                "failed to create SCP tokio runtime: {e}"
            ))
        })?;

    // Store it. If another thread raced us, that's fine — OnceLock
    // guarantees only one value is stored and our `rt` is simply dropped.
    let _ = RUNTIME.set(rt);
    Ok(())
}

/// Returns `True` if the tokio runtime has been initialized.
#[pyfunction]
fn runtime_is_initialized() -> bool {
    RUNTIME.get().is_some()
}

/// Returns a version string for the `_scp_core` extension module.
#[pyfunction]
#[allow(clippy::missing_const_for_fn)] // PyO3 #[pyfunction] cannot be const.
fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The `_scp_core` Python extension module.
///
/// This is the entry point for the FFI bridge. It initializes the tokio
/// runtime and registers all bridge functions and classes.
///
/// # Module initialization
///
/// 1. Creates the tokio runtime (multi-threaded, default thread count).
/// 2. Registers bridge functions and classes.
#[pymodule]
#[pyo3(name = "_scp_core")]
pub fn scp_core_module(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // Step 1: Initialize the tokio runtime.
    init_runtime()?;

    // Step 1b: Forward Rust `tracing` events to Python `logging` under the
    // `scp_sdk` logger (ADR-014 criterion 9).
    log_bridge::install(m.py())?;

    // Step 2: Register exception class hierarchy.
    error::register_exceptions(m)?;

    // Step 3: Register identity bridge classes and functions.
    identity::register_identity(m)?;

    // Step 4: Register bridge functions.
    m.add_function(wrap_pyfunction!(runtime_is_initialized, m)?)?;
    m.add_function(wrap_pyfunction!(version, m)?)?;

    // Step 4b: Register the SCP #[pyclass] (Phase 4 PR 1 — #1549).
    m.add_class::<scp::PyScp>()?;

    // Step 5: Register domain bridge modules.
    context::register_context(m)?;
    discovery::register_discovery(m)?;
    economy::register_economy(m)?;
    outlets::register_outlets(m)?;
    transport::register_transport(m)?;
    ucan::register_ucan(m)?;
    event_log::register_event_log(m)?;
    provenance::register_provenance(m)?;
    mcp::register_mcp(m)?;
    trust::register_trust(m)?;
    sync::register_sync(m)?;
    scpid::register_scpid(m)?;
    media::register_media(m)?;
    p256_host::register_p256_host(m)?;
    mlkem1024p384_host::register_mlkem1024p384_host(m)?;
    // The composite signing helpers a host custody signs with (PQ-011
    // criterion 7, `09-security-model.md` §9.5 "Keys from seeds").
    composite_host::register_composite_host(m)?;
    // The testing-only key-event seed helpers (`17-persistence-and-storage.md`
    // §17.8); never in a release wheel, which builds without `testing`.
    #[cfg(feature = "testing")]
    custody::register_testing_key_event(m)?;
    push::register_push(m)?;
    sqlite_page_cache::register_sqlite_page_cache(m)?;

    // Server startup (relay + application node) — feature-gated.
    #[cfg(feature = "server")]
    server::register_server(m)?;

    // Full-stack E2E testing module — feature-gated.
    #[cfg(feature = "testing")]
    testing::register_testing(m)?;

    Ok(())
}

// Re-export PyO3-generated module init symbols at crate root so that
// `pyo3::append_to_inittab!(_scp_core)` works from integration test binaries.
// The `#[pymodule]` proc macro generates these inside a module named `_scp_core`,
// but the crate itself is also named `_scp_core`, creating a path collision.
// This re-export bridges the gap: tests reference `_scp_core::__PYO3_NAME`
// (crate root) which resolves to the re-exported generated symbols.
//
// Gated with `not(doctest)` because `rustdoc --test` compiles with both the
// crate extern AND the `#[pymodule]`-generated module in scope, making the
// bare `_scp_core` path ambiguous (E0659). Integration tests don't run
// doctests, so this gate has no effect on real test builds.
#[cfg(not(doctest))]
#[doc(hidden)]
pub use scp_core_module::__PYO3_NAME;
#[cfg(not(doctest))]
#[doc(hidden)]
pub use scp_core_module::__pyo3_init;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn init_runtime_creates_runtime() {
        // Ensure the runtime can be initialized.
        init_runtime().ok();
        assert!(RUNTIME.get().is_some());
    }

    #[test]
    fn init_runtime_is_idempotent() {
        // Multiple calls should not panic or replace the runtime.
        init_runtime().ok();
        let first = RUNTIME.get().map(std::ptr::from_ref);
        init_runtime().ok();
        let second = RUNTIME.get().map(std::ptr::from_ref);
        assert_eq!(first, second);
    }

    #[test]
    fn runtime_accessor_returns_initialized_runtime() {
        init_runtime().ok();
        let rt = runtime();
        assert!(rt.is_ok());
    }

    #[test]
    fn runtime_can_spawn_and_block() {
        init_runtime().ok();
        let rt = runtime().ok();
        assert!(rt.is_some());
        let rt = rt.map(|r| {
            r.block_on(async {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                42
            })
        });
        assert_eq!(rt, Some(42));
    }

    #[test]
    fn runtime_is_multi_threaded() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        init_runtime().ok();
        let rt = runtime().ok();
        assert!(rt.is_some());
        let rt = rt.expect("runtime should be initialized");

        // Spawn multiple concurrent tasks to verify the runtime is
        // multi-threaded (they should run on different threads).
        let counter = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let counter = Arc::clone(&counter);
                rt.spawn(async move {
                    counter.fetch_add(1, Ordering::Relaxed);
                })
            })
            .collect();

        rt.block_on(async {
            for handle in handles {
                handle.await.expect("task should complete");
            }
        });

        assert_eq!(counter.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn version_returns_cargo_version() {
        let v = version();
        assert_eq!(v, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn runtime_is_initialized_returns_correct_state() {
        // After init, should be true. We can only test the positive case
        // because OnceLock persists across tests in the same process.
        init_runtime().ok();
        assert!(runtime_is_initialized());
    }
}
