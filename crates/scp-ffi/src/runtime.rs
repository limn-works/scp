//! Global runtime registry mapping context IDs to live `scp-core` objects.
//!
//! The FFI bridge functions accept `context_id: &str` parameters but need
//! access to both the shared [`Supervisor`](scp_core::context::supervisor::Supervisor) (for lifecycle, membership,
//! governance, and messaging operations) and per-context FFI-specific state
//! (outlet registries, event logs, UCAN state, message channels).
//!
//! # Architecture (post-#386 rewrite)
//!
//! Context lifecycle is delegated to a shared [`Supervisor`](scp_core::context::supervisor::Supervisor) which holds
//! the canonical membership, role, governance, broadcast, and TTL state.
//! Per-context FFI-specific state (outlet registries, event logs, UCAN
//! revocation/nonce tracking, outlet handlers, message channels) lives in
//! [`FfiBridgeState`] — a thin struct that does NOT duplicate any
//! `ContextManager` state.
//!
//! # Safety: Single-Tenant Only
//!
//! **All registries in this module are process-global.** In multi-tenant
//! deployments (e.g., Django/FastAPI serving multiple SCP users), all tenants
//! share these registries. Context IDs and identity DIDs from one tenant are
//! accessible to another. This is a known architectural limitation.
//!
//! The NAPI (`Node.js`) and `UniFFI` (Swift/Kotlin) bridges avoid this
//! issue by using per-instance handle objects instead of global registries.
//! The `PyO3` bridge must be refactored to match.
//!
//! # Pattern
//!
//! Uses [`DashMap`] for lock-free concurrent reads. Most bridge operations
//! read per-context state (`with_ffi_state`); writes are infrequent. `DashMap`
//! uses internal sharding to eliminate reader contention — critical for
//! free-threaded Python (PEP 703) and high-throughput async workloads.
//!
//! # Lifecycle
//!
//! 1. `py_context_create` delegates to `ContextManager::create_context`, then
//!    registers FFI-specific state via [`register_ffi_state`].
//! 2. Bridge functions call [`with_ffi_state`] for FFI-specific state and
//!    [`supervisor`] for the shared `Supervisor`.
//!
//! # Context Discovery (SCP-213)
//!
//! The SCP relay is a dumb blob store routing by `RoutingId` -- it has no
//! concept of which DID belongs to which context or what contexts exist.
//! Context discovery is therefore **client-side**: the [`KnownContext`]
//! registry tracks context-to-routing-id-to-relay mappings locally.
//!
//! # Error Propagation
//!
//! All public functions return `Result<T, ScpPyError>`, propagating typed
//! errors directly to the Python exception hierarchy without string
//! roundtripping.

use pyo3::Python;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use dashmap::DashMap;
use scp_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_core::context::outlets::OutletRegistry;
use scp_core::context::persistence::ContextPersistence;
use scp_core::context::providers::{
    MerkleEventLogProvider, ProtocolRepositoryContextBridge, ProtocolRepositoryEventLogBridge,
};
use scp_core::context::roles::ContextRoleState;
use scp_core::crypto::mls::provider::NodeMlsFactory;
use scp_core::crypto::ucan::nonce::NonceTracker;
use scp_core::crypto::ucan::revoke::RevocationList;
use scp_core::store::ProtocolRepository;
use scp_event_log::EventLog;
use scp_ffi_common::bridge_instance::BridgeInstanceCore;
use scp_ffi_common::bridge_instance::StreamRegistry;
// Re-export `CoreFields` at `crate::runtime::CoreFields` so the
// `pyscp_check_handle!` macro can refer to it as
// `$crate::runtime::CoreFields`.
use scp_clock::{Clock, SystemClock};
use scp_did::DidDocument;
pub use scp_ffi_common::bridge_instance::CoreFields;
use scp_identity::dht::ScpIdentity;
use scp_platform::PlatformError;
use scp_platform::encrypting_adapter::EncryptingAdapter;
use scp_platform::in_memory::InMemoryStorage;
use scp_platform::sqlite::SqliteStorage;
use scp_platform::traits::Storage;
use std::path::PathBuf;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

// Re-export `KnownContext` from scp-ffi-common so that existing callers
// (`context.rs`, `mcp.rs`) can continue using `crate::runtime::KnownContext`.
pub use scp_ffi_common::bridge_instance::KnownContext;

use crate::context::PyMessage;
use crate::error::ScpPyError;

/// Runtime handle-affinity enforcement at every `#[pyfunction]` entry point
/// that accepts a handle.
///
/// The caller passes a [`CoreFields`] reference as the first argument (typically
/// `&self.inner.core` on a `PyScp` method, or `&bi.core` where `bi` is a
/// `&PyBridgeInstance` already in scope). The macro then checks that each
/// supplied `$handle.instance_id` matches the core's `instance_id`. On
/// mismatch, returns a [`ScpPyError::UcanError`] with code
/// [`scp_ffi_common::error_codes::PERM_3030`] (mapped via the
/// [`From<HandleAffinityError>`](scp_ffi_common::bridge_instance::HandleAffinityError)
/// conversion).
///
/// Sub-slice A of #1549 Phase 4 PR 4 reintroduced the explicit `$core`
/// parameter so per-`PyBridgeInstance` call paths can flow their own core
/// through without routing via the process-global default. Sub-slices B-E
/// update every call site.
///
/// The affinity check is never blocked by transient lifecycle state
/// (e.g., a suspended bridge) because it is a pure `u64` comparison that
/// does not touch transport or `ContextManager` state.
///
/// # Example
///
/// ```ignore
/// #[pyfunction]
/// pub fn example(scp: &PyScp, handle: &SomeHandle) -> PyResult<()> {
///     pyscp_check_handle!(&scp.inner.core, handle);
///     // ... real work ...
///     Ok(())
/// }
/// ```
#[macro_export]
macro_rules! pyscp_check_handle {
    ($core:expr, $($handle:expr),+ $(,)?) => {{
        let __core: &$crate::runtime::CoreFields = $core;
        $(
            __core
                .check_handle($handle.instance_id)
                .map_err($crate::error::ScpPyError::from)?;
        )+
    }};
}

/// A sync outlet handler function that takes JSON input and returns JSON output.
///
/// Stored in the FFI bridge state when Python callers register outlet handlers
/// via [`register_outlet_handler`]. The FFI bridge dispatches outlet invocations
/// through these handlers instead of echoing validated input.
///
/// See SCP-212 and ADR-010 for the handler registration design.
pub type OutletHandler =
    Arc<dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync>;

// ---------------------------------------------------------------------------
// ContextManager (shared, process-global)
// ---------------------------------------------------------------------------

/// Returns a reference to the shared [`Supervisor`](scp_core::context::supervisor::Supervisor) from the given
/// bridge instance.
///
/// Delegates to [`PyBridgeInstance::core`] → [`CoreFields::try_supervisor`](scp_ffi_common::bridge_instance::CoreFields::try_supervisor).
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the `ContextManager` has not been
/// attached to the instance yet (i.e., `init_context_manager` has not been
/// called), or if the bridge is currently suspended.
pub fn supervisor(
    bi: &PyBridgeInstance,
) -> Result<&Arc<scp_core::context::supervisor::Supervisor>, ScpPyError> {
    // Suspended: return error (recoverable — caller should call resume()).
    // AlreadyShutDown: warn only. Shutdown already destroyed MLS groups,
    // cleared registries, and disconnected transport — operations will fail
    // naturally. Returning an error breaks test suites that call shutdown
    // before exit, since OnceLock cannot be re-initialized.
    if bi.core.is_suspended() {
        return Err(ScpPyError::context(
            "bridge is suspended — call resume() before performing operations".to_owned(),
        ));
    }
    if bi.core.is_shutdown() {
        tracing::warn!("context_manager() called after shutdown — operations may fail");
    }
    bi.core.try_supervisor().ok_or_else(|| {
        ScpPyError::context(
            "ContextManager not yet attached — call py_context_create, \
             py_context_join, py_context_import, or init_context_manager first"
                .to_owned(),
        )
    })
}

// ---------------------------------------------------------------------------
// PyBridgeInstance (per-bridge concrete struct wrapping CoreFields — #1549 Phase 4)
// ---------------------------------------------------------------------------

/// `SQLCipher` key-material selector for [`StorageConfig::Sqlite`] (spec §17.6).
///
/// The caller supplies EITHER raw key material OR a passphrase — never both,
/// never neither. The sum type makes that mutual exclusion unrepresentable as
/// an invalid state: there is exactly one happy path per variant. Both forms
/// are wrapped in [`Zeroizing`] so they are wiped from memory on drop. This
/// mirrors the `NAPI` and `UniFFI` bridges' `SqliteKeyMaterial`.
///
/// - [`SqliteKeyMaterial::Raw`] feeds [`SqliteStorage::new`] directly (raw-key
///   mode; the existing, unchanged path).
/// - [`SqliteKeyMaterial::Passphrase`] feeds
///   [`SqliteStorage::with_passphrase`], which derives the `SQLCipher` PRAGMA
///   key from the passphrase via the shared Argon2id parameterization with a
///   persisted per-database salt sidecar.
///
/// Does NOT derive `Debug`: a custom redacting [`std::fmt::Debug`] impl keeps
/// the key/passphrase bytes out of logs and panic messages (defense in depth).
#[derive(Clone)]
pub enum SqliteKeyMaterial {
    /// Raw encryption key material (32 bytes recommended).
    Raw(Zeroizing<Vec<u8>>),
    /// Human-chosen passphrase; the `SQLCipher` key is derived via Argon2id.
    Passphrase(Zeroizing<String>),
}

impl std::fmt::Debug for SqliteKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key or passphrase bytes — only the variant and a
        // length hint for the raw case. Mirrors the NAPI/UniFFI redacting impl.
        match self {
            Self::Raw(bytes) => {
                write!(
                    f,
                    "SqliteKeyMaterial::Raw(<redacted {} bytes>)",
                    bytes.len()
                )
            }
            Self::Passphrase(_) => write!(f, "SqliteKeyMaterial::Passphrase(<redacted>)"),
        }
    }
}

/// Storage configuration selector for [`PyBridgeInstance::with_storage_py`].
///
/// Two variants are supported:
/// - [`StorageConfig::InMemory`] — encrypted in-memory storage (ephemeral).
/// - [`StorageConfig::Sqlite`] — persistent `SQLCipher`-encrypted storage on
///   disk. The key material is a [`SqliteKeyMaterial`]: EITHER raw key bytes
///   (`key`) OR a passphrase (`passphrase`), each held in [`Zeroizing`] so it
///   is wiped from memory as soon as the config is consumed.
///
/// Keeping this as an enum (instead of a string parameter) means adding future
/// variants is an additional arm, not a breaking API change.
#[derive(Debug, Clone)]
pub enum StorageConfig {
    /// In-memory encrypted storage (default; lost on process exit).
    InMemory,
    /// `SQLCipher`-encrypted storage at `{path}/scp.db`.
    ///
    /// Wraps [`scp_platform::sqlite::SqliteStorage`]. Persists across
    /// process restarts. The `key` selects raw-key vs. passphrase derivation
    /// via [`SqliteKeyMaterial`]; both forms are wrapped in [`Zeroizing`] so
    /// the caller's copy is wiped after construction.
    Sqlite {
        /// Directory the database file is created in.
        path: PathBuf,
        /// Raw key material or passphrase (exactly one — see
        /// [`SqliteKeyMaterial`]).
        key: SqliteKeyMaterial,
    },
}

/// Bridge-internal error returned by [`PyBridgeInstance::with_storage_py`]
/// when a persistence backend cannot be initialized.
///
/// Converted to [`ScpPyError`] at the `PyScp::with_storage` factory surface.
/// Kept as a dedicated enum so the `runtime` layer does not depend on the
/// bridge error vocabulary and so new backends (e.g. encrypted filesystem)
/// can extend the enum without touching every caller.
#[derive(Debug)]
pub enum StorageInitError {
    /// `SqliteStorage::new` failed — directory permission denied, key
    /// mismatch on an existing DB, `SQLCipher` init error, and so on.
    SqliteOpen {
        /// The directory path the caller asked for (for the error message).
        path: String,
        /// The underlying `scp-platform` error rendered via `Display`.
        message: String,
    },
    /// Another store holds the directory's advisory lock, in this process or
    /// another (`PlatformError::StorageLockHeld`; spec §17.6 "One Opener per
    /// Durable Directory").
    LockHeld {
        /// The directory path the caller asked for (for the error message).
        path: String,
        /// The underlying `scp-platform` error rendered via `Display`.
        message: String,
    },
    /// The build's `NODE_LIST_POINTER` breaks a rule its constructor
    /// applies, so the SDK does not start (`09-security-model.md` §9.6.4):
    /// `SCP-IDENT-1138`. Judged before any store opens.
    ReleasePointerRefused(scp_ffi_common::release_pointer::ReleasePointerRefused),
}

impl StorageInitError {
    /// Builds the variant for a failed `SqliteStorage` open: the typed
    /// lock-still-held condition keeps its own variant, every other open
    /// failure is [`Self::SqliteOpen`].
    #[must_use]
    pub fn from_open_failure(path: String, err: &scp_platform::PlatformError) -> Self {
        let message = err.to_string();
        if matches!(err, scp_platform::PlatformError::StorageLockHeld { .. }) {
            Self::LockHeld { path, message }
        } else {
            Self::SqliteOpen { path, message }
        }
    }

    /// The registered `SCP-STORAGE-` code for this failure
    /// (`.docs/standards/sdk-common.md` §Registered SCP-STORAGE- codes):
    /// `8005` for a held lock, `8004` for every other open failure.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::SqliteOpen { .. } => scp_ffi_common::error_codes::STORAGE_8004,
            Self::LockHeld { .. } => scp_ffi_common::error_codes::STORAGE_8005,
            Self::ReleasePointerRefused(refusal) => refusal.code(),
        }
    }
}

impl std::fmt::Display for StorageInitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SqliteOpen { path, message } => {
                write!(f, "failed to open SQLCipher storage at {path}: {message}")
            }
            Self::LockHeld { path, message } => {
                write!(
                    f,
                    "SQLCipher storage at {path} is held by another store: {message}"
                )
            }
            Self::ReleasePointerRefused(refusal) => write!(f, "{refusal}"),
        }
    }
}

impl std::error::Error for StorageInitError {}

/// The class each construction failure raises: a store that did not open
/// is a validation error carrying its `SCP-STORAGE-` code, and the build's
/// refused release pointer is an identity error carrying `SCP-IDENT-1138`
/// (`09-security-model.md` §9.6.4), the class the `UniFFI` bridge raises
/// for the same failure.
impl From<StorageInitError> for crate::error::ScpPyError {
    fn from(err: StorageInitError) -> Self {
        let message = err.to_string();
        let code = err.code().to_owned();
        match err {
            StorageInitError::SqliteOpen { .. } | StorageInitError::LockHeld { .. } => {
                Self::ValidationError { message, code }
            }
            StorageInitError::ReleasePointerRefused(_) => Self::IdentityError { message, code },
        }
    }
}

/// Concrete storage provider backing a [`PyBridgeInstance`].
///
/// Wraps one of two encrypted storage backends. Implements
/// [`scp_platform::traits::Storage`] by dispatching method calls to the
/// inner backend inside a single `async move { match }` block, which keeps
/// the RPITIT return type consistent across variants.
///
/// Both inner types also satisfy `EncryptedStorage`, but the enum itself is
/// not `EncryptedStorage` because the sealed trait lives in `scp-platform`
/// and cannot be implemented here. Call sites that need
/// [`scp_core::store::ProtocolRepository`] dispatch on the variant and
/// construct the concrete `ProtocolRepository<S>` directly (see the
/// `build_persistence_provider` helper in this module).
#[derive(Clone)]
pub enum StorageProvider {
    /// Encrypted in-memory storage.
    InMemoryEncrypted(Arc<EncryptingAdapter<InMemoryStorage>>),
    /// `SQLCipher`-encrypted on-disk storage.
    Sqlite(Arc<SqliteStorage>),
}

impl StorageProvider {
    /// Constructs an in-memory encrypted provider with a fresh random key.
    #[must_use]
    pub fn new_in_memory_encrypted() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut *key);
        Self::InMemoryEncrypted(Arc::new(EncryptingAdapter::new(
            InMemoryStorage::new(),
            key,
        )))
    }

    /// Returns the closer for the variant's durable store, or `None` for
    /// [`StorageProvider::InMemoryEncrypted`], which holds no advisory lock.
    ///
    /// For [`StorageProvider::Sqlite`] the closer owns a clone of the
    /// `Arc<SqliteStorage>` and calls [`SqliteStorage::close`], releasing the
    /// advisory lock on `scp.db.lock` even while other `Arc<SqliteStorage>`
    /// references remain alive. The `PyO3` bridge returns it from
    /// `BridgeInstanceCore::durable_store_closer`, so `SCP.shutdown()` closes
    /// the store after the Supervisor drain (ADR-049 Decision 16).
    #[must_use]
    pub fn durable_store_closer(
        &self,
    ) -> Option<scp_ffi_common::bridge_instance::DurableStoreCloser> {
        match self {
            Self::InMemoryEncrypted(_) => None,
            Self::Sqlite(storage) => {
                let storage = Arc::clone(storage);
                Some(Box::new(move || storage.close()))
            }
        }
    }
}

impl Storage for StorageProvider {
    async fn store(&self, key: &str, data: &[u8]) -> Result<(), PlatformError> {
        match self {
            Self::InMemoryEncrypted(s) => s.store(key, data).await,
            Self::Sqlite(s) => s.store(key, data).await,
        }
    }

    async fn retrieve(&self, key: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        match self {
            Self::InMemoryEncrypted(s) => s.retrieve(key).await,
            Self::Sqlite(s) => s.retrieve(key).await,
        }
    }

    async fn delete(&self, key: &str) -> Result<(), PlatformError> {
        match self {
            Self::InMemoryEncrypted(s) => s.delete(key).await,
            Self::Sqlite(s) => s.delete(key).await,
        }
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, PlatformError> {
        match self {
            Self::InMemoryEncrypted(s) => s.list_keys(prefix).await,
            Self::Sqlite(s) => s.list_keys(prefix).await,
        }
    }

    async fn delete_prefix(&self, prefix: &str) -> Result<u64, PlatformError> {
        match self {
            Self::InMemoryEncrypted(s) => s.delete_prefix(prefix).await,
            Self::Sqlite(s) => s.delete_prefix(prefix).await,
        }
    }

    async fn exists(&self, key: &str) -> Result<bool, PlatformError> {
        match self {
            Self::InMemoryEncrypted(s) => s.exists(key).await,
            Self::Sqlite(s) => s.exists(key).await,
        }
    }
}

/// `PyO3`-specific concrete bridge instance owning the bridge-agnostic
/// [`CoreFields`] plus `PyO3`-specific typed fields.
///
/// Replaces the type-erased `Box<dyn Any>` slots that previously lived on
/// `BridgeInstance`. Each typed field is owned by the per-bridge struct so
/// shutdown and handle-affinity enforcement flow through a single concrete
/// type.
///
/// Handle types carry [`CoreFields::instance_id`] and pass it to
/// [`CoreFields::check_handle`] at every FFI entry point, rejecting
/// cross-instance handle reuse with [`scp_ffi_common::bridge_instance::HandleAffinityError`].
pub struct PyBridgeInstance {
    /// Bridge-agnostic core state (transport, known contexts, rate limiters,
    /// DID resolver, lifecycle flags, `CancellationToken`, `JoinSet`,
    /// `instance_id`, etc.).
    pub(crate) core: CoreFields,

    /// Identity registry: `DID → IdentityEntry`. `PyO3`-specific because the
    /// `IdentityEntry` stores `Arc<FfiKeyCustody>` which is a `PyO3`-bridge
    /// crate concrete type that `scp-ffi-common` cannot know about.
    pub(crate) identity_registry: Arc<DashMap<String, IdentityEntry>>,
    /// Test seam: once set, the supervisor's wrapping custody source answers
    /// an identity with no custody registered on this instance from this one
    /// in-memory custody instead of failing closed. Set only by
    /// `serve_unregistered_wrapping_keys_from_test_custody`, for fixtures that
    /// create contexts for DIDs they never registered; a shipped build does
    /// not compile it.
    #[cfg(feature = "testing")]
    pub(crate) unregistered_identity_wrapping_custody:
        Arc<std::sync::OnceLock<Arc<scp_platform::testing::InMemoryKeyCustody>>>,

    /// Encrypted storage provider — [`StorageProvider`] enum dispatching
    /// between `EncryptingAdapter<InMemoryStorage>` and `SqliteStorage`.
    /// `OnceLock` because it is set once at construction via
    /// [`PyBridgeInstance::with_storage_py`] (driven from Python by
    /// `SCP.with_storage({...})`). Typed (not `dyn`) because the `Storage`
    /// trait is not dyn-compatible (RPITIT).
    pub(crate) storage_provider: OnceLock<StorageProvider>,

    // -----------------------------------------------------------------
    // #1549 Phase 4 PR 2 commit 1 — additive typed fields replacing
    // process-global singletons in later commits.
    // -----------------------------------------------------------------
    /// Per-context FFI bridge state registry (replaces `FFI_BRIDGE_STATE`).
    ///
    /// Migrated from a process-global `OnceLock<DashMap<String, FfiBridgeState>>`
    /// singleton in commit 3. Wrapped in `Arc` so the existing free-function
    /// helpers (`with_ffi_state` / `register_ffi_state` / `remove_ffi_state`)
    /// can borrow it as `&'static` via the default-instance fallback pattern
    /// established for `identity_registry`.
    pub(crate) ffi_bridge_state: Arc<DashMap<String, FfiBridgeState>>,

    /// Release marks: the ids whose [`FfiBridgeState`] a close released, each
    /// with its [`ReleaseMark`].
    pub(crate) released_contexts: std::sync::Mutex<HashMap<String, ReleaseMark>>,

    /// MCP server registry (replaces `SERVER_REGISTRY` in `mcp.rs`).
    ///
    /// Migrated from a process-global `OnceLock<DashMap<String, McpServerState>>`
    /// singleton in commit 4. Cleared by
    /// [`BridgeInstanceCore::bridge_specific_shutdown`] so server shutdown
    /// senders drop during instance shutdown.
    pub(crate) mcp_server_registry: Arc<DashMap<String, crate::mcp::McpServerState>>,

    /// MCP client registry (replaces `CLIENT_REGISTRY` in `mcp.rs`).
    ///
    /// Migrated from a process-global `OnceLock<DashMap<String, McpClientState>>`
    /// singleton in commit 4. Cleared by
    /// [`BridgeInstanceCore::bridge_specific_shutdown`] so client connections
    /// drop during instance shutdown.
    pub(crate) mcp_client_registry: Arc<DashMap<String, crate::mcp::McpClientState>>,

    /// Most recently connected relay URL (replaces `CONNECTED_RELAY_URL` in
    /// `transport.rs`).
    ///
    /// Migrated from a process-global `OnceLock<RwLock<Option<String>>>`
    /// singleton in commit 8. Distinct from `CoreFields::pending_relay_url`:
    /// that tracks the pending URL saved for resume; this tracks the URL
    /// currently bound to an active `TransportManager`.
    pub(crate) connected_relay_url: RwLock<Option<String>>,

    /// Per-instance active outlet-stream registry (§5.4.5, SCP-OUT-037).
    ///
    /// Maps a `StreamHandleId` (the stream's `request_id` as lowercase hex)
    /// to the live [`StreamEntry`](crate::outlet_stream::StreamEntry) that
    /// owns the returned `StreamSessionHandle` (control plane) and its
    /// detached chunk receiver (data plane), plus the `invoker_did` pinned
    /// at open. Per-INSTANCE (not a process-global) so handle-affinity and
    /// no-bridge-globals hold: a stream opened on one bridge instance is
    /// invisible to another, and instance shutdown drops every live stream
    /// with the `Arc`. Entries are evicted when `poll_next` observes the
    /// terminal (channel-closed) sentinel.
    pub(crate) outlet_stream_registry:
        Arc<StreamRegistry<String, crate::outlet_stream::StreamEntry>>,

    /// Per-instance active cross-context streaming-saga registry (§5.4.5,
    /// SCP-OUT-047).
    ///
    /// Maps a saga id (the durable `SagaId` string minted at the
    /// Commit-transition) to the live
    /// [`StreamingSagaEntry`](scp_ffi_common::streaming_saga::StreamingSagaEntry)
    /// that owns A's plaintext operator-signed chunk receiver (handed out
    /// PROMPTLY at Commit, AC1) plus the pinned target-context id / invoker DID /
    /// `request_id` a truncated-close recovery keys on. Per-INSTANCE (not a
    /// process-global) so handle-affinity and no-bridge-globals hold — a saga
    /// opened on one bridge instance is invisible to another, and instance
    /// shutdown drops every live saga stream with the `Arc`. Entries are evicted
    /// when `poll_next` observes the terminal (channel-closed) sentinel. DISTINCT
    /// from `outlet_stream_registry` (same-context streams) so the two surfaces
    /// never collide on a handle id.
    pub(crate) outlet_streaming_saga_registry:
        Arc<StreamRegistry<String, scp_ffi_common::streaming_saga::StreamingSagaEntry>>,

    /// Shared full-stack test network (replaces `NETWORK` in `testing.rs`).
    ///
    /// Migrated from a process-global
    /// `std::sync::Mutex<Option<FullStackNetwork>>` singleton in commit 9.
    /// Feature-gated behind `testing` to mirror `testing.rs`
    /// which is only compiled with that feature.
    #[cfg(feature = "testing")]
    pub(crate) network: std::sync::Mutex<Option<scp_testing::fullstack::FullStackNetwork>>,

    /// The push platform enabled on this instance, whose wake signal
    /// `push_handle_wake` checks each payload against (ADR-025 criterion 4).
    ///
    /// Story PUSH-037's `push_enable` fills it; until then only the
    /// `testing` installer does, so a shipped build's wake raises
    /// `SCP-TRANS-5105`. Cleared on shutdown.
    pub(crate) push: scp_ffi_common::push::PushSlot<scp_core::discovery::PushPlatform>,
}

impl PyBridgeInstance {
    /// Constructs a new `PyBridgeInstance` without a `ContextManager` or
    /// storage provider. The `CoreFields` allocates a fresh monotonic
    /// `instance_id`, a fresh `CancellationToken`, and an empty `JoinSet`.
    ///
    /// With no storage it has nowhere to keep the delete token each PUBLISH
    /// draws (ADR-004 operations 1 and 5), so its relay connections fail
    /// every PUBLISH and DELETE closed
    /// ([`UnavailableDeleteTokenStore`](scp_transport::delete_token::UnavailableDeleteTokenStore)).
    #[must_use]
    pub fn new_py() -> Self {
        Self::over_core(CoreFields::new(Arc::new(
            scp_transport::delete_token::UnavailableDeleteTokenStore,
        )))
    }

    /// A `PyBridgeInstance` over `core`, with an empty storage slot and
    /// empty registries.
    fn over_core(core: CoreFields) -> Self {
        let outlet_stream_registry = Arc::new(StreamRegistry::new(&core));
        let outlet_streaming_saga_registry = Arc::new(StreamRegistry::new(&core));
        Self {
            core,
            identity_registry: Arc::new(DashMap::new()),
            #[cfg(feature = "testing")]
            unregistered_identity_wrapping_custody: Arc::default(),
            storage_provider: OnceLock::new(),
            ffi_bridge_state: Arc::new(DashMap::new()),
            released_contexts: std::sync::Mutex::new(HashMap::new()),
            mcp_server_registry: Arc::new(DashMap::new()),
            mcp_client_registry: Arc::new(DashMap::new()),
            connected_relay_url: RwLock::new(None),
            outlet_stream_registry,
            outlet_streaming_saga_registry,
            #[cfg(feature = "testing")]
            network: std::sync::Mutex::new(None),
            push: scp_ffi_common::push::PushSlot::default(),
        }
    }

    /// Constructs a `PyBridgeInstance` with explicit in-memory storage, for
    /// Rust-side tests only.
    ///
    /// Equivalent to `with_storage_py(StorageConfig::InMemory)` but
    /// infallible: in-memory construction performs no I/O and cannot fail,
    /// so this returns `Self` directly without a `Result`. This is the
    /// dev/test in-memory selection (spec §17.6), NOT a silent default —
    /// the public `SCP(config)` constructor still requires an explicit
    /// storage dict.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn new_in_memory_for_test() -> Self {
        Self::new_in_memory()
    }

    /// A `PyBridgeInstance` over `SQLCipher` storage in `dir`, for Rust-side
    /// tests that create an identity with a host custody provider, which
    /// storage that does not persist refuses (spec §17.3).
    #[cfg(test)]
    pub(crate) fn sqlite_for_test(dir: &std::path::Path) -> Result<Self, StorageInitError> {
        Self::with_storage_py(StorageConfig::Sqlite {
            path: dir.to_path_buf(),
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x5Cu8; 32])),
        })
    }

    /// A `PyBridgeInstance` with a fresh encrypted in-memory storage provider
    /// in its storage slot, whose relay connections keep their PUBLISH delete
    /// tokens in that same storage (ADR-004 operations 1 and 5).
    fn new_in_memory() -> Self {
        let provider = StorageProvider::new_in_memory_encrypted();
        let mut instance = Self::over_core(CoreFields::new(
            scp_ffi_common::bridge_runtime::delete_token_store(Arc::new(provider.clone())),
        ));
        instance.storage_provider = OnceLock::from(provider);
        instance
    }

    /// Constructs a new `PyBridgeInstance` configured per the given
    /// [`StorageConfig`].
    ///
    /// - [`StorageConfig::InMemory`] — creates an
    ///   `EncryptingAdapter<InMemoryStorage>` with a random AES-256-GCM
    ///   key. `CoreFields::persistence` is left unset; the existing
    ///   `build_persistence_provider` path constructs a
    ///   `ProtocolRepositoryContextBridge` from `storage_provider()` on
    ///   demand when `init_context_manager*` runs.
    /// - [`StorageConfig::Sqlite`] — opens a `SQLCipher`-encrypted database at
    ///   `{path}/scp.db` and attaches a
    ///   [`ProtocolRepositoryContextBridge<Arc<SqliteStorage>>`] to
    ///   `CoreFields::persistence`, so suspend / shutdown flush runs
    ///   against the persistent store. The same `Arc<SqliteStorage>` is
    ///   also registered as `storage_provider` so identity, event log,
    ///   trust, and MCP reads hit the same connection pool (one DB
    ///   connection per process — `SQLite` cannot share one across two
    ///   `SqliteStorage::new` calls). If opening fails, the
    ///   [`StorageInitError`] is returned to the caller
    ///   (and logged via `tracing::error!`) — no half-constructed bridge
    ///   is exposed.
    ///
    /// # Errors
    ///
    /// Returns [`StorageInitError::SqliteOpen`] if `SqliteStorage::new`
    /// fails (bad key, permission denied, corrupt file, schema mismatch), and
    /// [`StorageInitError::LockHeld`] if another store holds the directory's
    /// advisory lock.
    pub fn with_storage_py(cfg: StorageConfig) -> Result<Self, StorageInitError> {
        // The build's release pointer is judged before any store opens: a
        // pointer the constructor refuses never starts an SDK (spec 09
        // §9.6.4), and a build with no pointer starts.
        scp_ffi_common::release_pointer::judge_build_release_pointer()
            .map_err(StorageInitError::ReleasePointerRefused)?;
        match cfg {
            StorageConfig::InMemory => Ok(Self::new_in_memory()),
            StorageConfig::Sqlite { path, key } => {
                // Open the database once — `SqliteStorage` owns a single
                // `rusqlite::Connection` that every downstream consumer
                // (storage_provider + persistence) must share. An earlier
                // draft called `SqliteStorage::new` twice (once for the
                // provider, once for the persistence bridge) and hit
                // `SQLITE_BUSY` the moment both tried to write.
                //
                // Raw-key mode feeds `SqliteStorage::new`; passphrase mode feeds
                // `SqliteStorage::with_passphrase` (Argon2id key derivation with
                // a persisted per-database salt sidecar). Both share the same
                // single-open / shared-`Arc` / fail-closed contract below.
                // The instance's fence tracks every SQLCipher connection the
                // instance opens and fences them at process exit (spec §17.6,
                // Connections at Process Exit); the store keeps it. The SDK's
                // raw key bytes become the typed 32-byte key first, so a
                // malformed key constructs no fence.
                let open_result = match &key {
                    SqliteKeyMaterial::Raw(bytes) => <&[u8; 32]>::try_from(bytes.as_slice())
                        .map_err(|_| {
                            scp_platform::PlatformError::StorageError(format!(
                                "the SQLCipher key must be 32 bytes, got {}",
                                bytes.len()
                            ))
                        })
                        .and_then(|raw| {
                            let fence = scp_sqlite_pools::ConnectionFence::new()?;
                            SqliteStorage::new(&fence, &path, raw)
                        }),
                    SqliteKeyMaterial::Passphrase(pass) => scp_sqlite_pools::ConnectionFence::new()
                        .map_err(scp_platform::PlatformError::from)
                        .and_then(|fence| {
                            SqliteStorage::with_passphrase(&fence, &path, pass.as_bytes())
                        }),
                };
                let storage = open_result.map_err(|e| {
                    // FAIL CLOSED (spec §17.6): surface the error rather than
                    // degrading to in-memory. No silent fallback. The error
                    // message never carries key or passphrase bytes.
                    tracing::error!(
                        error = %e,
                        path = %path.display(),
                        "with_storage_py: SQLCipher open failed — returning error to caller, no in-memory fallback"
                    );
                    StorageInitError::from_open_failure(path.display().to_string(), &e)
                })?;
                let arc_storage = Arc::new(storage);
                // Build persistence bridge first so we can share
                // the same Arc across CoreFields + storage_provider.
                let repo = Arc::new(ProtocolRepository::new(Arc::clone(&arc_storage)));
                let persistence: Arc<dyn ContextPersistence + Send + Sync> =
                    Arc::new(ProtocolRepositoryContextBridge::new(Arc::clone(&repo)));
                // The relay connections' delete tokens over the same store
                // (ADR-004 operations 1 and 5).
                let core = CoreFields::with_persistence_arc(
                    persistence,
                    scp_ffi_common::bridge_runtime::delete_token_store(Arc::clone(&arc_storage)),
                );
                let outlet_stream_registry = Arc::new(StreamRegistry::new(&core));
                let outlet_streaming_saga_registry = Arc::new(StreamRegistry::new(&core));
                let instance = Self {
                    core,
                    identity_registry: Arc::new(DashMap::new()),
                    #[cfg(feature = "testing")]
                    unregistered_identity_wrapping_custody: Arc::default(),
                    storage_provider: OnceLock::new(),
                    ffi_bridge_state: Arc::new(DashMap::new()),
                    released_contexts: std::sync::Mutex::new(HashMap::new()),
                    mcp_server_registry: Arc::new(DashMap::new()),
                    mcp_client_registry: Arc::new(DashMap::new()),
                    connected_relay_url: RwLock::new(None),
                    outlet_stream_registry,
                    outlet_streaming_saga_registry,
                    #[cfg(feature = "testing")]
                    network: std::sync::Mutex::new(None),
                    push: scp_ffi_common::push::PushSlot::default(),
                };
                let _ = instance
                    .storage_provider
                    .set(StorageProvider::Sqlite(arc_storage));
                // `key` is a `SqliteKeyMaterial` wrapping `Zeroizing` raw
                // bytes or passphrase, zeroed on drop here. SQLCipher has
                // already retained its derived key internally, so the caller's
                // key material is safe to wipe at this point.
                drop(key);
                Ok(instance)
            }
        }
    }

    /// Returns a reference to the identity registry.
    #[must_use]
    pub const fn identity_registry(&self) -> &Arc<DashMap<String, IdentityEntry>> {
        &self.identity_registry
    }

    /// Returns a reference to the attached [`Supervisor`](scp_core::context::supervisor::Supervisor), if any.
    ///
    /// Convenience accessor that delegates to
    /// [`CoreFields::try_supervisor`](scp_ffi_common::bridge_instance::CoreFields::try_supervisor). Returns `None` until
    /// `init_context_manager` (or one of its variants) has been called.
    #[must_use]
    pub fn try_supervisor(&self) -> Option<&Arc<scp_core::context::supervisor::Supervisor>> {
        self.core.try_supervisor()
    }

    /// Returns a reference to the storage provider if initialized.
    #[must_use]
    pub fn storage_provider(&self) -> Option<&StorageProvider> {
        self.storage_provider.get()
    }

    /// Returns a reference to the per-context FFI bridge state registry.
    ///
    /// Wired into the existing `with_ffi_state` / `register_ffi_state` /
    /// `remove_ffi_state` free helpers in commit 3 via the default-instance
    /// fallback pattern established for `identity_registry`.
    #[must_use]
    pub const fn ffi_bridge_state(&self) -> &Arc<DashMap<String, FfiBridgeState>> {
        &self.ffi_bridge_state
    }

    /// Returns a reference to the MCP server registry.
    ///
    /// `pub(crate)` because `McpServerState` is itself `pub(crate)` — this
    /// accessor is used from `crate::mcp` to migrate the registry off the
    /// process-global `OnceLock` in commit 4.
    #[must_use]
    pub(crate) const fn mcp_server_registry(
        &self,
    ) -> &Arc<DashMap<String, crate::mcp::McpServerState>> {
        &self.mcp_server_registry
    }

    /// Returns a reference to the MCP client registry.
    ///
    /// `pub(crate)` — see `mcp_server_registry`.
    #[must_use]
    pub(crate) const fn mcp_client_registry(
        &self,
    ) -> &Arc<DashMap<String, crate::mcp::McpClientState>> {
        &self.mcp_client_registry
    }

    /// Returns a reference to the connected-relay URL slot.
    ///
    /// Distinct from `CoreFields::pending_relay_url`: this field tracks the
    /// URL bound to the active `TransportManager`; the core's field tracks
    /// the pending URL saved for resume.
    #[must_use]
    pub const fn connected_relay_url(&self) -> &RwLock<Option<String>> {
        &self.connected_relay_url
    }

    /// Returns a reference to the shared full-stack test network slot.
    #[cfg(feature = "testing")]
    #[must_use]
    pub const fn network(
        &self,
    ) -> &std::sync::Mutex<Option<scp_testing::fullstack::FullStackNetwork>> {
        &self.network
    }
}

#[async_trait::async_trait]
impl BridgeInstanceCore for PyBridgeInstance {
    fn core(&self) -> &CoreFields {
        &self.core
    }

    fn durable_store_closer(&self) -> Option<scp_ffi_common::bridge_instance::DurableStoreCloser> {
        // The `Sqlite` variant holds an advisory lock on `{dir}/scp.db.lock`
        // that the shared shutdown releases after the Supervisor drain, so
        // `SCP(storage=...)` against the same path succeeds after a prior
        // `SCP.shutdown()` that finished in time.
        self.storage_provider
            .get()
            .and_then(StorageProvider::durable_store_closer)
    }

    fn release_streams(&self) {
        // Clear the outlet-stream registry so every live stream's
        // `StreamSessionHandle` (and its detached chunk receiver) drops.
        self.outlet_stream_registry.clear();
        // Clear the cross-context streaming-saga registry so every live saga
        // stream's chunk receiver drops (SCP-OUT-047).
        self.outlet_streaming_saga_registry.clear();
    }

    fn bridge_specific_shutdown(&self) {
        // Clear the identity registry so held `Arc<FfiKeyCustody>` entries
        // drop, triggering `Zeroizing` on key material.
        self.identity_registry.clear();
        // Clear the typed per-context FFI state registry so per-context
        // `OutletRegistry`, `EventLog`, receive channel senders, and
        // registered outlet handlers drop.
        self.ffi_bridge_state.clear();
        lock_release_marks(self).clear();
        // Clear MCP registries so server shutdown senders and client
        // connections drop, allowing background tasks to terminate cleanly.
        self.mcp_server_registry.clear();
        self.mcp_client_registry.clear();
        self.push.clear();
        // Reset lifecycle-owned typed slots so their held URLs / networks
        // do not survive past shutdown. Best-effort: on lock poisoning
        // we swallow the error and leave the slot alone — a poisoned
        // lock means another thread panicked while holding it, and the
        // caller already has bigger problems than a stale `None`
        // inconsistency.
        if let Ok(mut slot) = self.connected_relay_url.write() {
            *slot = None;
        }
        #[cfg(feature = "testing")]
        if let Ok(mut net) = self.network.lock() {
            *net = None;
        }
    }
}

/// Emergency cancellation for `PyBridgeInstance` dropped without a prior
/// `shutdown(timeout)`.
///
/// The graceful path is `BridgeInstanceCore::shutdown(timeout)` — callers
/// that want deterministic cleanup of subscriptions, timers, and relay
/// connections must still invoke that. This `Drop` is the safety net for
/// the case where a caller constructs a `PyBridgeInstance` (typically via
/// `PyScp`), spawns background work under its `CancellationToken` +
/// `JoinSet`, and then drops the whole thing without awaiting shutdown.
/// Without this impl, those tasks hold `Arc<PyBridgeInstance>` captures
/// and live forever — leaking a `ContextManager`, relay connection, and
/// any attached Python callbacks.
///
/// See ADR-048 for the multi-instance lifecycle contract.
impl Drop for PyBridgeInstance {
    fn drop(&mut self) {
        self.core.emergency_cancel_tasks();
    }
}

// Phase D (#1695): DEFAULT_BRIDGE_INSTANCE static and default-lookup helpers
// (`default_bridge_instance`, `bridge_instance`, `bridge_instance_raw`,
// `bridge_instance_for_affinity`, `ensure_bridge_instance`) have been
// deleted. All FFI entry points must route through an explicit
// `&PyBridgeInstance` — typically `&*self.inner` inside a `#[pymethods]
// impl PyScp` block. Tests construct fresh `PyBridgeInstance::new_py()`
// instances directly.

// ---------------------------------------------------------------------------
// ContextManager initialization
// ---------------------------------------------------------------------------

/// Initializes the bridge instance's [`Supervisor`](scp_core::context::supervisor::Supervisor) with production providers.
///
/// Uses `NodeMlsFactory` (real OpenMLS-backed encryption, sender keys, and
/// group management — ported from NAPI bridge #1305, closes #1324),
/// `NotConfiguredTransportProvider` (returns descriptive errors until transport
/// is configured via `transport_connect`), and the persistent
/// `MerkleEventLogProvider` from [`build_event_log_provider`] (sharing the
/// bridge instance's single storage backend), so the supervisor's own
/// convergent event log is readable by `Supervisor::participation_record`
/// (§7.3.2) and the other supervisor log queries — not a no-op.
///
/// The `local_did` is passed to `NodeMlsFactory::new` which uses it as
/// the MLS credential identity for group operations and sender key generation.
///
/// The key resolver rejects all lookups with an error rather than silently
/// returning `None`, ensuring governance vote signature verification failures
/// are visible rather than silently skipped.
///
/// When the `BridgeInstance` was constructed via
/// [`PyBridgeInstance::with_storage_py`] (driven from Python by
/// `SCP.with_storage({...})`), a [`ProtocolRepositoryContextBridge`] is
/// constructed from the attached storage provider and injected into the
/// `ContextManager`. This enables context state persistence across process
/// restarts without requiring callers to manually wire persistence.
/// See issue #329.
///
/// The `local_did` is consumed only by `NodeMlsFactory::new` — the
/// `BridgeInstance` itself carries no DID.
///
/// Subsequent calls are no-ops (`OnceLock` guarantees single initialization).
/// If the manager is already initialized with a different DID, a warning is logged.
///
/// # Errors
///
/// Returns [`ScpPyError::ContextError`] (`STORAGE_8000`) when the instance has
/// no storage, so neither the event log nor the supervisor has a store. No
/// supervisor is attached.
pub fn init_context_manager(bi: &PyBridgeInstance, local_did: &str) -> Result<(), ScpPyError> {
    if bi.core.has_supervisor() {
        tracing::debug!(
            requested_did = %local_did,
            "init_context_manager: ContextManager already attached — using existing instance"
        );
        return Ok(());
    }

    let did = local_did.to_owned();
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        did,
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let event_log = build_event_log_provider(bi)?;
    let supervisor_arc = build_supervisor(
        bi,
        crypto,
        Box::new(NotConfiguredTransportProvider),
        event_log,
        None,
    )?;
    bi.core.set_supervisor(supervisor_arc);
    Ok(())
}

/// Initializes the bridge instance's [`Supervisor`](scp_core::context::supervisor::Supervisor) with custom providers.
///
/// Allows injecting real or custom provider implementations. If the manager
/// is already initialized, this is a no-op (first call wins).
///
/// When `persistence` is `None` but the global storage provider has been
/// initialized, a [`ProtocolRepositoryContextBridge`] is automatically constructed
/// from it. Pass `Some(...)` to override with a custom implementation.
///
/// # Errors
///
/// Returns the [`build_supervisor`] error (`STORAGE_8000` when the instance
/// has no storage). No supervisor is attached.
pub fn init_context_manager_with(
    bi: &PyBridgeInstance,
    _local_did: &str,
    crypto: Arc<NodeMlsFactory>,
    transport: Box<dyn ContextTransportProvider>,
    event_log: Box<dyn ContextEventLogProvider>,
    persistence: Option<Box<dyn ContextPersistence>>,
) -> Result<(), ScpPyError> {
    // `_local_did` is retained in the signature for API stability: callers
    // construct `crypto` with the DID before calling into this function
    // (it is the `NodeMlsFactory` that carries the DID).
    if bi.core.has_supervisor() {
        return Ok(());
    }
    let supervisor_arc = build_supervisor(bi, crypto, transport, event_log, persistence)?;
    bi.core.set_supervisor(supervisor_arc);
    Ok(())
}

/// Initializes the given bridge instance's [`Supervisor`](scp_core::context::supervisor::Supervisor) with a
/// `LocalTransportProvider`.
///
/// Identical to [`init_context_manager`] except the transport provider is
/// `LocalTransportProvider` (silently succeeds on all send/publish calls)
/// instead of `NotConfiguredTransportProvider` (rejects everything). Like
/// production initialization, it installs a real `NodeMlsFactory` bound to
/// `local_did` so encryption is exercised end to end against an in-process
/// loopback transport.
///
/// **Must be called before any `context_create` / `context_join` /
/// `context_import`** — those functions call `init_context_manager` which wins
/// the `OnceLock` race if called first.
///
/// Exposed to Python via `PyScp::configure_local_transport` so that E2E tests
/// can exercise `context_send` and `broadcast_publish` without a real relay
/// server.
///
/// No-op if the bridge already has a `ContextManager` attached.
///
/// # Errors
///
/// Returns the [`build_supervisor`] error when the supervisor cannot be
/// built. No supervisor is attached.
pub fn init_context_manager_with_local_transport(
    bi: &PyBridgeInstance,
    local_did: &str,
) -> Result<(), ScpPyError> {
    if bi.core.has_supervisor() {
        tracing::warn!(
            requested_did = %local_did,
            "init_context_manager_with_local_transport: ContextManager already attached — ignoring"
        );
        return Ok(());
    }
    // The supervisor's `mls_storage` consumer requires a single Storage
    // handle (storage-before-supervisor precondition, spec §17.6). Test
    // instances built via `new_py()` carry no storage, so the bridge layer
    // makes the explicit in-memory dev-affordance selection here when none
    // was set. The runtime core itself never defaults storage — this is a
    // bridge-layer choice. A no-op if a provider is already set (`OnceLock`).
    if bi.storage_provider().is_none() {
        let _ = bi
            .storage_provider
            .set(StorageProvider::new_in_memory_encrypted());
    }
    let did = local_did.to_owned();
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        did,
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let event_log = build_event_log_provider(bi)?;
    let supervisor_arc = build_supervisor(
        bi,
        crypto,
        Box::new(scp_core::context::LocalTransportProvider),
        event_log,
        None,
    )?;
    bi.core.set_supervisor(supervisor_arc);
    Ok(())
}

/// Selects in-memory encrypted storage on a test instance that has none, with
/// no supervisor. Registering FFI state loads the context's durable UCAN
/// records, so it refuses on an instance without storage; tests that run with
/// no supervisor select storage here instead of through
/// [`init_context_manager_for_test`].
#[cfg(test)]
pub(crate) fn select_in_memory_storage_for_test(bi: &PyBridgeInstance) {
    if bi.storage_provider().is_none() {
        let _ = bi
            .storage_provider
            .set(StorageProvider::new_in_memory_encrypted());
    }
}

/// Test variant of [`init_context_manager`] that uses `LocalTransportProvider`
/// instead of `NotConfiguredTransportProvider`.
///
/// Production code uses `NotConfiguredTransportProvider` to surface descriptive
/// errors when transport operations (publish, send) are attempted without a
/// configured relay. Tests use `LocalTransportProvider` so that
/// `publish_context` succeeds without real relay infrastructure.
///
/// Not behind `#[cfg(test)]` because integration tests (`tests/e2e_bridge.rs`)
/// compile as separate crates and need access to this function.
///
/// # Errors
///
/// As [`init_context_manager_for_test_with_transport`].
pub fn init_context_manager_for_test(bi: &PyBridgeInstance) -> Result<(), ScpPyError> {
    init_context_manager_for_test_with_transport(
        bi,
        "did:test:pyo3-bridge-test",
        Box::new(scp_core::context::LocalTransportProvider),
    )
}

/// [`init_context_manager_for_test`] whose MLS credential identity is
/// `local_did` and whose supervisor sends through `transport`.
///
/// # Errors
///
/// Returns the [`build_supervisor`] error when the supervisor cannot be
/// built. No supervisor is attached.
pub fn init_context_manager_for_test_with_transport(
    bi: &PyBridgeInstance,
    local_did: &str,
    transport: Box<dyn ContextTransportProvider>,
) -> Result<(), ScpPyError> {
    // Test fixtures create contexts for DIDs they never register.
    #[cfg(feature = "testing")]
    serve_unregistered_wrapping_keys_from_test_custody(bi);
    if bi.core.has_supervisor() {
        return Ok(());
    }
    // The supervisor's `mls_storage` consumer requires a single Storage
    // handle (storage-before-supervisor precondition, spec §17.6). Test
    // instances built via `new_py()` carry no storage, so the bridge layer
    // makes the explicit in-memory dev-affordance selection here when none
    // was set. The runtime core itself never defaults storage — this is a
    // bridge-layer choice. A no-op if a provider is already set (`OnceLock`).
    if bi.storage_provider().is_none() {
        let _ = bi
            .storage_provider
            .set(StorageProvider::new_in_memory_encrypted());
    }
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        local_did.to_owned(),
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let event_log = build_event_log_provider(bi)?;
    let supervisor_arc = build_supervisor(bi, crypto, transport, event_log, None)?;
    bi.core.set_supervisor(supervisor_arc);
    Ok(())
}

/// Constructs a [`ProtocolRepositoryContextBridge`] from the bridge's storage
/// provider, if one was attached at construction time.
///
/// Returns `None` for `PyBridgeInstance` instances built via
/// [`PyBridgeInstance::new_py`] (no storage attached) — only instances
/// constructed via [`PyBridgeInstance::with_storage_py`] (driven from Python
/// by `SCP.with_storage({...})`) carry a provider. In the no-storage case
/// `build_supervisor` fails closed with `STORAGE_8000` and attaches no
/// supervisor.
///
/// Uses `Arc<EncryptingAdapter<InMemoryStorage>>` as the storage backend
/// for `ProtocolRepository`, sharing the same underlying storage instance as
/// the identity layer. This ensures that identity and context data
/// coexist in the same store, matching the `ApplicationNode` pattern in
/// `scp-node`.
///
/// The `EncryptingAdapter` wraps `InMemoryStorage` with per-value
/// AES-256-GCM encryption, satisfying the sealed `EncryptedStorage`
/// bound required by `ProtocolRepository::new()`.
fn build_persistence_provider(bi: &PyBridgeInstance) -> Option<Box<dyn ContextPersistence>> {
    // Prefer the shared provider attached to `CoreFields` at construction
    // time — this is the path the `Sqlite` variant of `with_storage_py`
    // uses, and it guarantees the ContextManager and the CoreFields
    // mirror hand out the same underlying provider (one SQLite
    // connection, not two).
    if let Some(shared) = bi.core.persistence_arc_clone() {
        return Some(Box::new(ArcContextPersistence::new(shared)) as Box<dyn ContextPersistence>);
    }
    bi.storage_provider().map(|provider| match provider {
        StorageProvider::InMemoryEncrypted(storage) => {
            let repo = Arc::new(ProtocolRepository::new(Arc::clone(storage)));
            Box::new(ProtocolRepositoryContextBridge::new(repo)) as Box<dyn ContextPersistence>
        }
        StorageProvider::Sqlite(storage) => {
            let repo = Arc::new(ProtocolRepository::new(Arc::clone(storage)));
            Box::new(ProtocolRepositoryContextBridge::new(repo)) as Box<dyn ContextPersistence>
        }
    })
}

/// Adapter that lets a shared `Arc<dyn ContextPersistence + Send + Sync>`
/// be consumed by APIs requiring a `Box<dyn ContextPersistence>`.
///
/// Mirrors the `UniFFI` bridge's `ArcContextPersistence`
/// (`crates/scp-ffi/uniffi/src/runtime.rs`). See that file for rationale
/// — the short version is that `ContextManager::with_persistence` takes
/// `Box`, but we want the same underlying provider to back both the
/// `CoreFields` mirror and the manager's reference so `SQLite` sees a
/// single connection instead of two.
struct ArcContextPersistence {
    inner: Arc<dyn ContextPersistence + Send + Sync>,
}

impl ArcContextPersistence {
    const fn new(inner: Arc<dyn ContextPersistence + Send + Sync>) -> Self {
        Self { inner }
    }
}

#[async_trait::async_trait]
impl ContextPersistence for ArcContextPersistence {
    async fn persist_context(
        &self,
        context_id: &str,
        snapshot: &scp_core::context::state::ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.inner.persist_context(context_id, snapshot).await
    }

    async fn load_context(
        &self,
        context_id: &str,
    ) -> Result<
        Option<scp_core::context::state::ContextSnapshot>,
        Box<dyn std::error::Error + Send + Sync>,
    > {
        self.inner.load_context(context_id).await
    }

    async fn delete_context(
        &self,
        context_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.inner.delete_context(context_id).await
    }

    async fn list_persisted_contexts(
        &self,
    ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
        self.inner.list_persisted_contexts().await
    }
}

/// Constructs a persistent [`MerkleEventLogProvider`] backed by the global
/// storage provider if initialized, or a non-persistent one otherwise.
///
/// This is NOT a direct reuse of
/// `scp-ffi-common::bridge_runtime::build_event_log_provider` — that common
/// fn owns its own storage (creates a fresh
/// `scp_platform::in_memory::InMemoryStorage` + `ProtocolRepository` and
/// returns both) so the NAPI / `UniFFI` bridges can
/// keep the repository handle around for later queries. The `PyO3` bridge
/// instead reads from `DEFAULT_BRIDGE_INSTANCE.storage_provider()` so the
/// event log shares storage with every other per-context data sink
/// (identity state, protocol repository, blobs) — one backend per bridge
/// instance, switchable between `InMemoryEncrypted` and `Sqlite` at init
/// time. Collapsing the two would force the `PyO3` bridge to duplicate its
/// storage or force the common fn to grow a storage-provider parameter,
/// both of which cost more than the current 30-line duplication. See
/// `.claude/memory/feedback_dedup_bridge_validators.md` for the dedup
/// heuristic and when to break it.
///
/// The persistent provider writes event entries to encrypted in-memory
/// storage via `ProtocolRepositoryEventLogBridge`, so `ContextCreated`
/// (appended by `builder_create_context`) survives across manager calls
/// and is visible to `py_event_log_query`.
///
/// This replaced `NoOpEventLogProvider` so that the `PyO3` bridge emits the
/// same initial `ContextCreated` event as the NAPI and `UniFFI`
/// bridges (cross-bridge parity, ADR-046 `OP_EVENT_LOG_APPEND`).
///
/// # Errors
///
/// Returns an error when the instance has no storage provider: an event log
/// with no store would lose every event at restart, so the bridge never
/// builds one (spec section 17.17, capability classification).
pub(crate) fn build_event_log_provider(
    bi: &PyBridgeInstance,
) -> Result<Box<dyn ContextEventLogProvider>, ScpPyError> {
    Ok(match bi.storage_provider() {
        Some(StorageProvider::InMemoryEncrypted(storage)) => {
            let protocol_repository = Arc::new(ProtocolRepository::new(Arc::clone(storage)));
            let bridge = ProtocolRepositoryEventLogBridge::new(protocol_repository);
            Box::new(MerkleEventLogProvider::with_persistence(Arc::new(bridge)))
        }
        Some(StorageProvider::Sqlite(storage)) => {
            let protocol_repository = Arc::new(ProtocolRepository::new(Arc::clone(storage)));
            let bridge = ProtocolRepositoryEventLogBridge::new(protocol_repository);
            Box::new(MerkleEventLogProvider::with_persistence(Arc::new(bridge)))
        }
        None => {
            return Err(ScpPyError::ContextError {
                message: "no storage provider is attached, so the event log has no store; \
                          construct the bridge with storage first (spec section 17.17)"
                    .to_owned(),
                code: scp_ffi_common::error_codes::STORAGE_8000.to_owned(),
            });
        }
    })
}

/// Constructs a fresh per-instance `Supervisor` with the given providers.
///
/// ADR-049 — the FFI bridge no longer touches `ContextManager` at all.
/// Bounded capacity of the supervisor's `ContextEvent` broadcast channel.
///
/// Every production supervisor built here enables this channel so that local
/// context events can be consumed by external sinks — the MCP server's
/// resource notifications (`mcp_server_bundle` in `crate::mcp`). Lagging consumers
/// drop the oldest events (logged, never panics); `1024` is the documented
/// default shared across all three FFI bridges.
const EVENT_CHANNEL_CAPACITY: usize = 1024;

/// `Supervisor::with_providers_and_journal` is the single entry point that
/// constructs the supervisor + populates the lifted-provider slots. The
/// supervisor is the only handle returned to the bridge layer.
///
/// `persistence` is the caller's override; `None` selects the persistence
/// derived from the bridge instance's chosen storage
/// (`build_persistence_provider`). The supervisor always receives a real
/// persistence (spec §17.17 `SCP-CAPSEL-8000`).
///
/// The event broadcast channel is always enabled (capacity
/// [`EVENT_CHANNEL_CAPACITY`]) so downstream consumers — the MCP server's
/// resource notifications — can subscribe via
/// [`Supervisor::subscribe_events`](scp_core::context::supervisor::Supervisor::subscribe_events).
/// When no consumer subscribes, emitting into the channel is a cheap no-op: the
/// retained sender has no receivers, so `send` returns `Err` and the event is
/// simply dropped without blocking context operations.
///
/// The supervisor's `mls_storage` consumer (the `OpenMLS` storage view) is
/// derived from the bridge instance's single chosen Storage:
/// `storage_provider()` is wrapped ONCE via `SpawnBlockingStorageAdapter` into
/// an `Arc<dyn OpenMlsStorageAdapter>`. This is the same `StorageProvider` that
/// backs persistence and the event log, so all three consumers share one
/// backend (spec §17.6).
///
/// # Errors
///
/// Returns a [`ScpPyError::ContextError`] (`STORAGE_8000`) if the bridge
/// instance has no storage provider set (storage-before-supervisor
/// precondition), or if no context persistence is supplied or derivable. The
/// runtime never defaults storage; the caller (bridge layer) must supply it
/// first.
fn build_supervisor(
    bi: &PyBridgeInstance,
    crypto: Arc<NodeMlsFactory>,
    transport: Box<dyn ContextTransportProvider>,
    event_log: Box<dyn ContextEventLogProvider>,
    persistence: Option<Box<dyn ContextPersistence>>,
) -> Result<Arc<scp_core::context::supervisor::Supervisor>, ScpPyError> {
    // Derive the durable saga journal AND the `OpenMLS` `mls_storage` view from
    // the bridge instance's SINGLE chosen `StorageProvider` (§17.6 / §17.16 /
    // ADR-049), bound into one [`DurableProviders`]. Its only non-test
    // constructor (`from_handle`) derives both halves from one handle, so a
    // caller cannot wire the journal to a different backend than `mls_storage`,
    // and the fail-closed `STORAGE_8000` storage-before-supervisor check fires
    // once for both.
    let durable = durable_providers_from_bi(bi)?;
    // Context persistence is a required supervisor argument (§17.17
    // `SCP-CAPSEL-8000`): the caller's override, else the persistence derived
    // from the bridge instance's chosen storage. A storage provider (checked
    // above) always yields one, so the error below is defense in depth.
    let persistence = persistence
        .or_else(|| build_persistence_provider(bi))
        .ok_or_else(|| ScpPyError::ContextError {
            message: "storage-before-supervisor precondition failed: no context persistence \
             derivable from the bridge instance — the runtime never substitutes a \
             persistence that stores nothing (spec §17.17)."
                .to_owned(),
            code: scp_ffi_common::error_codes::STORAGE_8000.to_owned(),
        })?;
    // Enable the event broadcast channel so `subscribe_events()` yields a
    // receiver for the MCP server's resource notifications. The unused receiver
    // is dropped immediately; the retained sender keeps the channel open so
    // later subscribers observe subsequent events.
    let (event_tx, _rx) = tokio::sync::broadcast::channel(EVENT_CHANNEL_CAPACITY);
    // Wire the production VM-aware governance key resolver when a DID resolver
    // is configured; otherwise fail closed with the always-`None` resolver so
    // governance vote-signature verification is never silently permissive.
    let key_resolver = bi
        .core
        .did_resolver()
        .map_or_else(not_configured_key_resolver, |r| {
            document_vm_key_resolver(std::sync::Arc::clone(r))
        });
    // Share the provider's exact hardened `Clock` Arc with the supervisor so the
    // "one hardened clock per node" invariant (see the `NodeMlsFactory::clock`
    // field doc, ADR-057 §Prereq-1) holds by construction — the supervisor does
    // not fabricate a second `SystemClock`. Read before `crypto` is moved below.
    let clock = crypto.clock();
    Ok(
        scp_core::context::supervisor::Supervisor::with_providers_and_journal(
            crypto,
            transport,
            event_log,
            key_resolver,
            persistence,
            None,
            Some(event_tx),
            Some(clock),
            durable,
            wrapping_custody_source(bi),
            scp_core::context::domain_handlers(),
        ),
    )
}

/// The supervisor's wrapping custody source for this bridge instance (spec 09
/// §9.16.1): the custody registered for the identity, through
/// [`registry_wrapping_custody_source`](scp_ffi_common::wrapping_custody::registry_wrapping_custody_source).
/// An unregistered identity gets `None`, which fails the actor build closed
/// with `WrappingKeyCustodyUnavailable`.
#[cfg(not(feature = "testing"))]
fn wrapping_custody_source(
    bi: &PyBridgeInstance,
) -> scp_core::context::supervisor::WrappingCustodySource {
    scp_ffi_common::wrapping_custody::registry_wrapping_custody_source(
        &bi.identity_registry,
        entry_custody,
    )
}

/// As the shipped source, wrapped so that an instance on which
/// `serve_unregistered_wrapping_keys_from_test_custody` ran answers an
/// unregistered identity from its test custody.
#[cfg(feature = "testing")]
fn wrapping_custody_source(
    bi: &PyBridgeInstance,
) -> scp_core::context::supervisor::WrappingCustodySource {
    scp_ffi_common::wrapping_custody::with_unregistered_test_custody(
        scp_ffi_common::wrapping_custody::registry_wrapping_custody_source(
            &bi.identity_registry,
            entry_custody,
        ),
        &bi.unregistered_identity_wrapping_custody,
    )
}

/// The custody of one identity-registry entry.
const fn entry_custody(entry: &IdentityEntry) -> &Arc<crate::custody::FfiKeyCustody> {
    &entry.custody
}

/// Test seam: serves unregistered identities' wrapping keys from one custody.
///
/// Every identity with no custody registered on `bi` gets its wrapping key
/// from one in-memory custody, so a fixture can create a context for a DID it
/// never registered. Idempotent; a registered identity still resolves to its
/// own custody.
#[cfg(feature = "testing")]
pub fn serve_unregistered_wrapping_keys_from_test_custody(bi: &PyBridgeInstance) {
    bi.unregistered_identity_wrapping_custody
        .get_or_init(|| Arc::new(scp_platform::testing::InMemoryKeyCustody::new()));
}

/// Builds the bridge's [`DurableProviders`](scp_core::context::supervisor::supervisor::DurableProviders) — the durable saga journal + the
/// `OpenMLS` `mls_storage` view bound into one same-backend-by-construction
/// value — from this bridge instance's single chosen [`StorageProvider`]
/// (spec §17.6 / §17.16 / ADR-049).
///
/// [`DurableProviders::from_handle`](scp_core::context::supervisor::supervisor::DurableProviders::from_handle) derives BOTH halves from the one
/// `Arc<StorageProvider>` taken from `bi.storage_provider()`, so the journal,
/// the `OpenMLS` view, persistence, and the event log all read/write one
/// backend — a caller cannot wire the journal to a divergent store.
/// `StorageProvider` implements `Storage` (enum dispatch) and `Clone` (over a
/// shared inner `Arc`), so the cloned handle shares the same inner backend
/// (`Arc<EncryptingAdapter<InMemoryStorage>>` or `Arc<SqliteStorage>`).
///
/// # Errors
///
/// Returns [`ScpPyError::ContextError`] with [`error_codes::STORAGE_8000`](scp_ffi_common::error_codes::STORAGE_8000) when
/// no storage provider is set — the storage-before-supervisor precondition. The
/// runtime never defaults storage; no fabrication, no default.
fn durable_providers_from_bi(
    bi: &PyBridgeInstance,
) -> Result<scp_core::context::supervisor::DurableProviders, ScpPyError> {
    let provider = bi
        .storage_provider()
        .ok_or_else(|| ScpPyError::ContextError {
            message: "storage-before-supervisor precondition failed: no storage provider \
             set on the bridge instance — the runtime never defaults storage \
             (spec §17.6). Select storage via SCP({...}) / SCP.with_storage({...}) first."
                .to_owned(),
            code: scp_ffi_common::error_codes::STORAGE_8000.to_owned(),
        })?;
    Ok(scp_core::context::supervisor::DurableProviders::from_handle(Arc::new(provider.clone())))
}

// ---------------------------------------------------------------------------
// DID resolver (global, production)
// ---------------------------------------------------------------------------

/// Returns the production DID resolver on the given bridge instance, if
/// initialized.
///
/// Reads the DID resolver slot on the [`PyBridgeInstance`]'s `CoreFields`.
/// Returns `None` when no resolver has been set.
#[must_use]
pub fn did_resolver(
    bi: &PyBridgeInstance,
) -> Option<&Arc<scp_ffi_common::IdentityBackedDidResolver>> {
    bi.core.did_resolver()
}

/// Initializes the production DID resolver on the given bridge instance.
///
/// Wraps any `scp_identity::resolver::DidResolver` implementation (typically
/// `DualLayerResolver`) in an `IdentityBackedDidResolver` and stores it in
/// the bridge instance's `CoreFields`.
pub fn init_did_resolver<R>(bi: &PyBridgeInstance, resolver: Arc<R>, handle: tokio::runtime::Handle)
where
    R: scp_identity::resolver::DidResolver + 'static,
{
    bi.core
        .set_did_resolver(Arc::new(scp_ffi_common::IdentityBackedDidResolver::new(
            resolver, handle,
        )));
}

/// Returns the shared DHT client backing this instance's DID resolver, if
/// initialized.
///
/// The client is the shared [`FfiDhtClient`](scp_ffi_common::dht::FfiDhtClient)
/// — the real Mainline Pkarr client in a shipped build, or the in-memory test
/// seam under `testing`. Used by `identity_create`/rotation/migration to
/// publish freshly minted DID documents into the same client the resolver
/// reads from, so the DID resolves for signature verification (UCAN
/// validation, governance vote verification).
#[must_use]
pub fn resolver_dht_client(
    bi: &PyBridgeInstance,
) -> Option<Arc<scp_ffi_common::dht::FfiDhtClient>> {
    bi.core.dht_client().map(Arc::clone)
}

/// Stores the shared DHT client backing this instance's DID resolver.
///
/// Called once during resolver initialization with the SAME
/// [`FfiDhtClient`](scp_ffi_common::dht::FfiDhtClient) `Arc` the resolver was
/// built over. Subsequent calls are no-ops.
pub fn set_resolver_dht_client(
    bi: &PyBridgeInstance,
    client: Arc<scp_ffi_common::dht::FfiDhtClient>,
) {
    bi.core.set_dht_client(client);
}

/// Stores the DID-resolution cache backing this instance's DID resolver.
///
/// Called once during resolver initialization with the SAME `Arc<DidCache>`
/// the resolver was built over. Subsequent calls are no-ops.
pub fn set_resolver_cache(bi: &PyBridgeInstance, cache: Arc<scp_identity::cache::DidCache>) {
    bi.core.set_resolver_cache(cache);
}

/// Returns the resolver's DID-resolution cache, if initialized.
///
/// Async callers (already inside the shared runtime) can `await
/// cache.remove(did)` directly; sync callers should use
/// [`invalidate_resolver_cache`].
#[must_use]
pub fn resolver_cache(bi: &PyBridgeInstance) -> Option<Arc<scp_identity::cache::DidCache>> {
    bi.core.resolver_cache().map(Arc::clone)
}

/// Invalidates the resolver's cached document for `did` after a higher-sequence
/// re-publish (key rotation, agent-key add/rotate/remove, migration).
///
/// The resolver caches resolved documents with a multi-day TTL. Without this,
/// a freshly rotated identity would keep resolving to its pre-rotation document
/// (and pre-rotation `#active` key) until the cache TTL expired — defeating
/// rotation's revocation purpose. A no-op when no cache is wired.
///
/// # Errors
///
/// Returns an error when the bridge cannot drive the wait, so a caller never
/// reports a rotation whose stale cached document still resolves.
pub fn invalidate_resolver_cache(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    did: &str,
) -> Result<(), ScpPyError> {
    // Delegates to the shared `BridgeInstanceCore::invalidate_resolver_cache`
    // (the single implementation of the invalidation body).
    crate::actor_wait::block_on_released(py, bi.core.invalidate_resolver_cache(did))
}

// ---------------------------------------------------------------------------
// Key resolver helper — delegates to scp-ffi-common
// ---------------------------------------------------------------------------

/// Returns a key resolver that rejects all lookups with a logged error.
///
/// Delegates to [`scp_ffi_common::bridge_runtime::not_configured_key_resolver`].
fn not_configured_key_resolver() -> scp_core::context::governance::KeyResolver {
    scp_ffi_common::bridge_runtime::not_configured_key_resolver()
}

/// Builds the production VM-aware governance key resolver from a DID resolver.
///
/// Delegates to [`scp_ffi_common::bridge_runtime::document_vm_key_resolver`].
fn document_vm_key_resolver(
    did_resolver: std::sync::Arc<scp_ffi_common::IdentityBackedDidResolver>,
) -> scp_core::context::governance::KeyResolver {
    scp_ffi_common::bridge_runtime::document_vm_key_resolver(did_resolver)
}

// ---------------------------------------------------------------------------
// No-op provider implementations for ContextManager initialization
// ---------------------------------------------------------------------------

// Use the not-configured transport provider from scp-core (#501).
// Unlike `LocalTransportProvider` (which silently succeeds), this returns
// descriptive errors when transport operations are attempted without a relay.
use scp_core::context::NotConfiguredTransportProvider;

// ---------------------------------------------------------------------------
// FfiBridgeState -- per-context FFI-specific state
// ---------------------------------------------------------------------------

/// Returns a reference to the given bridge instance's FFI bridge state
/// registry.
///
/// Resolves the registry via the typed `ffi_bridge_state` field on the
/// passed [`PyBridgeInstance`].
///
/// Stores state that the [`Supervisor`](scp_core::context::supervisor::Supervisor) does not manage: outlet registries,
/// event logs, UCAN revocation/nonce tracking, outlet handlers, and message
/// channels. Context lifecycle state (membership, roles, governance,
/// broadcast, TTL) lives in the `ContextManager`.
pub(crate) fn ffi_state_registry(bi: &PyBridgeInstance) -> &DashMap<String, FfiBridgeState> {
    bi.ffi_bridge_state.as_ref()
}

/// Per-context FFI-specific state that does NOT duplicate the [`Supervisor`](scp_core::context::supervisor::Supervisor).
///
/// Contains subsystem state used by `outlets.rs`, `ucan.rs`, `event_log.rs`,
/// and `mcp.rs`, plus FFI-specific message channel and outlet handler state.
pub struct FfiBridgeState {
    /// Outlet registry for this context.
    pub outlet_registry: OutletRegistry,
    /// Event log (Merkle tree) for this context.
    pub event_log: EventLog,
    /// UCAN revocation list for this context.
    pub revocation_list: RevocationList,
    /// UCAN nonce tracker for replay prevention (ADR-016 step 9).
    pub nonce_tracker: NonceTracker<SystemClock>,
    /// Registered outlet handlers keyed by outlet ID.
    ///
    /// Python callers register callable handlers via
    /// [`register_outlet_handler`]. When an outlet is invoked through
    /// `FfiBridgeProvider::invoke_outlet`, the handler is looked up here and
    /// called with the validated JSON input. If no handler is registered,
    /// the invocation falls back to echoing the validated input.
    ///
    /// See SCP-212 for the handler registration design.
    pub outlet_handlers: HashMap<String, OutletHandler>,
    /// Sender half of the receive channel (SCP-216).
    ///
    /// Stored here so that the transport layer (and `deliver_message`) can
    /// feed messages into the channel. The receiver half is held by the
    /// `PyMessageReceiver` returned from `py_context_receive`. Dropping
    /// the sender closes the channel, causing `__anext__` to raise
    /// `StopAsyncIteration`.
    pub message_tx: Option<mpsc::Sender<PyMessage>>,
    /// Shared reference to the receiver half of the receive channel (SCP-216).
    ///
    /// Shared with `PyMessageReceiver` via `Arc`. Used by `deliver_message`
    /// to implement oldest-drop overflow: when the buffer is full, the
    /// oldest item is popped from the receiver before sending the new one.
    /// Uses `tokio::sync::Mutex` so the lock can be held across `.await`
    /// points in `__anext__`.
    pub message_rx: Option<Arc<tokio::sync::Mutex<mpsc::Receiver<PyMessage>>>>,
    /// Session store for stateful outlet sessions (spec section 6.2.1).
    ///
    /// Stores active outlet sessions keyed by session ID. Sessions are created
    /// via `py_outlet_session_create` and cleaned up on context close.
    pub session_store: scp_core::context::outlets::SessionStore,
}

/// Buffer capacity for the receive channel (SCP-216, sketch.md §receive).
///
/// When the buffer is full, the oldest unconsumed event is dropped and a
/// `BufferOverflow` warning is injected into the stream.
pub const RECEIVE_BUFFER_CAPACITY: usize = 1000;

/// Registers FFI-specific state for a new context.
///
/// Creates an [`OutletRegistry`], an [`EventLog`], a [`RevocationList`], a
/// [`NonceTracker`], and a session store for the context.
///
/// `user_ceiling` holds the caller's ceiling entries in colon format (e.g.
/// `"outlet:call:*"`). This function validates each entry against the
/// ceiling-entry grammar (spec §5.3.1.1) and then discards the parsed values.
///
/// The function refuses an id that carries a release mark. The mark check and
/// the insert run under the registry entry's shard lock.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context ID is already registered
/// or if a `user_ceiling` entry fails the ceiling-entry grammar. Returns
/// `ScpPyError::ContextError` with code `SCP-CTX-2023` when a release mark
/// stands for the id; the message withholds the lifecycle state.
pub fn register_ffi_state(
    bi: &PyBridgeInstance,
    context_id: &str,
    user_ceiling: &[String],
) -> Result<(), ScpPyError> {
    insert_ffi_state(bi, context_id, user_ceiling, MarkedId::Refuse)
}

/// Registers FFI-specific state for `context_id` and clears its release mark
/// in one critical section under the registry entry's shard lock.
///
/// When the entry is vacant, it clears the id's release mark and inserts a
/// fresh [`FfiBridgeState`]. When the entry is occupied, it returns an error,
/// inserts nothing, and leaves the mark in place.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context ID is already registered
/// or if a `user_ceiling` entry fails the ceiling-entry grammar.
pub fn readmit_and_register_ffi_state(
    bi: &PyBridgeInstance,
    context_id: &str,
    user_ceiling: &[String],
) -> Result<(), ScpPyError> {
    insert_ffi_state(bi, context_id, user_ceiling, MarkedId::Readmit)
}

/// What [`insert_ffi_state`] does with a vacant entry whose id carries a
/// release mark.
#[derive(Clone, Copy)]
enum MarkedId {
    /// Refuse the registration and keep the mark.
    Refuse,
    /// Clear the mark and register.
    Readmit,
}

/// Removes `context_id`'s release mark from `marks` when the mark was set no
/// later than `admitted_at`, and keeps a mark set after it.
fn remove_mark_set_by(
    marks: &mut HashMap<String, ReleaseMark>,
    context_id: &str,
    admitted_at: std::time::Instant,
) {
    if marks
        .get(context_id)
        .is_some_and(|mark| mark.at <= admitted_at)
    {
        marks.remove(context_id);
    }
}

/// The refusal for a registration whose id already has [`FfiBridgeState`].
pub(crate) fn ffi_state_already_registered(context_id: &str) -> ScpPyError {
    ScpPyError::context(format!(
        "context '{context_id}' FFI state is already registered"
    ))
}

fn insert_ffi_state(
    bi: &PyBridgeInstance,
    context_id: &str,
    user_ceiling: &[String],
    marked: MarkedId,
) -> Result<(), ScpPyError> {
    use dashmap::mapref::entry::Entry;

    // Ceiling-entry grammar enforcement (spec §5.3.1.1) on each user entry.
    // Validate the PARSED enum (`Capability::new(entry).validate_as_ceiling_entry()`)
    // — NOT the raw string — so the validation checks EXACTLY the capability the
    // supervisor will enforce. `Capability::new` strips a `custom:` prefix: the raw
    // string `"custom:payments"` has one colon (would pass a raw-string check) but
    // parses to `Custom("payments")`, whose enforced form (`ucan_capability_name` →
    // `payments:payments`) corresponds to a no-colon custom that
    // `validate_as_ceiling_entry` REJECTS. Routing through the parsed enum keeps the
    // raw-string validation and the enforced parse in agreement on one canonical form
    // (BLACK-003), and still rejects a no-colon `payments` that would otherwise be
    // widened to `payments:*`.
    for entry in user_ceiling {
        // Fail-closed: a malformed capability string (deleted legacy
        // outlet-invoke / pre-rename outlet-invoke stems, invalid §5.4.2.1
        // outlet suffix) parses to `None` and is rejected at the FFI boundary
        // rather than silently dropped.
        let cap = scp_core::context::roles::Capability::new(entry).ok_or_else(|| {
            ScpPyError::context(format!(
                "invalid capability {entry:?} in ceiling (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
            ))
        })?;
        cap.validate_as_ceiling_entry()
            .map_err(|e| ScpPyError::context(e.to_string()))?;
    }

    if ffi_state_registry(bi).contains_key(context_id) {
        return Err(ffi_state_already_registered(context_id));
    }
    // Build the revocation list and nonce tracker from the durable record
    // BEFORE taking the shard's `Entry` write guard, so the storage read never
    // stalls every other key in that shard. The `Occupied`/`Vacant` decision
    // and the release mark check below stay atomic; a collision discards this
    // state.
    let scp_ffi_common::bridge_runtime::UcanContextStateCore {
        revocation_list,
        nonce_tracker,
        event_log,
    } = load_ucan_state_blocking(bi, context_id)?;

    match ffi_state_registry(bi).entry(context_id.to_owned()) {
        Entry::Occupied(_) => Err(ffi_state_already_registered(context_id)),
        Entry::Vacant(vacant) => {
            let mut marks = lock_release_marks(bi);
            if matches!(marked, MarkedId::Readmit) {
                marks.remove(vacant.key());
            } else if marks.contains_key(vacant.key()) {
                // The refusal withholds the lifecycle state: registration
                // authorizes no one, so its answer must not say whether the
                // context closed.
                return Err(ScpPyError::ContextError {
                    message: format!(
                        "cannot register context state: {}",
                        scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
                    ),
                    code: scp_ffi_common::error_codes::CTX_2023.to_owned(),
                });
            }
            vacant.insert(FfiBridgeState {
                outlet_registry: OutletRegistry::new(),
                event_log,
                revocation_list,
                nonce_tracker,
                outlet_handlers: HashMap::new(),
                message_tx: None,
                message_rx: None,
                session_store: scp_core::context::outlets::SessionStore::new(),
            });
            Ok(())
        }
    }
}

/// Builds a context's UCAN validation state from this instance's durable
/// records, through [`scp_ffi_common::ucan_durable_state::load_core`].
///
/// [`insert_ffi_state`] calls this while it builds the per-context state,
/// which is the point at which this instance first becomes able to answer a
/// UCAN validation for the context.
///
/// `insert_ffi_state` is synchronous and `Storage` is async, so this bridges
/// the two through
/// [`scp_ffi_common::ucan_durable_state::block_on_storage`].
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the instance has no storage backend
/// selected, if the durable record cannot be read or decoded, or if the call
/// arrives from inside a current-thread tokio runtime where the sync-to-async
/// bridge cannot run. The bridge fails closed: an unreadable revocation record
/// must not present as "nothing was revoked".
fn load_ucan_state_blocking(
    bi: &PyBridgeInstance,
    context_id: &str,
) -> Result<scp_ffi_common::bridge_runtime::UcanContextStateCore, ScpPyError> {
    let storage = durable_storage(bi, "rebuild durable UCAN state", context_id)?;
    let to_error = durable_state_error("rebuild durable UCAN state", context_id);
    run_storage_io(scp_ffi_common::ucan_durable_state::load_core(
        storage, context_id,
    ))
    .map_err(to_error)?
    .map_err(to_error)
}

/// Returns this instance's selected storage backend, or the `ContextError` a
/// durable UCAN state read or write reports when none is selected.
fn durable_storage<'a>(
    bi: &'a PyBridgeInstance,
    action: &str,
    context_id: &str,
) -> Result<&'a StorageProvider, ScpPyError> {
    bi.storage_provider().ok_or_else(|| {
        ScpPyError::context(format!(
            "cannot {action} for '{context_id}': no storage backend selected — call \
             SCP.with_storage(...) first"
        ))
    })
}

/// Builds the `ContextError` a failed durable UCAN state read or write reports.
fn durable_state_error<'a>(
    action: &'static str,
    context_id: &'a str,
) -> impl Fn(scp_ffi_common::ucan_durable_state::UcanDurableStateError) -> ScpPyError + Copy + 'a {
    move |e| ScpPyError::context(format!("failed to {action} for '{context_id}': {e}"))
}

/// Runs a durable UCAN state future to completion from a synchronous `PyO3`
/// entry point through
/// [`scp_ffi_common::ucan_durable_state::block_on_storage`].
///
/// The bridge runtime is resolved only when the caller sits outside any tokio
/// runtime (the ordinary Python-thread entry); inside a runtime the helper uses
/// the ambient one, so a missing bridge runtime cannot fail that path.
fn run_storage_io<F: std::future::Future>(
    fut: F,
) -> Result<F::Output, scp_ffi_common::ucan_durable_state::UcanDurableStateError> {
    // Outside any runtime, drive the future on the bridge runtime. Module
    // import initializes it; `init_runtime` is idempotent, so a caller that
    // reaches this before import (a Rust test running alone in its process)
    // gets the same runtime rather than a refusal.
    let fallback = if tokio::runtime::Handle::try_current().is_ok() {
        None
    } else {
        super::init_runtime()
            .ok()
            .and_then(|()| super::runtime().ok())
    };
    scp_ffi_common::ucan_durable_state::block_on_storage(fallback, fut)
}

/// Writes the nonce a validation run recorded to this instance's durable store,
/// through [`scp_ffi_common::ucan_durable_state::persist_recorded_nonce`].
///
/// Every `PyO3` entry point that runs the ADR-016 validation pipeline and can
/// record a nonce calls this afterwards, because step 9 of that pipeline is the
/// only writer of nonce state. A nonce accepted now is therefore still refused
/// after the bridge instance is rebuilt. `recorded` is what the run's nonce
/// adapter reported; when it is `None` the run recorded nothing and this
/// writes nothing. Otherwise it writes that one nonce's key, and deletes
/// expired nonce keys when the record pruned the tracker. The write runs while
/// this call holds the context's registry entry, so it reads the tracker entry
/// the run just recorded.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context holds no FFI state, no
/// storage backend is selected, or the write fails.
pub(crate) fn persist_ucan_nonces_blocking(
    bi: &PyBridgeInstance,
    context_id: &str,
    recorded: Option<scp_ffi_common::NonceRecorded>,
) -> Result<(), ScpPyError> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    let storage = durable_storage(bi, "persist UCAN nonce state", context_id)?;
    let to_error = durable_state_error("persist UCAN nonce state", context_id);
    with_ffi_state(bi, context_id, |rt| {
        run_storage_io(scp_ffi_common::ucan_durable_state::persist_recorded_nonce(
            storage,
            context_id,
            &rt.nonce_tracker,
            recorded,
        ))
        .map_err(to_error)?
        .map_err(to_error)
    })
}

/// Executes a closure with mutable access to a context's FFI bridge state.
///
/// Looks up the context by ID in the global FFI state registry and calls `f`
/// with a mutable reference to the [`FfiBridgeState`]. Uses `DashMap::get_mut`
/// for fine-grained per-key locking — only the accessed shard is locked, not
/// the entire registry.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context is not found.
pub fn with_ffi_state<T, F>(bi: &PyBridgeInstance, context_id: &str, f: F) -> Result<T, ScpPyError>
where
    F: FnOnce(&mut FfiBridgeState) -> Result<T, ScpPyError>,
{
    let map = ffi_state_registry(bi);

    let mut entry = map.get_mut(context_id).ok_or_else(|| {
        ScpPyError::context(format!(
            "context '{context_id}' not found in FFI state registry \
                 -- was it created with py_context_create?"
        ))
    })?;

    f(entry.value_mut())
}

// ---------------------------------------------------------------------------
// Live supervisor lifecycle state
// ---------------------------------------------------------------------------

/// Reads a context's lifecycle state from that context's supervisor actor, and
/// fails when no actor serves the context.
///
/// The join, leave, send, and receive gates in `context.rs` read through this
/// function, never through the handle.
/// [`PyContextHandle`](crate::context::PyContextHandle) carries a `state`
/// string, and that string records the last transition THIS bridge observed: a
/// TTL expiry the supervisor applied on its own timer, a close another member
/// initiated, a migration that tombstoned the context, and an actor the
/// watchdog poisoned all leave that string reading `"active"`. A gate reading
/// that string therefore admits an operation into a context the supervisor had
/// already stopped serving. The handle's `state` getter stays a cached
/// snapshot, because its documented contract says so; a gate does not.
///
/// Fails closed. A context the supervisor holds no actor for yields
/// [`ScpPyError::ContextError`] carrying `absent_code`, the calling gate's own
/// code, so no caller passes a gate on an absent answer and a caller branching
/// on that code sees the refusal.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` with `absent_code` when the supervisor
/// reports no actor for `context_id`, and every error
/// [`read_live_context_state`] returns.
pub fn live_context_state(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
    absent_code: &str,
) -> Result<scp_core::context::ContextState, ScpPyError> {
    read_live_context_state(py, bi, context_id)?.ok_or_else(|| ScpPyError::ContextError {
        message: format!(
            "context '{context_id}' has no live supervisor state — refusing to run a \
             lifecycle-gated operation against a context no actor serves"
        ),
        code: absent_code.to_owned(),
    })
}

/// Reads a context's lifecycle state from that context's supervisor actor.
///
/// `Ok(None)` means the supervisor holds no actor for `context_id`. An absent
/// actor the crash watchdog poisoned reads as `Some(Poisoned)`, because the
/// supervisor keeps that flag outside the actor (ADR-049 §10).
///
/// An actor the supervisor still holds but this call could not reach — a
/// mailbox send that timed out against a saturated mailbox, or a wedged actor
/// that took longer than the reply timeout — reads as an error, never as
/// `Ok(None)`. `Supervisor::read_context_state` folds that outcome into
/// `None`; this function calls `Supervisor::read_context_state_checked`, which
/// keeps the two apart, so no caller reads an actor that did not answer as an
/// absent context.
///
/// [`live_context_state`] is the gate form: it turns `None` into an error so a
/// gate never admits an operation on an absent answer.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` when the supervisor is unavailable, when
/// the sync-to-async bridge to the supervisor fails (the shared tokio runtime
/// is absent, or a private current-thread runtime fails to build or answer),
/// when an actor serves `context_id` but did not answer the state read, and
/// when the crash watchdog despawned `context_id`'s actor for a respawn it has
/// not finished or its last respawn failed (ADR-049 §10).
pub fn read_live_context_state(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
) -> Result<Option<scp_core::context::ContextState>, ScpPyError> {
    read_live_context_state_on(py, Arc::clone(supervisor(bi)?), context_id)
}

/// Runs the [`read_live_context_state`] read on `sup`.
///
/// `sup` is a supervisor the caller already resolved, so a caller that makes a
/// second supervisor call after the read resolves the bridge's supervisor once
/// for both.
///
/// # Errors
///
/// Returns every error [`read_live_context_state`] returns except the
/// supervisor-resolution error, which the caller met when it resolved `sup`.
pub fn read_live_context_state_on(
    py: Python<'_>,
    sup: Arc<scp_core::context::supervisor::Supervisor>,
    context_id: &str,
) -> Result<Option<scp_core::context::ContextState>, ScpPyError> {
    let ctx = context_id.to_owned();
    crate::actor_wait::block_on_released(
        py,
        async move { sup.read_context_state_checked(&ctx).await },
    )?
    .map_err(ScpPyError::from)
}

/// The most release marks one [`PyBridgeInstance`] holds once every release
/// that set one has finished.
pub(crate) const MAX_RELEASED_CONTEXTS: usize = 10_000;

/// One release mark: the instant it was set, and whether the release that set
/// it is still running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReleaseMark {
    pub(crate) at: std::time::Instant,
    pub(crate) in_flight: bool,
}

/// Locks the bridge's release marks, recovering the map from a poisoned lock.
///
/// A panic while the lock is held leaves every entry a valid mark, because each
/// critical section only reads, inserts, or removes whole entries, so the
/// recovered map is safe to use.
pub(crate) fn lock_release_marks(
    bi: &PyBridgeInstance,
) -> std::sync::MutexGuard<'_, HashMap<String, ReleaseMark>> {
    bi.released_contexts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sets `context_id`'s release mark to the current instant, in flight, and
/// returns that instant.
///
/// When `context_id` carries no mark, marks that are not in flight are evicted
/// first, earliest first, until the map holds fewer than
/// [`MAX_RELEASED_CONTEXTS`] marks or none of them is out of flight. A mark in
/// flight is never evicted.
fn set_release_mark(bi: &PyBridgeInstance, context_id: &str) -> std::time::Instant {
    let mut marks = lock_release_marks(bi);
    if !marks.contains_key(context_id) {
        evict_finished_marks(&mut marks, MAX_RELEASED_CONTEXTS - 1);
    }
    let marked_at = std::time::Instant::now();
    marks.insert(
        context_id.to_owned(),
        ReleaseMark {
            at: marked_at,
            in_flight: true,
        },
    );
    marked_at
}

/// Takes `context_id`'s mark out of flight when it is still the mark set at
/// `marked_at`, then evicts marks that are not in flight, earliest first,
/// until the map holds at most [`MAX_RELEASED_CONTEXTS`] marks or none of them
/// is out of flight.
fn finish_release_mark(bi: &PyBridgeInstance, context_id: &str, marked_at: std::time::Instant) {
    let mut marks = lock_release_marks(bi);
    if let Some(mark) = marks.get_mut(context_id)
        && mark.at == marked_at
    {
        mark.in_flight = false;
    }
    evict_finished_marks(&mut marks, MAX_RELEASED_CONTEXTS);
}

/// Evicts marks that are not in flight from `marks`, earliest first, until it
/// holds at most `limit` marks or none of them is out of flight.
fn evict_finished_marks(marks: &mut HashMap<String, ReleaseMark>, limit: usize) {
    while marks.len() > limit {
        let Some(earliest) = marks
            .iter()
            .filter(|(_, mark)| !mark.in_flight)
            .min_by_key(|(_, mark)| mark.at)
            .map(|(id, _)| id.clone())
        else {
            return;
        };
        marks.remove(&earliest);
    }
}

/// Removes `context_id`'s [`FfiBridgeState`], its known-context entry, and its
/// economy state, only while its release mark stands, and returns whether the
/// mark stood.
///
/// The mark check and all three removals run under the registry entry's shard
/// lock, and the [`FfiBridgeState`] is removed last.
fn remove_context_while_released(bi: &PyBridgeInstance, context_id: &str) -> bool {
    let entry = ffi_state_registry(bi).entry(context_id.to_owned());
    if !lock_release_marks(bi).contains_key(context_id) {
        return false;
    }
    remove_context_entry(bi, context_id, entry);
    true
}

/// Removes `context_id`'s known-context entry, its economy state, and then its
/// [`FfiBridgeState`] through `entry`, the registry entry the caller holds, so
/// all three removals run under that entry's shard lock.
fn remove_context_entry(
    bi: &PyBridgeInstance,
    context_id: &str,
    entry: dashmap::mapref::entry::Entry<'_, String, FfiBridgeState>,
) {
    bi.core.remove_known_context(context_id);
    bi.core.remove_economy_state(context_id);
    if let dashmap::mapref::entry::Entry::Occupied(occupied) = entry {
        occupied.remove();
    }
}

/// Removes `context_id`'s release mark under the registry entry's shard lock
/// when the mark was set no later than `admitted_at`, and keeps a mark set
/// after it.
pub(crate) fn clear_release_mark_set_by(
    bi: &PyBridgeInstance,
    context_id: &str,
    admitted_at: std::time::Instant,
) {
    let _shard = ffi_state_registry(bi).entry(context_id.to_owned());
    remove_mark_set_by(&mut lock_release_marks(bi), context_id, admitted_at);
}

/// Marks `context_id` released, re-reads its lifecycle state on `sup`, and
/// removes this bridge's state for it only when the re-read does not report
/// `Active`.
///
/// When the re-read, taken after the mark went in, reports `Active`, this
/// clears the mark unless a later mark replaced it, removes nothing, and
/// returns `false`. On any other answer, a failed read included, it removes
/// the state while the mark stands, leaves the mark set, and returns `true`.
/// When the mark is gone by the time of the removal, it removes nothing and
/// returns `false`. The mark stays in flight until this function returns.
pub fn release_context_unless_readmitted(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    sup: &Arc<scp_core::context::supervisor::Supervisor>,
    context_id: &str,
) -> bool {
    let marked_at = set_release_mark(bi, context_id);
    let released = match read_live_context_state_on(py, Arc::clone(sup), context_id) {
        Ok(Some(scp_core::context::ContextState::Active)) => {
            clear_release_mark_set_by(bi, context_id, marked_at);
            false
        }
        Ok(_) => remove_context_while_released(bi, context_id),
        Err(e) => {
            tracing::warn!(
                context_id,
                error = %e,
                "lifecycle re-read before a release failed; releasing this bridge's state"
            );
            remove_context_while_released(bi, context_id)
        }
    };
    finish_release_mark(bi, context_id, marked_at);
    released
}

/// Reads `context_id`'s role state for an authorization decision after its
/// supervisor actor reports `Active`, and withholds the lifecycle state from
/// the refusal.
///
/// The UCAN entry points in `ucan.rs` (`ucan_validate`, `ucan_evaluate`,
/// `ucan_mint`, `ucan_delegate`) take their ceiling and creator from this
/// function, because each one calls it before it authorizes the caller;
/// `ucan_revoke` calls it as its lifecycle gate before it refuses. The outlet PRD's SCP-OUT-031 PR-2a note records the rule this
/// function keeps: the raw lifecycle state never reaches an FFI caller before
/// authorization. The function makes two mailbox round trips, the lifecycle
/// state read and then the role-state read, and a fault can land between
/// them. The refusal therefore reads the same for every non-`Active`
/// state, for a context no actor serves, and for an actor fault either read
/// meets: a context mid-respawn or past a failed respawn (`ActorCrashed`), a
/// poisoned context (`ContextPoisoned`), an actor that did not answer (`ActorBusy`),
/// and an actor that returned no role state refuse with the same text and the
/// caller's code, and the text never names the context.
///
/// The function resolves the bridge's supervisor once and hands it to
/// `active_role_state_on`, which runs both reads and takes no
/// `&PyBridgeInstance`, so neither read can resolve the supervisor again. It
/// returns the resolution error and each read's sync-to-async bridge error
/// unchanged: a suspended bridge, a bridge with no `ContextManager` attached,
/// and a failed sync-to-async bridge describe the caller's bridge or runtime,
/// not the context.
///
/// `mk_err` wraps the refusal message in the error variant and the error code
/// the calling entry point reports.
///
/// # Errors
///
/// Returns whatever `mk_err` builds when the supervisor reports any state other
/// than `Active`, when no actor serves `context_id`, when the context's actor
/// did not answer either read, was mid-respawn, past a failed respawn or
/// poisoned, and when the role-state read finds no role state.
///
/// Returns the [`supervisor`] error unchanged when the bridge is suspended or
/// has no `ContextManager` attached, and the `block_on_released`
/// error unchanged when either read cannot reach the supervisor from this
/// thread.
pub fn active_role_state_before_authz<F>(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
    verb: &str,
    mk_err: F,
) -> Result<ContextRoleState, ScpPyError>
where
    F: FnOnce(String) -> ScpPyError,
{
    active_role_state_on(py, Arc::clone(supervisor(bi)?), context_id, verb, mk_err)
}

/// Runs both [`active_role_state_before_authz`] reads, the lifecycle state
/// read and then the role-state read, on `sup`, the supervisor that function
/// resolved.
fn active_role_state_on<F>(
    py: Python<'_>,
    sup: Arc<scp_core::context::supervisor::Supervisor>,
    context_id: &str,
    verb: &str,
    mk_err: F,
) -> Result<ContextRoleState, ScpPyError>
where
    F: FnOnce(String) -> ScpPyError,
{
    let lifecycle_sup = Arc::clone(&sup);
    let ctx = context_id.to_owned();
    let state = crate::actor_wait::block_on_released(py, async move {
        lifecycle_sup.read_context_state_checked(&ctx).await
    })?
    .map_err(ScpPyError::from);
    withhold_before_authz(state, || role_state_on(py, sup, context_id), verb, mk_err)
}

/// Applies the [`active_role_state_before_authz`] refusal rule to a lifecycle
/// state answer and a role-state read: `read_role_state` runs only after
/// `state` reads `Active`. An outer `Err` from `read_role_state` is a
/// sync-to-async bridge failure and returns unchanged; every other outcome of
/// either becomes the one withheld refusal `mk_err` builds.
pub(crate) fn withhold_before_authz<F>(
    state: Result<Option<scp_core::context::ContextState>, ScpPyError>,
    read_role_state: impl FnOnce() -> Result<Result<ContextRoleState, ScpPyError>, ScpPyError>,
    verb: &str,
    mk_err: F,
) -> Result<ContextRoleState, ScpPyError>
where
    F: FnOnce(String) -> ScpPyError,
{
    let refusal = || {
        format!(
            "cannot {verb}: {}",
            scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
        )
    };
    match state {
        Ok(Some(scp_core::context::ContextState::Active)) => {}
        Ok(Some(_) | None) | Err(_) => return Err(mk_err(refusal())),
    }
    read_role_state()?.map_err(|_| mk_err(refusal()))
}

/// Reads a context's role state from that context's supervisor actor.
///
/// Fails closed. A context whose actor returns no role state yields
/// [`ScpPyError::ContextError`] with `SCP-CTX-2023`; no caller receives a
/// permissive default.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` when the supervisor is unavailable, when
/// the sync-to-async bridge to the supervisor fails (the shared tokio runtime
/// is absent, or a private current-thread runtime fails to build or answer),
/// or when the supervisor holds no role state for `context_id`. Returns the
/// converted `ActorBusy`, `ActorCrashed`, or `ContextPoisoned` error when the
/// context's actor is saturated, wedged, mid-respawn, or poisoned, so a caller
/// never reads an actor that did not answer as an absent context.
pub(crate) fn live_role_state(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
) -> Result<ContextRoleState, ScpPyError> {
    role_state_on(py, Arc::clone(supervisor(bi)?), context_id)?
}

/// Reads `context_id`'s role state from `sup`, a supervisor the caller has
/// already resolved.
///
/// The outer `Err` is a sync-to-async bridge failure; the inner `Result` holds
/// the supervisor's answer.
///
/// # Errors
///
/// Returns the `block_on_released` error as the outer `Err`. Returns
/// as the inner `Err` the converted `ActorBusy`, `ActorCrashed`, or
/// `ContextPoisoned` error, and `ScpPyError::ContextError` with `SCP-CTX-2023`
/// when the supervisor holds no role state for `context_id`.
fn role_state_on(
    py: Python<'_>,
    sup: Arc<scp_core::context::supervisor::Supervisor>,
    context_id: &str,
) -> Result<Result<ContextRoleState, ScpPyError>, ScpPyError> {
    let ctx = context_id.to_owned();
    let answer =
        crate::actor_wait::block_on_released(
            py,
            async move { sup.get_role_state_checked(&ctx).await },
        )?;
    Ok(answer.map_err(ScpPyError::from).and_then(|role_state| {
        role_state.ok_or_else(|| ScpPyError::ContextError {
            message: format!(
                "context '{context_id}' has no live supervisor role state — refusing to \
                 authorize against an absent membership record"
            ),
            code: scp_ffi_common::error_codes::CTX_2023.to_owned(),
        })
    }))
}

/// Returns the ID and the role state of each registered context whose
/// supervisor actor lists `member_did` as a member.
///
/// Reads each registered context's role state from the supervisor actor once
/// (ADR-049 §10) and returns the role state it matched against. With no
/// registered context it returns an empty Vec without resolving the
/// supervisor.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` when the supervisor is unavailable or
/// the sync-to-async bridge to it fails. Returns the converted `ActorBusy`,
/// `ActorCrashed`, or `ContextPoisoned` error when a registered context's
/// actor does not answer, so an actor that did not answer never drops its
/// context from the result.
pub fn member_context_role_states(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    member_did: &str,
) -> Result<Vec<(String, ContextRoleState)>, ScpPyError> {
    let ids: Vec<String> = ffi_state_registry(bi)
        .iter()
        .map(|entry| entry.key().clone())
        .collect();
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let sup = Arc::clone(supervisor(bi)?);
    let mut matched = Vec::new();
    for id in ids {
        let sup = Arc::clone(&sup);
        let ctx = id.clone();
        let answer = crate::actor_wait::block_on_released(py, async move {
            sup.get_role_state_checked(&ctx).await
        })?
        .map_err(ScpPyError::from)?;
        if let Some(role_state) = answer.filter(|rs| rs.members().contains(member_did)) {
            matched.push((id, role_state));
        }
    }
    Ok(matched)
}

/// Records `member` with the `member` role in `context_id`'s supervisor
/// actor.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` when no supervisor is attached, the
/// tokio runtime is absent, or the supervisor refuses the insert.
#[cfg(all(test, feature = "testing"))]
pub(crate) fn insert_supervisor_member_for_test(
    bi: &PyBridgeInstance,
    context_id: &str,
    member: &str,
) -> Result<(), ScpPyError> {
    let sup = Arc::clone(supervisor(bi)?);
    let rt = super::runtime().map_err(|e| ScpPyError::context(e.to_string()))?;
    rt.block_on(sup.test_insert_member(context_id, scp_did::DID(member.to_owned()), "member"))
        .map_err(|e| ScpPyError::context(e.to_string()))
}

/// Registers an outlet handler for a specific outlet in a context.
///
/// The handler is a sync closure that takes JSON input and returns JSON
/// output. It is called by `FfiBridgeProvider::invoke_outlet` when the
/// outlet is invoked via MCP. The handler must already have a corresponding
/// outlet registration in the context's `OutletRegistry` (registered via
/// `py_outlet_register`).
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context is not found or the
/// outlet is not registered in the context's `OutletRegistry`.
pub fn register_outlet_handler(
    bi: &PyBridgeInstance,
    context_id: &str,
    outlet_id: &str,
    handler: OutletHandler,
) -> Result<(), ScpPyError> {
    with_ffi_state(bi, context_id, |st| {
        // Verify the outlet exists in the registry before accepting a handler.
        if st.outlet_registry.get(outlet_id).is_none() {
            return Err(ScpPyError::context(format!(
                "outlet '{outlet_id}' not found in context '{context_id}' \
                 -- register the outlet before adding a handler"
            )));
        }
        st.outlet_handlers.insert(outlet_id.to_owned(), handler);
        Ok(())
    })
}

/// Removes a context's FFI state from the registry.
///
/// All associated FFI state objects are dropped. Dropping the
/// `FfiBridgeState` also drops `message_tx`, which closes the receive channel
/// and causes `__anext__` to raise `StopAsyncIteration`. Does not error if the
/// context was not found (idempotent).
///
/// All four removals run under the registry entry's shard lock, and the
/// `FfiBridgeState` is removed last.
pub fn remove_ffi_state(bi: &PyBridgeInstance, context_id: &str) {
    let entry = ffi_state_registry(bi).entry(context_id.to_owned());
    remove_context_entry(bi, context_id, entry);
}

/// Test-only: spawns the per-context supervisor actor whose lifecycle state
/// [`live_context_state`] reads, carrying `ceiling` as the context's capability
/// ceiling.
///
/// [`register_context`] alone registers FFI state and attaches a supervisor to
/// the bridge instance; it does NOT create the context inside that supervisor,
/// so a unit test that only calls it leaves every lifecycle gate failing
/// closed. Tests call this to give the context the actor a real
/// `context_create` would have created.
///
/// `ceiling` entries take the colon form the Python surface accepts
/// (`"outlet:register"`, `"messages:write"`), as `register_context` takes
/// them. An empty slice fails the create with
/// `ContextError::CeilingRequired(CeilingDeclaration::Empty)`, so this helper
/// panics on it; pass at least one entry.
///
/// # Panics
///
/// Panics when a `ceiling` entry fails the §5.4.2.1 capability parser, when the
/// tokio runtime is unavailable, or when `create_context` rejects the request —
/// each one is a broken test fixture rather than a condition under test.
/// The `single_admin` governance policy a create call's params dict names
/// (spec 05 §5.13.3): the bridge writes the creator as its admin.
#[cfg(test)]
#[allow(clippy::panic)] // A broken test fixture panics; production paths keep the deny.
pub(crate) fn single_admin_governance_for_test(
    py: pyo3::Python<'_>,
) -> pyo3::Bound<'_, pyo3::types::PyDict> {
    use pyo3::types::PyDictMethods as _;
    let governance = pyo3::types::PyDict::new(py);
    governance
        .set_item("model", "single_admin")
        .unwrap_or_else(|err| panic!("a str key and value convert: {err}"));
    governance
}

/// Sets the two members every creation dict requires and no default fills:
/// `epoch_retention` (spec 05 §5.16.2 item 11) and an empty
/// `outlet_registration_policy` (§5.4).
#[cfg(test)]
pub(crate) fn set_creation_members_for_test(
    params: &pyo3::Bound<'_, pyo3::types::PyDict>,
) -> pyo3::PyResult<()> {
    use pyo3::types::PyDictMethods as _;
    let policy = pyo3::types::PyDict::new(params.py());
    policy.set_item("rules", pyo3::types::PyList::empty(params.py()))?;
    params.set_item("epoch_retention", 8)?;
    params.set_item("outlet_registration_policy", policy)
}

#[cfg(test)]
#[allow(clippy::panic)] // A broken test fixture panics; production paths keep the deny.
pub(crate) fn create_supervisor_context_for_test(
    bi: &PyBridgeInstance,
    context_id: &str,
    creator_did: &str,
    ceiling: &[String],
) {
    let capabilities: Vec<scp_core::context::roles::Capability> = ceiling
        .iter()
        .map(|entry| {
            scp_core::context::roles::Capability::new(entry)
                .unwrap_or_else(|| panic!("test ceiling entry {entry:?} must parse"))
        })
        .collect();
    let params = scp_core::context::ContextParams {
        ceiling: capabilities,
        ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(creator_did))
    };
    create_supervisor_context_with_params_for_test(bi, context_id, creator_did, params);
}

/// Test-only: registers a host custody for `did` on `bi`, the custody a
/// shipped host reaches through `identity_create_with_custody`, and loads
/// `did`'s wrapping key into `bi`'s supervisor. Returns the host object, whose
/// `calls` map counts each host method call, or `None` when `did` is already
/// registered, in which case it does nothing.
///
/// A context's wrapping key lives in its owner's registered custody (spec 09
/// §9.16.1), so a supervisor creates a context only for a DID with one. The
/// custody is the production `Callback` variant over the fake Python host
/// `P256Custody`, which mints the wrapping key as a P-256 key and agrees with
/// it by ECDH. The registry entry carries the identity fields a created
/// identity would; nothing here reads them but its custody. Each custody call
/// runs with the GIL released, because the host takes the GIL on tokio's
/// blocking pool; the wrapping key is loaded here for the same reason, so the
/// create that follows makes no host call from a thread that may hold it.
///
/// # Panics
///
/// Panics when no supervisor is attached, or when the host call or the
/// wrapping-key load fails, each a broken test fixture.
#[cfg(test)]
#[allow(clippy::expect_used)] // A broken test fixture panics; production paths keep the deny.
pub(crate) fn register_host_custody_for_test(
    bi: &PyBridgeInstance,
    did: &str,
) -> Option<pyo3::Py<pyo3::PyAny>> {
    use scp_platform::KeyCustody as _;
    if identity_registry(bi).contains_key(did) {
        return None;
    }
    let (host_custody, host) = crate::custody::test_fakes::p256_py_custody_and_host();
    let custody = Arc::new(crate::custody::FfiKeyCustody::Callback(host_custody));
    let identity_key = Python::with_gil(|py| {
        crate::actor_wait::block_on_released(py, custody.generate_identity_keypair())
    })
    .expect("the shared runtime drives the host call")
    .expect("the host custody generates the identity key");
    register_identity(
        bi,
        did,
        IdentityEntry {
            identity: ScpIdentity {
                did: did.to_owned(),
                identity_key,
                active_signing_key: identity_key,
                pre_rotation_commitment: [0u8; 32],
            },
            custody,
            document: DidDocument {
                context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
                id: did.to_owned(),
                verification_method: vec![],
                authentication: vec![],
                assertion_method: vec![],
                also_known_as: vec![],
                service: vec![],
            },
            identity_link_attestations: Vec::new(),
            pre_rotation_handle: scp_platform::PreRotationKeyHandle::new(0),
            #[cfg(feature = "testing")]
            pre_rotation_custody: Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new()),
        },
    );
    let sup = Arc::clone(supervisor(bi).expect("test supervisor must be attached"));
    let owner = scp_did::DID(did.to_owned());
    Python::with_gil(|py| {
        crate::actor_wait::block_on_released(py, sup.wrapping_public_key(&owner))
    })
    .expect("the shared runtime drives the wrapping-key load")
    .expect("the host custody holds the wrapping key");
    Some(host)
}

/// Test-only: [`create_supervisor_context_for_test`] with the caller's whole
/// `params`, for a test whose context must carry a mode or other parameter the
/// default leaves out.
///
/// # Panics
///
/// Panics when the tokio runtime is unavailable or `create_context` rejects
/// the request, each a broken test fixture.
#[cfg(test)]
#[allow(clippy::expect_used)] // A broken test fixture panics; production paths keep the deny.
pub(crate) fn create_supervisor_context_with_params_for_test(
    bi: &PyBridgeInstance,
    context_id: &str,
    creator_did: &str,
    params: scp_core::context::ContextParams,
) {
    #[cfg(feature = "testing")]
    serve_unregistered_wrapping_keys_from_test_custody(bi);
    // The creator's custody serves only this create: the supervisor keeps the
    // loaded wrapping key, and callers assert against a registry without the
    // creator (an uncustodied creator refuses to sign), so a custody
    // registered here is removed once the context exists.
    let registered_here = register_host_custody_for_test(bi, creator_did).is_some();
    let sup = Arc::clone(supervisor(bi).expect("test supervisor must be attached"));
    let rt = super::runtime().expect("tokio runtime must be initialized");
    rt.block_on(sup.create_context(
        context_id.to_owned(),
        params,
        scp_did::DID(creator_did.to_owned()),
        None,
        Vec::new(),
    ))
    .expect("test supervisor context creation must succeed");
    if registered_here {
        assert!(
            identity_registry(bi).remove(creator_did).is_some(),
            "the creator custody registered for this create must still be present"
        );
    }
}

/// Closes the receive channel for a context by dropping the sender (SCP-216).
///
/// Called by `py_context_leave` when a member leaves. Dropping the sender
/// causes any `PyMessageReceiver` holding the receiver half to observe
/// channel closure: `recv()` returns `None` and `__anext__` raises
/// `StopAsyncIteration`.
///
/// Does nothing if no channel was open (idempotent).
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context is not found.
pub fn close_receive_channel(bi: &PyBridgeInstance, context_id: &str) -> Result<(), ScpPyError> {
    with_ffi_state(bi, context_id, |st| {
        st.message_tx.take();
        st.message_rx.take();
        Ok(())
    })
}

/// Delivers a message to a context's receive channel (SCP-216).
///
/// Implements oldest-drop overflow per sketch.md: when the buffer is full
/// (1000 events), exactly 1 oldest unconsumed event is popped from the
/// receiver, and the new message is sent in the freed slot. If there is
/// additional capacity after the send (i.e. the consumer drained an item
/// between the pop and the send), a `BufferOverflow` warning is also
/// injected so consumers can track drop events.
///
/// The function extracts channel references from the FFI state registry
/// (brief `DashMap` shard lock), then operates on the channel outside the
/// lock to avoid holding the shard lock during overflow handling.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context is not found, has no
/// active receive channel, or if the channel is closed.
/// The sender + shared-receiver pair backing a context's receive channel.
/// Cloned out of [`FfiBridgeState`] so an event can be delivered after the
/// owning bridge state has been removed from the registry (the close
/// teardown removes the FFI state BEFORE the actor despawn to fail closed,
/// then still delivers the `SystemClose` event through these handles).
pub type ReceiveChannelHandles = (
    mpsc::Sender<PyMessage>,
    Arc<tokio::sync::Mutex<mpsc::Receiver<PyMessage>>>,
);

/// Clone a context's receive-channel handles out of the FFI state
/// registry, if a receive channel is active. Returns `None` when the
/// context is unregistered or has no open channel.
#[must_use]
pub fn clone_receive_channel_handles(
    bi: &PyBridgeInstance,
    context_id: &str,
) -> Option<ReceiveChannelHandles> {
    with_ffi_state(bi, context_id, |st| {
        Ok(st.message_tx.clone().zip(st.message_rx.clone()))
    })
    .ok()
    .flatten()
}

pub fn deliver_message(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
    message: PyMessage,
) -> Result<(), ScpPyError> {
    let (tx, rx_arc) = with_ffi_state(bi, context_id, |st| {
        let tx = st.message_tx.clone().ok_or_else(|| {
            ScpPyError::context(format!(
                "context '{context_id}' has no active receive channel \
                 -- call py_context_receive first"
            ))
        })?;
        let rx = st.message_rx.clone().ok_or_else(|| {
            ScpPyError::context("receive channel has no shared receiver reference".to_owned())
        })?;
        Ok((tx, rx))
    })?;
    deliver_message_with_handles(py, bi, context_id, &tx, &rx_arc, message)
}

/// Deliver a message through pre-captured channel handles.
///
/// Bypasses the FFI state registry (oldest-drop on overflow). Used by the
/// close teardown to deliver the `SystemClose` event AFTER the bridge
/// state has been removed (fail-closed ordering). Same overflow semantics
/// as [`deliver_message`].
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the channel is closed, if the
/// overflow drop's wait for the receiver lock cannot run, or if a send fails
/// after an overflow drop.
pub fn deliver_message_with_handles(
    py: Python<'_>,
    bi: &PyBridgeInstance,
    context_id: &str,
    tx: &mpsc::Sender<PyMessage>,
    rx_arc: &Arc<tokio::sync::Mutex<mpsc::Receiver<PyMessage>>>,
    message: PyMessage,
) -> Result<(), ScpPyError> {
    match tx.try_send(message.clone()) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Full(_)) => {
            // Wait for the receiver lock instead of try_lock() to guarantee
            // oldest-drop semantics. try_lock() would drop the NEW
            // message on lock contention — the opposite of documented
            // behavior. The lock is only held for a single try_recv()
            // (VecDeque pop_front), so the wait is brief. It goes through
            // `block_on_released`, the bridge's one blocking path, which
            // picks a regime that cannot panic on a runtime
            // thread and releases the GIL while it waits.
            crate::actor_wait::block_on_released(py, async {
                let _ = rx_arc.lock().await.try_recv();
            })?;

            tx.try_send(message).map_err(|e| {
                ScpPyError::context(format!(
                    "failed to deliver message to context '{context_id}' \
                     after overflow drop: {e}"
                ))
            })?;

            #[allow(clippy::cast_precision_loss)]
            // Unix timestamp seconds fit in f64 mantissa for centuries.
            let overflow_warning = PyMessage::new(
                bi,
                "scp:system".to_owned(),
                b"BufferOverflow: oldest event dropped due to full receive buffer".to_vec(),
                SystemClock.now_secs() as f64,
                context_id.to_owned(),
            );
            let _ = tx.try_send(overflow_warning);
            Ok(())
        }
        Err(mpsc::error::TrySendError::Closed(_)) => Err(ScpPyError::context(format!(
            "receive channel for context '{context_id}' is closed"
        ))),
    }
}

// ---------------------------------------------------------------------------
// Known context registry (SCP-213: context discovery)
// ---------------------------------------------------------------------------
//
// Delegates to the `BridgeInstance`'s `known_contexts` DashMap.
// The `KnownContext` type is defined in `scp-ffi-common::bridge_instance`
// and re-exported at the top of this module for backward compatibility.
//
// These functions require the bridge to be initialized. Before
// `init_context_manager` is called, `register_known_context` panics
// (callers must initialize identity first, which initializes the bridge).
// ---------------------------------------------------------------------------

// Phase D (#1695): legacy default-bridge free-fn shims deleted. Callers
// must use the `*_on(bi, ...)` variants with an explicit PyBridgeInstance.

/// Returns all known contexts registered against the supplied
/// [`PyBridgeInstance`].
///
/// Used by `py_mcp_load_contexts` to find routing IDs to probe on the relay.
#[must_use]
pub fn all_known_contexts_on(bi: &PyBridgeInstance) -> Vec<(String, KnownContext)> {
    bi.core.all_known_contexts()
}

/// Returns known contexts (registered against the supplied
/// [`PyBridgeInstance`]) where the given DID is the registered member.
#[must_use]
pub fn known_contexts_for_member_on(
    bi: &PyBridgeInstance,
    member_did: &str,
) -> Vec<(String, KnownContext)> {
    bi.core.known_contexts_for_member(member_did)
}

// ---------------------------------------------------------------------------
// Invitation rate limit tracker registry (#614)
// ---------------------------------------------------------------------------
//
// Delegates to the `BridgeInstance`'s `rate_limiters` DashMap.
// ---------------------------------------------------------------------------

// Phase D (#1695): `with_rate_limit_tracker` default-bridge shim deleted.
// Callers use `bi.core.with_rate_limit_tracker(...)` directly.

// ---------------------------------------------------------------------------
// Identity registry (SCP-214: KeyCustody wiring)
// ---------------------------------------------------------------------------

/// Returns the given bridge instance's identity registry.
///
/// The registry is a typed `Arc<DashMap<String, IdentityEntry>>` field on
/// [`PyBridgeInstance`] — always real, no fallback.
///
/// The `DashMap` provides lock-free concurrent access matching the context
/// registry pattern (ADR-006).
pub(crate) fn identity_registry(bi: &PyBridgeInstance) -> &DashMap<String, IdentityEntry> {
    bi.identity_registry.as_ref()
}

/// Retained identity state for a single DID.
///
/// Stores the [`ScpIdentity`] (opaque key handles), the [`FfiKeyCustody`](crate::custody::FfiKeyCustody)
/// that owns the key material, and the [`DidDocument`]. The custody provider
/// is behind an `Arc` so it can be shared with context-scoped operations
/// (pseudonym derivation, signing, UCAN minting) without moving or cloning
/// the key material.
///
/// The `custody` field uses [`FfiKeyCustody`](crate::custody::FfiKeyCustody) — an enum dispatch wrapper —
/// because `KeyCustody` uses RPITIT and is not object-safe. This allows
/// the FFI bridge to support both in-memory (testing) and file-backed
/// (production) custody without dynamic dispatch via `dyn`.
///
/// See ADR-006, SCP-214 criterion 3, and issue #323.
pub struct IdentityEntry {
    /// The scp-core identity handle (DID string, key handles, pre-rotation).
    pub identity: ScpIdentity,
    /// The key custody provider that manages the actual key material.
    pub custody: Arc<crate::custody::FfiKeyCustody>,
    /// The DID document for this identity.
    pub document: DidDocument,
    /// Identity link attestations (§3.5.1). Stored locally per identity.
    pub identity_link_attestations: Vec<scp_core::identity::attestation::IdentityLinkAttestation>,
    /// Handle to the per-identity pre-rotation key in cold-storage custody.
    /// Returned by `DidDht::create` / `migrate_identity` and consumed by
    /// the next `migrate_identity` call. See ADR-003 §4b.
    pub pre_rotation_handle: scp_platform::PreRotationKeyHandle,
    /// Cold-storage custody for the pre-rotation key. A separate substrate
    /// from operational `key_custody` (spec §9.7.4.1 §3). The same `Arc` is
    /// preserved across migrations (we don't mint a new custody per
    /// migration — only a new handle).
    ///
    /// TEST-HARNESS ONLY (`#[cfg(feature = "testing")]`, ADR-062 §Decision 6):
    /// the only `PreRotationCustody` backend is the in-memory nullifier. On a
    /// shipped build, identity creation FAILS CLOSED (`IDENT_1100`) before any
    /// `IdentityEntry` is constructed, so no production entry ever carries this
    /// field — the retained-custody + migration machinery is gated with it.
    #[cfg(feature = "testing")]
    pub pre_rotation_custody: Arc<scp_platform::testing::InMemoryPreRotationCustody>,
}

/// Registers an identity in the global identity registry.
///
/// Called by `py_identity_create` after successfully creating an identity.
/// Subsequent bridge functions (UCAN minting, pseudonym derivation, key
/// rotation) look up the identity by DID to access the retained custody
/// provider and key handles.
///
/// Overwrites any existing entry for the same DID (idempotent).
pub fn register_identity(bi: &PyBridgeInstance, did: &str, entry: IdentityEntry) {
    identity_registry(bi).insert(did.to_owned(), entry);
}

/// Executes a closure with a reference to an identity's retained state.
///
/// Looks up the identity by DID in the global registry and calls `f` with
/// a reference to the [`IdentityEntry`]. Uses `DashMap::get` for fine-grained
/// per-key locking.
///
/// # Errors
///
/// Returns `ScpPyError::IdentityError` if the DID is not found.
pub fn with_identity<T, F>(bi: &PyBridgeInstance, did: &str, f: F) -> Result<T, ScpPyError>
where
    F: FnOnce(&IdentityEntry) -> Result<T, ScpPyError>,
{
    let entry = identity_registry(bi).get(did).ok_or_else(|| {
        ScpPyError::identity(format!(
            "identity '{did}' not found in registry \
             -- was it created with py_identity_create?"
        ))
    })?;

    f(entry.value())
}

/// Executes a closure with mutable access to an identity's retained state.
///
/// # Errors
///
/// Returns `ScpPyError::IdentityError` if the DID is not found.
pub fn with_identity_mut<T, F>(bi: &PyBridgeInstance, did: &str, f: F) -> Result<T, ScpPyError>
where
    F: FnOnce(&mut IdentityEntry) -> Result<T, ScpPyError>,
{
    let mut entry = identity_registry(bi).get_mut(did).ok_or_else(|| {
        ScpPyError::identity(format!(
            "identity '{did}' not found in registry \
             -- was it created with py_identity_create?"
        ))
    })?;

    f(entry.value_mut())
}

/// Returns `true` if the identity registry contains an entry for the given DID.
///
/// Used by `py_identity_load` to check whether a loaded identity has live
/// crypto state before returning it. Without registry presence, a loaded
/// identity would be a dangling handle (SCP-IDENT-1010).
#[must_use]
pub fn identity_registry_contains(bi: &PyBridgeInstance, did: &str) -> bool {
    identity_registry(bi).contains_key(did)
}

/// Removes an identity from the global registry.
///
/// Called when an identity is migrated to a new DID. The old entry is
/// removed and the new entry is registered under the new DID.
pub fn remove_identity(bi: &PyBridgeInstance, did: &str) {
    identity_registry(bi).remove(did);
}

// ---------------------------------------------------------------------------
// Storage provider registry (SCP-217: identity persistence)
// ---------------------------------------------------------------------------

/// Returns a reference to the storage provider attached to this bridge instance.
///
/// Storage is fixed at construction via [`PyBridgeInstance::with_storage_py`]
/// (driven from Python by `SCP.with_storage({...})`). A `PyBridgeInstance`
/// constructed via [`PyBridgeInstance::new_py`] has no storage attached —
/// callers needing persistence must use the factory.
///
/// # Errors
///
/// Returns `ScpPyError::IdentityError` if no storage provider was attached
/// at construction time. The legacy `init_storage` imperative-attach path
/// (and the matching Python `SCP.init_storage(...)` shim) was removed in
/// favour of the `with_storage` factory — see #1543 PR-C.
pub fn get_storage(bi: &PyBridgeInstance) -> Result<&StorageProvider, ScpPyError> {
    bi.storage_provider().ok_or_else(|| {
        ScpPyError::identity(
            "storage not initialized — construct the SCP instance via \
             SCP.with_storage({...}) instead of bare SCP()"
                .to_owned(),
        )
    })
}

// ---------------------------------------------------------------------------
// Relay connection state (SCP-213: transport wiring)
// ---------------------------------------------------------------------------
//
// Delegates to the `BridgeInstance`'s `transport` RwLock.
// ---------------------------------------------------------------------------

/// Stores a new `TransportManager` (called by `py_transport_connect`).
///
/// Delegates to [`CoreFields::set_transport`].
///
/// # Errors
///
/// Returns `ScpPyError::TransportError` if the transport manager lock is
/// poisoned or the bridge is not initialized.
pub fn set_transport_manager(
    bi: &PyBridgeInstance,
    manager: scp_transport::TransportManager,
) -> Result<(), ScpPyError> {
    bi.core
        .set_transport(Arc::new(manager))
        .map_err(|e| ScpPyError::transport(e.to_string()))
}

/// Executes a closure with a read reference to the `TransportManager`.
///
/// Delegates to [`CoreFields::with_transport`].
///
/// # Errors
///
/// Returns `ScpPyError::TransportError` if the lock is poisoned, no
/// transport manager has been initialized, or the bridge is not initialized.
pub fn with_transport_manager<T>(
    bi: &PyBridgeInstance,
    f: impl FnOnce(&scp_transport::TransportManager) -> Result<T, ScpPyError>,
) -> Result<T, ScpPyError> {
    bi.core
        .with_transport(f)
        .map_err(|e| ScpPyError::transport(e.to_string()))?
}

/// Returns `true` if a transport manager has been initialized.
#[must_use]
pub fn has_transport_manager(bi: &PyBridgeInstance) -> bool {
    bi.core.has_transport()
}

/// Records a heartbeat suppression event for a relay, downgrading its
/// reliability score.
///
/// Called from the background task spawned by `transport_add_relay` /
/// `transport_connect` that drains the per-adapter suppression receiver
/// (#1533 AC5). Silently no-ops if the bridge or transport manager has
/// been cleared (e.g., after disconnect).
pub fn record_suppression(bi: &PyBridgeInstance, relay_url: &str) {
    let _ = bi.core.with_transport(|manager| {
        manager.update_score(relay_url, scp_transport::scoring::DeliveryOutcome::Failure);
        Ok::<(), ScpPyError>(())
    });
}

/// Clears the transport manager (called by `py_transport_disconnect`).
///
/// After this, relay-based context discovery in `py_mcp_load_contexts`
/// will fall back to local-only mode.
///
/// # Errors
///
/// Returns `ScpPyError::TransportError` if the transport manager lock is
/// poisoned or the bridge is not initialized.
pub fn clear_transport_manager(bi: &PyBridgeInstance) -> Result<(), ScpPyError> {
    bi.core
        .clear_transport()
        .map_err(|e| ScpPyError::transport(e.to_string()))
}

// ---------------------------------------------------------------------------
// Backward-compatibility aliases
// ---------------------------------------------------------------------------

/// Backward-compatible alias: registers context in both `ContextManager` and
/// FFI state registry.
///
/// This function ensures that both the shared `ContextManager` (for lifecycle
/// operations) and the FFI bridge state (for outlet/UCAN/event-log operations)
/// are initialized for the given context. Used during the transition period
/// where the full `ContextManager` flow is being connected.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if registration fails.
pub fn register_context(
    bi: &PyBridgeInstance,
    context_id: &str,
    creator_did: &str,
    user_ceiling: &[String],
) -> Result<(), ScpPyError> {
    // Ensure the ContextManager is initialized.
    // Tests use LocalTransportProvider so publish_context succeeds silently.
    // Production uses NotConfiguredTransportProvider — publish_context
    // returns an error that create_context logs as a warning (best-effort;
    // context is valid locally even without relay publication, #501).
    // Passes the creator DID to NodeMlsFactory for real MLS encryption (#1324).
    #[cfg(test)]
    {
        // The test supervisor is built with a fixed MLS credential identity, so
        // `creator_did` has no consumer on this branch.
        let _ = creator_did;
        init_context_manager_for_test(bi)?;
    }
    #[cfg(not(test))]
    init_context_manager(bi, creator_did)?;

    // Register FFI-specific state. `creator_did` reaches the MLS factory above.
    register_ffi_state(bi, context_id, user_ceiling)
}

/// Backward-compatible alias for [`with_ffi_state`].
///
/// Modules that previously used `with_context` to access `ContextRuntime`
/// now access [`FfiBridgeState`] through this alias. The function signature
/// is identical.
///
/// # Errors
///
/// Returns `ScpPyError::ContextError` if the context is not found, or
/// propagates any error returned by the closure `f`.
pub fn with_context<T, F>(bi: &PyBridgeInstance, context_id: &str, f: F) -> Result<T, ScpPyError>
where
    F: FnOnce(&mut FfiBridgeState) -> Result<T, ScpPyError>,
{
    with_ffi_state(bi, context_id, f)
}

/// Backward-compatible alias for [`remove_ffi_state`].
pub fn remove_context(bi: &PyBridgeInstance, context_id: &str) {
    remove_ffi_state(bi, context_id);
}

// ---------------------------------------------------------------------------
// Registry statistics and cleanup (issue #108)
// ---------------------------------------------------------------------------

/// Entry counts for all global FFI registries.
///
/// Returned by [`registry_stats`] for monitoring and debugging. Allows
/// Python callers to observe registry growth in long-running processes
/// without accessing the registries directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryStats {
    /// Number of entries in the FFI bridge state registry.
    pub contexts: usize,
    /// Number of entries in the known-contexts discovery registry.
    pub known_contexts: usize,
    /// Number of entries in the identity registry.
    pub identities: usize,
    /// Whether a relay connection is currently active.
    pub relay_connected: bool,
}

/// Returns current entry counts for all global registries.
///
/// Intended for monitoring and debugging in long-running processes.
/// All reads are lock-free (`DashMap`) or brief (`RwLock` on transport
/// state). Known contexts and transport status are read from the
/// `BridgeInstance` (returns 0/false if the bridge is not initialized).
#[must_use]
pub fn registry_stats(bi: &PyBridgeInstance) -> RegistryStats {
    RegistryStats {
        contexts: ffi_state_registry(bi).len(),
        known_contexts: bi.core.known_context_count(),
        identities: identity_registry(bi).len(),
        relay_connected: bi.core.has_transport(),
    }
}

// ---------------------------------------------------------------------------
// Trust engine helpers
// ---------------------------------------------------------------------------

/// Queries event counts for trust scoring within a context.
///
/// Returns `(message_count, governance_count)` derived from the context's
/// event log. The event log stores leaf hashes (Merkle tree), not full event
/// payloads, so per-DID filtering is not possible at this level. The returned
/// counts represent total context-level event counts.
///
/// For per-DID behavioral data, use the full participation record computation
/// in `scp-core::trust::participation::compute_participation_record` with
/// the actual event objects.
///
/// Returns `(0, 0)` if the context is not registered.
#[must_use]
pub fn query_trust_event_counts(bi: &PyBridgeInstance, context_id: &str, _did: &str) -> (u64, u64) {
    let map = ffi_state_registry(bi);
    match map.get(context_id) {
        Some(entry) => {
            let total = entry.event_log.leaves().len() as u64;
            // The event log records all event types as leaf hashes without
            // type discrimination. We report total events as message_count
            // and 0 governance_count as a best-effort approximation. For
            // precise per-type counts, callers should use the full
            // participation record computation with event objects.
            (total, 0)
        }
        None => (0, 0),
    }
}

/// Removes an identity from the global registry.
///
/// Returns `true` if the identity was present and removed, `false` if not found.
/// Provided as a cleanup mechanism for long-running processes alongside
/// [`remove_identity`] which is unconditional.
#[must_use]
pub fn remove_identity_if_present(bi: &PyBridgeInstance, did: &str) -> bool {
    identity_registry(bi).remove(did).is_some()
}

// Antispam state is owned by `PyBridgeInstance`. Callers thread a
// `&PyBridgeInstance` through from the enclosing `PyScp` method and
// access it via `bi.core.with_economy_antispam(...)` directly. A member's
// budget lives in the context actor's governance budget tracker, read through
// `scp_ffi_common::economy_budget::read_budget_remaining`. The `bridge_instance()` default-lookup helper was deleted
// in Phase D (#1549 PR 4) along with the rest of the process-wide
// default-instance scaffolding.

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The stream registries this bridge builds share its core's shutdown
    /// gate: a streaming-saga entry registers before shutdown begins and is
    /// refused after `stop_borrowers`.
    #[test]
    fn stream_registries_refuse_inserts_once_shutdown_begins() {
        fn entry(saga_id: &str) -> scp_ffi_common::streaming_saga::StreamingSagaEntry {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            scp_ffi_common::streaming_saga::StreamingSagaEntry {
                receiver: Arc::new(tokio::sync::Mutex::new(rx)),
                saga_id: scp_core::context::saga_journal::SagaId(saga_id.to_owned()),
                target_context_id: "ctx".to_owned(),
                invoker_did: "invoker".to_owned(),
                request_id: [0u8; 16],
            }
        }
        let bi = PyBridgeInstance::new_py();
        assert!(
            bi.outlet_streaming_saga_registry
                .insert("early".to_owned(), entry("early"))
        );
        bi.core.stop_borrowers();
        assert!(
            !bi.outlet_streaming_saga_registry
                .insert("late".to_owned(), entry("late"))
        );
        assert!(!bi.outlet_streaming_saga_registry.contains_key("late"));
        assert!(bi.outlet_streaming_saga_registry.contains_key("early"));
    }
    // Test-harness key-custody nullifier: used only by the `#[cfg(feature =
    // "testing")]` identity-registry tests below. Gated so the shipped
    // (no-`testing`) test lane — which exists now that this module carries
    // `#[cfg(not(feature = "testing"))]` fail-closed proofs elsewhere in the
    // crate — does not see an unused import (ADR-062 §Decision 6 parity).
    #[cfg(feature = "testing")]
    use scp_platform::testing::InMemoryKeyCustody;

    /// Test-only: builds a bridge instance with registered FFI state and a
    /// supervisor context, and returns it with the context id.
    ///
    /// `register_context` receives an empty ceiling argument. The supervisor
    /// context carries `supervisor_ceiling`, a non-empty list the caller makes
    /// narrower than `default_ceiling()`.
    ///
    /// # Panics
    ///
    /// Panics when `register_context` or the supervisor context creation fails,
    /// each a broken fixture rather than a condition under test.
    fn live_state_fixture(
        prefix: &str,
        creator_did: &str,
        supervisor_ceiling: &[&str],
    ) -> (Arc<PyBridgeInstance>, String) {
        crate::init_runtime().ok();
        let bi = Arc::new(PyBridgeInstance::new_py());
        let context_id = format!("{prefix}-{}", uuid::Uuid::new_v4());
        register_context(&bi, &context_id, creator_did, &[]).expect("fixture registration");
        let ceiling: Vec<String> = supervisor_ceiling
            .iter()
            .map(|entry| (*entry).to_owned())
            .collect();
        create_supervisor_context_for_test(&bi, &context_id, creator_did, &ceiling);
        (bi, context_id)
    }

    /// Helper to generate unique context IDs for parallel test isolation.
    fn unique_ctx_id(prefix: &str) -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        format!(
            "{prefix}-cleanup-test-{}",
            COUNTER.fetch_add(1, Ordering::Relaxed)
        )
    }

    #[cfg(feature = "testing")]
    /// Helper to create a minimal `DidDocument` for testing.
    fn test_did_document(did: &str) -> DidDocument {
        DidDocument {
            context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
            id: did.to_owned(),
            verification_method: vec![],
            authentication: vec![],
            assertion_method: vec![],
            also_known_as: vec![],
            service: vec![],
        }
    }

    #[test]
    fn registry_stats_reflects_context_registration() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let ctx_id = unique_ctx_id("stats-ctx");
        let creator = "did:dht:z6MkStatsTest";

        register_context(bi, &ctx_id, creator, &[]).unwrap();
        let stats = registry_stats(bi);

        // Verify that stats reports at least 1 context (our registered one).
        // Cannot assert exact counts due to parallel test interference.
        assert!(
            stats.contexts >= 1,
            "should have at least 1 context after registration (got {})",
            stats.contexts,
        );

        // Verify the specific entry exists via direct registry access.
        assert!(
            ffi_state_registry(bi).contains_key(&ctx_id),
            "registered context should be in registry"
        );

        remove_context(bi, &ctx_id);
        assert!(
            !ffi_state_registry(bi).contains_key(&ctx_id),
            "removed context should not be in registry"
        );
    }

    #[test]
    #[cfg(feature = "testing")]
    fn registry_stats_reflects_identity_registration() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let did = "did:dht:z6MkStatsIdentityUnique9988";

        let entry = IdentityEntry {
            identity: ScpIdentity {
                did: did.to_owned(),
                identity_key: scp_platform::KeyHandle::new(0),
                active_signing_key: scp_platform::KeyHandle::new(0),
                pre_rotation_commitment: [0u8; 32],
            },
            custody: Arc::new(crate::custody::FfiKeyCustody::InMemory(
                InMemoryKeyCustody::new(),
            )),
            document: test_did_document(did),
            identity_link_attestations: Vec::new(),
            pre_rotation_handle: scp_platform::PreRotationKeyHandle::new(0),
            pre_rotation_custody: Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new()),
        };
        register_identity(bi, did, entry);
        let stats = registry_stats(bi);

        assert!(
            stats.identities >= 1,
            "should have at least 1 identity after registration (got {})",
            stats.identities,
        );
        assert!(
            identity_registry(bi).contains_key(did),
            "registered identity should be in registry"
        );

        remove_identity(bi, did);
        assert!(
            !identity_registry(bi).contains_key(did),
            "removed identity should not be in registry"
        );
    }

    #[test]
    fn registry_stats_reflects_known_context_registration() {
        // Ensure bridge is initialized so known_contexts DashMap exists.
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");

        let ctx_id = unique_ctx_id("stats-known");
        let known = KnownContext {
            routing_id: [0xCC; 32],
            relay_url: None,
            member_did: "did:dht:z6MkStatsKnown".to_owned(),
            last_seen: 0,
        };

        bi.core.register_known_context(&ctx_id, known);
        let stats = registry_stats(bi);

        assert!(
            stats.known_contexts >= 1,
            "should have at least 1 known context after registration (got {})",
            stats.known_contexts,
        );
        assert!(
            bi.core.has_known_context(&ctx_id),
            "registered known context should be in BridgeInstance"
        );

        // remove_ffi_state clears both registries (FFI state + known contexts).
        // Register FFI state first so remove_ffi_state has something to remove.
        let _ = register_ffi_state(bi, &ctx_id, &[]);
        remove_ffi_state(bi, &ctx_id);
        assert!(
            !bi.core.has_known_context(&ctx_id),
            "removed known context should not be in BridgeInstance"
        );
    }

    #[test]
    #[cfg(feature = "testing")]
    fn remove_identity_if_present_returns_true_when_found() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let did = "did:dht:z6MkRemoveIfPresent";
        let entry = IdentityEntry {
            identity: ScpIdentity {
                did: did.to_owned(),
                identity_key: scp_platform::KeyHandle::new(0),
                active_signing_key: scp_platform::KeyHandle::new(0),
                pre_rotation_commitment: [0u8; 32],
            },
            custody: Arc::new(crate::custody::FfiKeyCustody::InMemory(
                InMemoryKeyCustody::new(),
            )),
            document: test_did_document(did),
            identity_link_attestations: Vec::new(),
            pre_rotation_handle: scp_platform::PreRotationKeyHandle::new(0),
            pre_rotation_custody: Arc::new(scp_platform::testing::InMemoryPreRotationCustody::new()),
        };
        register_identity(bi, did, entry);
        assert!(remove_identity_if_present(bi, did));
    }

    #[test]
    fn remove_identity_if_present_returns_false_when_not_found() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        assert!(!remove_identity_if_present(
            bi,
            "did:dht:z6MkNotPresent9999"
        ));
    }

    #[test]
    fn registry_stats_returns_all_fields() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        // Verifies the struct shape and that registry_stats() doesn't panic.
        let stats = registry_stats(bi);
        // Destructure to catch struct changes at compile time. If a field is
        // added or removed, this will fail to compile.
        let RegistryStats {
            contexts,
            known_contexts,
            identities,
            relay_connected,
        } = stats;
        // Ensure all fields are typed correctly.
        let _: usize = contexts;
        let _: usize = known_contexts;
        let _: usize = identities;
        let _: bool = relay_connected;
    }

    #[test]
    fn context_manager_initializes_once() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let sup1 = supervisor(bi).unwrap();
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let sup2 = supervisor(bi).unwrap();
        // Same Arc (same pointer).
        assert!(Arc::ptr_eq(sup1, sup2));
    }

    #[test]
    fn with_ffi_state_finds_registered_context() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let ctx_id = unique_ctx_id("ffi-find");
        let creator = "did:dht:z6MkFfiFind";
        register_context(bi, &ctx_id, creator, &[]).unwrap();

        // `FfiBridgeState` carries no creator DID any more, so the lookup asserts
        // that the registered entry exists by reading a bridge-owned field.
        let context_id = with_ffi_state(bi, &ctx_id, |st| Ok(st.event_log.context_id().to_owned()))
            .expect("registered context must be found in the FFI state registry");
        assert_eq!(context_id, ctx_id);

        remove_context(bi, &ctx_id);
    }

    #[test]
    fn with_ffi_state_errors_on_missing_context() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let result = with_ffi_state(bi, "nonexistent-ctx-id", |_| Ok(()));
        assert!(result.is_err());
    }

    /// Builds a bridge instance with a supervisor attached and FFI state
    /// registered for a fresh id no supervisor actor serves, and returns both.
    fn unserved_context(prefix: &str) -> (Arc<PyBridgeInstance>, String) {
        crate::init_runtime().ok();
        let bi = Arc::new(PyBridgeInstance::new_py());
        init_context_manager_for_test(&bi).expect("the test supervisor initializes");
        let ctx_id = unique_ctx_id(prefix);
        register_context(&bi, &ctx_id, "did:dht:z6MkReleaseMark", &[])
            .expect("fixture registration");
        (bi, ctx_id)
    }

    /// A release leaves the id marked, `register_ffi_state` refuses the marked
    /// id with `SCP-CTX-2023` and the withheld text, and
    /// `readmit_and_register_ffi_state` clears the mark and registers the id.
    #[test]
    fn a_release_mark_refuses_registration_until_a_readmit() {
        pyo3::Python::with_gil(|py| {
            let (bi, ctx_id) = unserved_context("mark-refuses");
            let sup = Arc::clone(supervisor(&bi).expect("supervisor"));

            assert!(
                release_context_unless_readmitted(py, &bi, &sup, &ctx_id),
                "a context no actor serves must be released"
            );
            assert!(!ffi_state_registry(&bi).contains_key(&ctx_id));
            assert!(
                lock_release_marks(&bi)
                    .get(&ctx_id)
                    .is_some_and(|mark| !mark.in_flight),
                "the release must leave the id marked, out of flight"
            );

            let refusal = register_ffi_state(&bi, &ctx_id, &[])
                .expect_err("a marked id must not regain bridge state")
                .to_string();
            assert!(
                refusal.contains(scp_ffi_common::error_codes::CTX_2023)
                    && refusal.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && !refusal.contains(&ctx_id),
                "the refusal must carry SCP-CTX-2023 and the withheld text: {refusal}"
            );
            assert!(!ffi_state_registry(&bi).contains_key(&ctx_id));

            readmit_and_register_ffi_state(&bi, &ctx_id, &[])
                .expect("a readmit registers a vacant id");
            assert!(!lock_release_marks(&bi).contains_key(&ctx_id));
            assert!(ffi_state_registry(&bi).contains_key(&ctx_id));
            remove_context(&bi, &ctx_id);
        });
    }

    /// `readmit_and_register_ffi_state` on an occupied entry fails and leaves
    /// the id's release mark in place.
    #[test]
    fn a_readmit_into_an_occupied_entry_fails_and_keeps_the_mark() {
        let (bi, ctx_id) = unserved_context("readmit-occupied");
        set_release_mark(&bi, &ctx_id);

        let err = readmit_and_register_ffi_state(&bi, &ctx_id, &[])
            .expect_err("an occupied entry must refuse the registration")
            .to_string();
        assert!(
            err.contains("already registered"),
            "unexpected error: {err}"
        );
        assert!(
            lock_release_marks(&bi).contains_key(&ctx_id),
            "a failed registration must leave the mark in place"
        );
        assert!(remove_context_while_released(&bi, &ctx_id));
        clear_release_mark_set_by(&bi, &ctx_id, std::time::Instant::now());
        assert!(!lock_release_marks(&bi).contains_key(&ctx_id));
    }

    /// A readmit clears a mark set at any instant before it, so a close whose
    /// re-read came before the join's spawn committed finds no mark and leaves
    /// the registered state in place.
    #[test]
    fn a_readmit_clears_a_mark_set_before_it_and_the_close_removes_nothing() {
        let (bi, ctx_id) = unserved_context("mark-before-readmit");
        remove_context(&bi, &ctx_id);
        set_release_mark(&bi, &ctx_id);

        readmit_and_register_ffi_state(&bi, &ctx_id, &[])
            .expect("a vacant entry registers whatever the mark");
        assert!(
            !lock_release_marks(&bi).contains_key(&ctx_id),
            "a readmit must clear the mark"
        );
        assert!(
            !remove_context_while_released(&bi, &ctx_id),
            "the close that set the mark must not remove the readmitted state"
        );
        assert!(ffi_state_registry(&bi).contains_key(&ctx_id));
        remove_context(&bi, &ctx_id);
    }

    /// A close that marks the id after an import's admission instant keeps its
    /// mark through the import's clear, and the close's removal still runs; a
    /// clear whose admission instant follows the mark removes it, and a clear
    /// of an unmarked id leaves it unmarked.
    #[test]
    fn clear_release_mark_set_by_keeps_a_later_mark() {
        let (bi, ctx_id) = unserved_context("clear-mark");
        let admitted_at = std::time::Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(1));
        let marked_at = set_release_mark(&bi, &ctx_id);

        clear_release_mark_set_by(&bi, &ctx_id, admitted_at);
        assert_eq!(
            lock_release_marks(&bi).get(&ctx_id).map(|mark| mark.at),
            Some(marked_at),
            "a clear must keep a mark set after its admission"
        );
        assert!(
            remove_context_while_released(&bi, &ctx_id),
            "the later close's removal must still run"
        );
        assert!(!ffi_state_registry(&bi).contains_key(&ctx_id));

        clear_release_mark_set_by(&bi, &ctx_id, std::time::Instant::now());
        assert!(!lock_release_marks(&bi).contains_key(&ctx_id));
        clear_release_mark_set_by(&bi, &ctx_id, std::time::Instant::now());
        assert!(!lock_release_marks(&bi).contains_key(&ctx_id));
    }

    /// The occupied-entry refusal of `readmit_and_register_ffi_state` raises
    /// `ScpContextError` carrying `SCP-CTX-2001` once passed through
    /// `PyErr::from`, never `RuntimeError`.
    #[test]
    fn an_occupied_readmit_raises_a_typed_context_error() {
        let (bi, ctx_id) = unserved_context("typed-refusal");
        let occupied = readmit_and_register_ffi_state(&bi, &ctx_id, &[])
            .expect_err("an occupied entry must refuse the readmit");
        remove_context(&bi, &ctx_id);

        pyo3::prepare_freethreaded_python();
        pyo3::Python::with_gil(|py| {
            let py_err = pyo3::PyErr::from(occupied);
            assert!(
                py_err.is_instance_of::<crate::error::ContextError>(py)
                    && !py_err.is_instance_of::<pyo3::exceptions::PyRuntimeError>(py),
                "the refusal must raise ScpContextError: {py_err}"
            );
            assert!(
                py_err
                    .to_string()
                    .contains(scp_ffi_common::error_codes::CTX_2001),
                "{py_err}"
            );
        });
    }

    /// A release whose re-read reports `Active` keeps the state and leaves no
    /// mark, so the context keeps working on this bridge.
    #[test]
    fn an_active_re_read_keeps_the_state_and_clears_the_mark() {
        pyo3::Python::with_gil(|py| {
            let (bi, ctx_id) = unserved_context("mark-active");
            create_supervisor_context_for_test(
                &bi,
                &ctx_id,
                "did:dht:z6MkReleaseMark",
                &["messages:read".to_owned()],
            );
            let sup = Arc::clone(supervisor(&bi).expect("supervisor"));

            assert!(
                !release_context_unless_readmitted(py, &bi, &sup, &ctx_id),
                "an Active context must not be released"
            );
            assert!(ffi_state_registry(&bi).contains_key(&ctx_id));
            assert!(
                !lock_release_marks(&bi).contains_key(&ctx_id),
                "an Active re-read must clear the mark it set"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// The removal runs only while the mark stands: once a readmit cleared the
    /// mark between the re-read and the removal, the removal leaves the state
    /// in place and reports that it released nothing.
    #[test]
    fn a_removal_after_a_readmit_leaves_the_state() {
        let (bi, ctx_id) = unserved_context("mark-readmitted");

        let is_known = |bi: &PyBridgeInstance| {
            all_known_contexts_on(bi)
                .iter()
                .any(|(id, _)| id == &ctx_id)
        };
        bi.core
            .register_known_context(&ctx_id, release_fixture_known());

        set_release_mark(&bi, &ctx_id);
        clear_release_mark_set_by(&bi, &ctx_id, std::time::Instant::now());
        assert!(
            !remove_context_while_released(&bi, &ctx_id),
            "a removal must not run once a readmit cleared the mark"
        );
        assert!(ffi_state_registry(&bi).contains_key(&ctx_id));
        assert!(
            is_known(&bi),
            "a readmitted id keeps its known-context entry"
        );

        set_release_mark(&bi, &ctx_id);
        assert!(remove_context_while_released(&bi, &ctx_id));
        assert!(!ffi_state_registry(&bi).contains_key(&ctx_id));
        assert!(
            !is_known(&bi),
            "a marked removal drops the known-context entry"
        );
        clear_release_mark_set_by(&bi, &ctx_id, std::time::Instant::now());
    }

    fn release_fixture_known() -> KnownContext {
        KnownContext {
            routing_id: [0xAB; 32],
            relay_url: None,
            member_did: "did:dht:z6MkReleaseMark".to_owned(),
            last_seen: 0,
        }
    }

    /// Sets a release mark on `context_id` and takes it out of flight, as a
    /// finished release leaves it.
    fn set_finished_release_mark(bi: &PyBridgeInstance, context_id: &str) {
        let marked_at = set_release_mark(bi, context_id);
        finish_release_mark(bi, context_id, marked_at);
    }

    /// The mark map holds at most `MAX_RELEASED_CONTEXTS` finished marks: a new
    /// mark on a full map evicts the finished mark set earliest, and re-marking
    /// an id the map already holds evicts nothing.
    #[test]
    fn a_full_mark_map_evicts_the_earliest_mark() {
        let bi = PyBridgeInstance::new_py();
        set_finished_release_mark(&bi, "earliest");
        // The pause keeps every later mark's instant strictly after the first.
        std::thread::sleep(std::time::Duration::from_millis(2));
        for i in 1..MAX_RELEASED_CONTEXTS {
            set_finished_release_mark(&bi, &format!("mark-{i}"));
        }
        assert_eq!(lock_release_marks(&bi).len(), MAX_RELEASED_CONTEXTS);

        set_finished_release_mark(&bi, "mark-1");
        assert!(
            lock_release_marks(&bi).contains_key("earliest"),
            "re-marking a held id must evict nothing"
        );

        set_release_mark(&bi, "newest");
        let marks = lock_release_marks(&bi);
        assert_eq!(marks.len(), MAX_RELEASED_CONTEXTS);
        assert!(
            !marks.contains_key("earliest") && marks.contains_key("newest"),
            "a new mark on a full map must evict the earliest mark"
        );
    }

    /// Marks in flight can push the map past `MAX_RELEASED_CONTEXTS`; as each
    /// of those releases finishes, finished marks are evicted until the map
    /// holds `MAX_RELEASED_CONTEXTS` again, and a new mark keeps it there.
    #[test]
    fn an_overshoot_from_marks_in_flight_returns_to_the_bound() {
        const OVER: usize = 3;
        let bi = PyBridgeInstance::new_py();
        for i in 0..MAX_RELEASED_CONTEXTS {
            set_finished_release_mark(&bi, &format!("finished-{i}"));
        }
        let in_flight: Vec<(String, std::time::Instant)> = (0..OVER)
            .map(|i| {
                let id = format!("in-flight-{i}");
                let at = std::time::Instant::now();
                lock_release_marks(&bi).insert(
                    id.clone(),
                    ReleaseMark {
                        at,
                        in_flight: true,
                    },
                );
                (id, at)
            })
            .collect();
        assert_eq!(lock_release_marks(&bi).len(), MAX_RELEASED_CONTEXTS + OVER);

        for (id, at) in &in_flight {
            finish_release_mark(&bi, id, *at);
        }
        assert_eq!(
            lock_release_marks(&bi).len(),
            MAX_RELEASED_CONTEXTS,
            "finished releases must bring the map back to the bound"
        );

        set_finished_release_mark(&bi, "newest");
        let marks = lock_release_marks(&bi);
        assert_eq!(marks.len(), MAX_RELEASED_CONTEXTS);
        assert!(marks.contains_key("newest"));
    }

    /// A full mark map never evicts a mark in flight: the release that set the
    /// earliest mark still finds it and removes the state, while the earliest
    /// finished mark is evicted in its place.
    #[test]
    fn a_full_mark_map_keeps_a_mark_in_flight() {
        let (bi, ctx_id) = unserved_context("mark-in-flight");
        let marked_at = set_release_mark(&bi, &ctx_id);
        std::thread::sleep(std::time::Duration::from_millis(2));
        set_finished_release_mark(&bi, "earliest-finished");
        std::thread::sleep(std::time::Duration::from_millis(2));
        for i in 2..MAX_RELEASED_CONTEXTS {
            set_finished_release_mark(&bi, &format!("mark-{i}"));
        }
        assert_eq!(lock_release_marks(&bi).len(), MAX_RELEASED_CONTEXTS);

        set_finished_release_mark(&bi, "newest");
        {
            let marks = lock_release_marks(&bi);
            assert_eq!(marks.len(), MAX_RELEASED_CONTEXTS);
            assert!(
                !marks.contains_key("earliest-finished"),
                "the earliest finished mark must be evicted"
            );
            assert_eq!(
                marks.get(&ctx_id).copied(),
                Some(ReleaseMark {
                    at: marked_at,
                    in_flight: true
                }),
                "a mark in flight must survive a full map"
            );
        }
        assert!(remove_context_while_released(&bi, &ctx_id));
        assert!(!ffi_state_registry(&bi).contains_key(&ctx_id));
    }

    /// The close-teardown fail-closed ordering: once the FFI bridge state
    /// is removed (which `context_close` now does BEFORE the actor
    /// despawn, so a fail-open rate-limit can't gate unthrottled outlet
    /// dispatch), `with_context`/`with_ffi_state` outlet lookups fail
    /// closed — yet the receive-channel handles captured BEFORE removal
    /// still deliver the `SystemClose` event to an active receiver.
    #[tokio::test(flavor = "multi_thread")]
    async fn close_channel_handles_survive_ffi_state_removal() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        let ctx_id = unique_ctx_id("close-fail-closed");
        register_context(bi, &ctx_id, "did:dht:z6MkCloseFailClosed", &[]).unwrap();

        // Open a receive channel on the FFI state (as `context_receive`
        // would).
        let (tx, rx) = mpsc::channel::<PyMessage>(RECEIVE_BUFFER_CAPACITY);
        let rx_arc = Arc::new(tokio::sync::Mutex::new(rx));
        with_ffi_state(bi, &ctx_id, |st| {
            st.message_tx = Some(tx);
            st.message_rx = Some(Arc::clone(&rx_arc));
            Ok(())
        })
        .unwrap();

        // Capture the channel handles BEFORE removing the FFI state — this
        // is what the close teardown does so it can still deliver the
        // close event after failing the outlet path closed.
        let handles =
            clone_receive_channel_handles(bi, &ctx_id).expect("an open channel yields handles");

        // Fail closed: remove the FFI bridge state.
        remove_context(bi, &ctx_id);
        assert!(
            with_ffi_state(bi, &ctx_id, |_| Ok(())).is_err(),
            "outlet dispatch lookup must fail closed once FFI state is removed"
        );

        // Delivery through the captured handles still works after removal.
        let (tx2, rx2) = handles;
        let msg = PyMessage::new(
            bi,
            "scp:system".to_owned(),
            b"SystemClose".to_vec(),
            0.0,
            ctx_id.clone(),
        );
        Python::with_gil(|py| deliver_message_with_handles(py, bi, &ctx_id, &tx2, &rx2, msg))
            .expect("captured handles still deliver after FFI-state removal");

        // The receiver observes the delivered close event.
        let received = rx_arc.lock().await.try_recv();
        assert!(
            received.is_ok(),
            "the SystemClose event must reach the receiver via the captured handles"
        );
    }

    /// User-provided ceiling strings in colon format (e.g. `"outlet:call:*"`)
    /// must reach UCAN checks in underscore format (e.g. `"outlet_call:*"`).
    /// Without this conversion, `mint_ucan` ceiling checks fail because the
    /// minted capability name (underscore format) doesn't match the raw
    /// string. The test reads the set from the supervisor actor through
    /// `live_role_state`, so it proves the normalization survives the round
    /// trip through the supervisor.
    #[test]
    fn user_ceiling_strings_converted_to_ucan_format() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
            let bi = &*bi_arc;
            init_context_manager_for_test(bi).expect("the test supervisor initializes");
            let ctx_id = unique_ctx_id("ceiling-conv");
            let creator = "did:dht:z6MkCeilingConv";

            let user_ceiling = vec![
                "outlet:call:*".to_owned(),
                "messages:write".to_owned(),
                "context:child:create".to_owned(),
                "outlet:call:calculator".to_owned(),
            ];

            register_context(bi, &ctx_id, creator, &user_ceiling).unwrap();
            create_supervisor_context_for_test(bi, &ctx_id, creator, &user_ceiling);

            let ceiling = live_role_state(py, bi, &ctx_id)
                .unwrap()
                .ceiling()
                .to_ucan_string_set();

            // Compound resources must have underscores joining their segments.
            assert!(
                ceiling.contains("outlet_call:*"),
                "expected 'outlet_call:*' but got: {ceiling:?}"
            );
            assert!(
                ceiling.contains("context_child:create"),
                "expected 'context_child:create' but got: {ceiling:?}"
            );
            assert!(
                ceiling.contains("outlet_call:calculator"),
                "expected 'outlet_call:calculator' but got: {ceiling:?}"
            );
            // Simple two-segment capabilities should pass through unchanged.
            assert!(
                ceiling.contains("messages:write"),
                "expected 'messages:write' but got: {ceiling:?}"
            );
            // Raw colon-format strings must NOT be present.
            assert!(
                !ceiling.contains("outlet:call:*"),
                "raw 'outlet:call:*' should not be in ceiling: {ceiling:?}"
            );
            assert!(
                !ceiling.contains("context:child:create"),
                "raw 'context:child:create' should not be in ceiling: {ceiling:?}"
            );

            remove_context(bi, &ctx_id);
        });
    }

    /// The supervisor reports a context declaring every `default_ceiling()`
    /// capability in UCAN underscore format.
    #[test]
    fn default_ceiling_reads_in_ucan_format() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
            let bi = &*bi_arc;
            init_context_manager_for_test(bi).expect("the test supervisor initializes");
            let ctx_id = unique_ctx_id("ceiling-default");
            let creator = "did:dht:z6MkCeilingDefault";
            let declared = crate::context::default_ceiling_strings();

            register_context(bi, &ctx_id, creator, &declared).unwrap();
            create_supervisor_context_for_test(bi, &ctx_id, creator, &declared);

            let ceiling = live_role_state(py, bi, &ctx_id)
                .unwrap()
                .ceiling()
                .to_ucan_string_set();

            // Default ceiling must include outlet_call:* (not outlet:call:*).
            assert!(
                ceiling.contains("outlet_call:*"),
                "default ceiling should contain 'outlet_call:*' but got: {ceiling:?}"
            );
            assert!(
                !ceiling.contains("outlet:call:*"),
                "default ceiling should not contain raw 'outlet:call:*': {ceiling:?}"
            );

            remove_context(bi, &ctx_id);
        });
    }

    /// Spawns a supervisor actor for a fresh context and returns the bridge
    /// instance with that context's id, for the regime tests below.
    fn live_context_for_regime(prefix: &str) -> (std::sync::Arc<PyBridgeInstance>, String) {
        crate::init_runtime().ok();
        let bi = std::sync::Arc::new(PyBridgeInstance::new_py());
        init_context_manager_for_test(&bi).expect("the test supervisor initializes");
        let ctx_id = format!("{prefix}{}", "0".repeat(56));
        create_supervisor_context_for_test(
            &bi,
            &ctx_id,
            "did:dht:z6MkRegimeCreator",
            &["messages:read".to_owned()],
        );
        (bi, ctx_id)
    }

    /// From a task on a multi-thread runtime, `block_on_released`
    /// takes its `block_in_place` branch: a live context reads `Active` and an
    /// unknown one reads absent, without panicking inside the worker.
    #[test]
    fn live_state_reads_from_a_multi_thread_runtime_task() {
        let (bi, ctx_id) = live_context_for_regime("b1");
        let ambient = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (live, absent) = ambient
            .block_on(ambient.spawn(async move {
                assert!(matches!(
                    tokio::runtime::Handle::current().runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ));
                Python::with_gil(|py| {
                    (
                        live_context_state(py, &bi, &ctx_id, "SCP-TEST-0001")
                            .map_err(|e| e.to_string()),
                        live_context_state(py, &bi, &"f".repeat(64), "SCP-TEST-0001")
                            .map_err(|e| e.to_string()),
                    )
                })
            }))
            .unwrap();
        assert!(
            matches!(live, Ok(scp_core::context::ContextState::Active)),
            "{live:?}"
        );
        assert!(
            absent.as_ref().is_err_and(|e| e.contains("SCP-TEST-0001")),
            "{absent:?}"
        );
    }

    /// From a task on a current-thread runtime, `block_on_released`
    /// runs the query on a private runtime on a fresh thread: a live context
    /// reads `Active` and an unknown one reads absent, without panicking.
    #[test]
    fn live_state_reads_from_a_current_thread_runtime_task() {
        let (bi, ctx_id) = live_context_for_regime("b2");
        let ambient = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (live, absent) = ambient.block_on(async move {
            assert!(matches!(
                tokio::runtime::Handle::current().runtime_flavor(),
                tokio::runtime::RuntimeFlavor::CurrentThread
            ));
            Python::with_gil(|py| {
                (
                    live_context_state(py, &bi, &ctx_id, "SCP-TEST-0002")
                        .map_err(|e| e.to_string()),
                    live_context_state(py, &bi, &"f".repeat(64), "SCP-TEST-0002")
                        .map_err(|e| e.to_string()),
                )
            })
        });
        assert!(
            matches!(live, Ok(scp_core::context::ContextState::Active)),
            "{live:?}"
        );
        assert!(
            absent.as_ref().is_err_and(|e| e.contains("SCP-TEST-0002")),
            "{absent:?}"
        );
    }

    // -----------------------------------------------------------------------
    // BridgeInstance tests (#1549)
    // -----------------------------------------------------------------------

    #[test]
    fn bridge_instance_populated_by_init_context_manager() {
        // init_context_manager_for_test populates the per-instance
        // ContextManager. Phase D (#1695) removed the global default.
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");

        let sup = supervisor(bi).expect("supervisor should be initialized");

        // Both should point to the same ContextManager allocation.
        assert!(
            Arc::ptr_eq(sup, bi.core.try_supervisor().unwrap()),
            "context_manager() must return the per-instance ContextManager Arc"
        );
    }

    #[test]
    fn bridge_instance_not_shutdown_initially() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        init_context_manager_for_test(bi).expect("the test supervisor initializes");

        assert!(
            !bi.core.is_shutdown(),
            "bridge_instance should not be shutdown immediately after init"
        );
    }

    #[test]
    fn shutdown_hook_runs_with_external_state() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Build an isolated PyBridgeInstance (not the global default) to avoid
        // interfering with the OnceLock-based singleton used by other tests.
        // It carries an explicit in-memory storage provider so the
        // storage-before-supervisor precondition in `build_supervisor` is
        // satisfied.
        let isolated = PyBridgeInstance::with_storage_py(StorageConfig::InMemory)
            .expect("in-memory storage construction is infallible");
        let supervisor_arc = build_supervisor(
            &isolated,
            Arc::new(NodeMlsFactory::new(
                "did:test:pyo3-bridge-test".to_owned(),
                std::sync::Arc::new(scp_clock::SystemClock),
            )),
            Box::new(scp_core::context::LocalTransportProvider),
            build_event_log_provider(&isolated)
                .expect("the isolated instance carries in-memory storage"),
            None,
        )
        .expect("build_supervisor must succeed with in-memory storage set");
        let bi = CoreFields::with_supervisor(
            supervisor_arc,
            scp_testing::delete_tokens::MemoryDeleteTokenStore::shared(),
        );

        let ran = Arc::new(AtomicBool::new(false));
        let ran2 = Arc::clone(&ran);

        bi.register_shutdown_hook(Box::new(move || {
            ran2.store(true, Ordering::SeqCst);
        }));

        assert!(
            !ran.load(Ordering::SeqCst),
            "hook must not fire before shutdown"
        );
        crate::init_runtime().expect("init_runtime");
        crate::runtime()
            .expect("runtime")
            .block_on(bi.shutdown_core_async(std::time::Duration::from_secs(5), None))
            .expect("shutdown");
        assert!(
            ran.load(Ordering::SeqCst),
            "shutdown hook must execute during CoreFields::shutdown_core_async()"
        );
    }

    // -----------------------------------------------------------------------
    // PyBridgeInstance tests (#1549 Phase 4 PR 1)
    // -----------------------------------------------------------------------

    // Gated `#[cfg(feature = "testing")]`: it constructs an `IdentityEntry` whose
    // `custody` (`FfiKeyCustody::InMemory`) and `pre_rotation_custody`
    // (`InMemoryPreRotationCustody`) fields are severed to the test harness only
    // (ADR-062 §Decision 6). Without this gate the shipped (no-`testing`) test
    // lane fails to compile — the very lane that now runs the crate's
    // `#[cfg(not(feature = "testing"))]` fail-closed proofs.
    #[test]
    #[cfg(feature = "testing")]
    fn test_py_bridge_instance_typed_identity_registry_roundtrip() {
        // Verify that the typed identity_registry field is wired correctly:
        // inserting an entry through the field is observable via the same
        // Arc<DashMap> from both sides.
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        assert!(bi.identity_registry().is_empty());
        bi.identity_registry().insert(
            "did:dht:z6MkTest".to_owned(),
            IdentityEntry {
                identity: ScpIdentity {
                    did: "did:dht:z6MkTest".to_owned(),
                    identity_key: scp_platform::KeyHandle::new(0),
                    active_signing_key: scp_platform::KeyHandle::new(0),
                    pre_rotation_commitment: [0u8; 32],
                },
                custody: Arc::new(crate::custody::FfiKeyCustody::InMemory(
                    scp_platform::testing::InMemoryKeyCustody::new(),
                )),
                document: DidDocument {
                    context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
                    id: "did:dht:z6MkTest".to_owned(),
                    verification_method: vec![],
                    authentication: vec![],
                    assertion_method: vec![],
                    also_known_as: vec![],
                    service: vec![],
                },
                identity_link_attestations: Vec::new(),
                pre_rotation_handle: scp_platform::PreRotationKeyHandle::new(0),
                pre_rotation_custody: Arc::new(
                    scp_platform::testing::InMemoryPreRotationCustody::new(),
                ),
            },
        );
        assert_eq!(bi.identity_registry().len(), 1);
        assert!(bi.identity_registry().contains_key("did:dht:z6MkTest"));
    }

    #[test]
    fn test_py_bridge_instance_unique_ids() {
        // Every new instance must get a fresh monotonic instance_id.
        let a = PyBridgeInstance::new_py();
        let b = PyBridgeInstance::new_py();
        assert_ne!(
            a.core.instance_id(),
            b.core.instance_id(),
            "consecutive PyBridgeInstance instances must receive distinct instance ids"
        );
        // Handle from b rejected by a.
        assert!(
            a.core.check_handle(b.core.instance_id()).is_err(),
            "handle from instance b must be rejected by instance a"
        );
        assert!(a.core.check_handle(a.core.instance_id()).is_ok());
    }

    // Phase D (#1695): `test_default_instance_is_same_arc` deleted — there
    // is no process-global default instance to assert identity against.

    #[test]
    fn test_py_bridge_instance_with_storage_py_initializes_storage() {
        let bi = PyBridgeInstance::with_storage_py(StorageConfig::InMemory)
            .expect("in-memory storage must always succeed");
        assert!(
            bi.storage_provider().is_some(),
            "with_storage_py(InMemory) must initialize the storage provider"
        );
    }

    /// A refused release pointer raises the identity class with
    /// `SCP-IDENT-1138` (spec 09 §9.6.4), the class its code's prefix
    /// names and the one every other bridge raises, while a store that did
    /// not open stays a validation error.
    ///
    /// Mutant: the construction maps every `StorageInitError` to the
    /// validation class.
    #[test]
    fn a_refused_release_pointer_raises_the_identity_class() {
        let refused = StorageInitError::ReleasePointerRefused(
            scp_ffi_common::release_pointer::ReleasePointerRefused::min_list_sequence_zero(),
        );
        assert!(matches!(
            crate::error::ScpPyError::from(refused),
            crate::error::ScpPyError::IdentityError { ref code, .. } if code == scp_ffi_common::error_codes::IDENT_1138
        ));
        let unopened = StorageInitError::SqliteOpen {
            path: "/unwritable".to_owned(),
            message: "permission denied".to_owned(),
        };
        assert!(matches!(
            crate::error::ScpPyError::from(unopened),
            crate::error::ScpPyError::ValidationError { ref code, .. } if code == scp_ffi_common::error_codes::STORAGE_8004
        ));
    }

    /// The client construction judges the build's release pointer before
    /// any store opens (spec 09 §9.6.4): it starts exactly where the
    /// judgement passes, and otherwise refuses with that refusal and
    /// `SCP-IDENT-1138`. The refused literal itself is covered in
    /// `scp_ffi_common::release_pointer`.
    ///
    /// Mutant: the construction skips the judgement, so a refused build
    /// starts.
    #[test]
    fn construction_judges_the_release_pointer() -> Result<(), String> {
        let judged = scp_ffi_common::release_pointer::judge_build_release_pointer();
        match (
            PyBridgeInstance::with_storage_py(StorageConfig::InMemory),
            judged,
        ) {
            (Ok(_), Ok(())) => {}
            (Err(StorageInitError::ReleasePointerRefused(got)), Err(want)) => {
                assert_eq!(got, want);
                assert_eq!(
                    StorageInitError::ReleasePointerRefused(got).code(),
                    scp_ffi_common::error_codes::IDENT_1138
                );
            }
            (built, judged) => {
                return Err(format!(
                    "construction {} where the judgement gave {judged:?}",
                    if built.is_ok() {
                        "started"
                    } else {
                        "failed otherwise"
                    }
                ));
            }
        }
        Ok(())
    }

    /// `from_open_failure` keeps the lock-still-held condition apart from
    /// every other open failure, and `code()` names each one's registered
    /// code (`.docs/standards/sdk-common.md` §Registered SCP-STORAGE- codes).
    #[test]
    fn open_failure_classification_carries_registered_codes() {
        let held = StorageInitError::from_open_failure(
            "/tmp/scp".to_owned(),
            &scp_platform::PlatformError::StorageLockHeld {
                dir: "/tmp/scp".to_owned(),
                lock_path: "/tmp/scp/scp.db.lock".to_owned(),
            },
        );
        assert!(
            matches!(held, StorageInitError::LockHeld { .. }),
            "{held:?}"
        );
        assert_eq!(held.code(), scp_ffi_common::error_codes::STORAGE_8005);
        let other = StorageInitError::from_open_failure(
            "/tmp/scp".to_owned(),
            &scp_platform::PlatformError::StorageError("bad key".to_owned()),
        );
        assert!(
            matches!(other, StorageInitError::SqliteOpen { .. }),
            "{other:?}"
        );
        assert_eq!(other.code(), scp_ffi_common::error_codes::STORAGE_8004);
    }

    /// A raw key that is not 32 bytes fails the open with `SqliteOpen`
    /// naming the length, before any database file exists (spec §17.6,
    /// `SQLCipher` configuration).
    #[test]
    fn a_raw_key_that_is_not_32_bytes_fails_the_open() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let opened = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(Zeroizing::new(vec![0x33u8; 31])),
        });
        let error = opened.err();
        assert!(
            matches!(
                &error,
                Some(StorageInitError::SqliteOpen { message, .. })
                    if message.contains("the SQLCipher key must be 32 bytes, got 31")
            ),
            "a 31-byte raw key must fail with SqliteOpen naming the length, got {error:?}"
        );
        assert!(
            !tmp.path().join("scp.db").exists(),
            "a malformed key must open no database"
        );
    }

    /// Spec §17.6 "One Opener per Durable Directory": a second open of a
    /// directory whose store is live fails with `LockHeld`, and a shutdown
    /// that finished in time closes the store (through the bridge's
    /// `durable_store_closer`) before it returns, so a reopen succeeds on its
    /// first attempt even while the shut-down instance is still alive.
    #[test]
    fn sqlite_shutdown_releases_the_lock_before_returning() {
        use scp_ffi_common::bridge_instance::{BridgeInstanceCore as _, ShutdownOutcome};
        let tmp = tempfile::tempdir().expect("tempdir");
        let bi = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(Zeroizing::new(vec![0x33u8; 32])),
        })
        .expect("first open");
        let bi = std::sync::Arc::new(bi);
        let second = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(Zeroizing::new(vec![0x33u8; 32])),
        });
        assert!(
            matches!(second, Err(StorageInitError::LockHeld { .. })),
            "a second open of a live store's directory must fail with LockHeld"
        );
        let outcome = test_rt()
            .block_on(std::sync::Arc::clone(&bi).shutdown(std::time::Duration::from_secs(10)));
        assert!(
            matches!(outcome, Ok(ShutdownOutcome::GracefulWithin { .. })),
            "{outcome:?}"
        );
        let reopened = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(Zeroizing::new(vec![0x33u8; 32])),
        });
        assert!(
            reopened.is_ok(),
            "a reopen after a shutdown that finished in time must succeed on its first attempt"
        );
        drop(bi);
    }

    /// Build a dedicated current-thread tokio runtime so the async `Storage`
    /// trait methods can be driven from a sync `#[test]` without depending on
    /// the bridge's shared global runtime (which may not be initialized in a
    /// unit-test process).
    fn test_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread tokio runtime")
    }

    /// Parity with the NAPI bridge `test_sqlite_passphrase_round_trip`: data
    /// written under a passphrase-derived `SQLCipher` key must survive a reopen
    /// with the SAME passphrase (the persisted salt sidecar re-derives the
    /// same key). Exercises the `with_storage_py` `Passphrase` arm.
    #[test]
    fn test_with_storage_py_sqlite_passphrase_round_trip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        let bi = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: dir.clone(),
            key: SqliteKeyMaterial::Passphrase(Zeroizing::new(
                "correct horse battery staple".to_owned(),
            )),
        })
        .expect("passphrase sqlite open must succeed");
        let provider = bi
            .storage_provider()
            .cloned()
            .expect("passphrase path must populate the storage provider");
        let rt = test_rt();
        rt.block_on(async {
            provider
                .store("scp-test/persist", b"durable-value")
                .await
                .expect("store via storage provider");
        });
        drop(provider);
        drop(bi);

        // Reopen with the SAME passphrase.
        let bi2 = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: dir,
            key: SqliteKeyMaterial::Passphrase(Zeroizing::new(
                "correct horse battery staple".to_owned(),
            )),
        })
        .expect("reopen with same passphrase must succeed");
        let provider2 = bi2
            .storage_provider()
            .cloned()
            .expect("reopened passphrase path must populate the storage provider");
        let read_back = rt.block_on(async {
            provider2
                .retrieve("scp-test/persist")
                .await
                .expect("retrieve via reopened provider")
        });
        assert_eq!(
            read_back.as_deref(),
            Some(b"durable-value".as_slice()),
            "data written under the passphrase must survive a reopen with the same passphrase"
        );
    }

    /// Parity with the NAPI and `UniFFI` bridges'
    /// `test_sqlite_open_failure_fails_closed`: a `SQLite` open whose directory
    /// cannot be created fails closed with `SqliteOpen` and its registered code
    /// SCP-STORAGE-8004 (spec §17.17.1 SCP-CAPSEL-8001, §17.6), never an
    /// instance without durable storage.
    #[test]
    fn test_with_storage_py_sqlite_open_failure_fails_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let blocker = tmp.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").expect("write blocker file");
        let result = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: blocker.join("scp-data"),
            key: SqliteKeyMaterial::Raw(Zeroizing::new(vec![0x22u8; 32])),
        });
        let err = result
            .err()
            .expect("a SQLite open at an uncreatable directory must fail closed");
        assert!(
            matches!(err, StorageInitError::SqliteOpen { .. }),
            "expected StorageInitError::SqliteOpen, got {err:?}"
        );
        assert_eq!(err.code(), scp_ffi_common::error_codes::STORAGE_8004);
    }

    /// Parity with the NAPI bridge `test_sqlite_wrong_passphrase_fails_closed`:
    /// reopening an existing DB with the WRONG passphrase must FAIL CLOSED
    /// (spec §17.6) — never silently open a fresh, empty database.
    #[test]
    fn test_with_storage_py_sqlite_wrong_passphrase_fails_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        let bi = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: dir.clone(),
            key: SqliteKeyMaterial::Passphrase(Zeroizing::new("the-right-passphrase".to_owned())),
        })
        .expect("initial passphrase open must succeed");
        let provider = bi
            .storage_provider()
            .cloned()
            .expect("storage provider present");
        test_rt().block_on(async {
            provider
                .store("scp-test/secret", b"top-secret")
                .await
                .expect("store secret");
        });
        drop(provider);
        drop(bi);

        // Reopen with the WRONG passphrase: must fail closed, no in-memory
        // fallback, no fresh empty DB.
        let result = PyBridgeInstance::with_storage_py(StorageConfig::Sqlite {
            path: dir,
            key: SqliteKeyMaterial::Passphrase(Zeroizing::new("the-wrong-passphrase".to_owned())),
        });
        assert!(
            matches!(result, Err(StorageInitError::SqliteOpen { .. })),
            "reopening with the wrong passphrase must fail closed with SqliteOpen"
        );
    }

    /// `SqliteKeyMaterial`'s custom `Debug` impl must NOT leak the key or
    /// passphrase bytes (defense in depth). Mirrors the NAPI/UniFFI redacting
    /// impls.
    #[test]
    fn test_sqlite_key_material_debug_redacts_secrets() {
        let raw = SqliteKeyMaterial::Raw(Zeroizing::new(vec![0xAB_u8; 32]));
        let raw_dbg = format!("{raw:?}");
        assert_eq!(raw_dbg, "SqliteKeyMaterial::Raw(<redacted 32 bytes>)");
        assert!(
            !raw_dbg.contains("ab") && !raw_dbg.contains("171"),
            "raw Debug must not contain key bytes: {raw_dbg}"
        );

        let secret = "super-secret-passphrase";
        let pass = SqliteKeyMaterial::Passphrase(Zeroizing::new(secret.to_owned()));
        let pass_dbg = format!("{pass:?}");
        assert_eq!(pass_dbg, "SqliteKeyMaterial::Passphrase(<redacted>)");
        assert!(
            !pass_dbg.contains(secret),
            "passphrase Debug must not contain the passphrase: {pass_dbg}"
        );
    }

    // -----------------------------------------------------------------------
    // Per-instance ContextManager attachment (bug-catcher follow-up, #1549)
    // -----------------------------------------------------------------------
    //
    // Regression: `init_context_manager*` previously always attached to the
    // default `DEFAULT_BRIDGE_INSTANCE`, ignoring the `bi` passed by newer
    // `PyScp::method` call paths. That meant a non-default `PyScp` instance
    // would appear to "work" while secretly wiring its `ContextManager` onto
    // the default bridge — breaking multi-instance isolation entirely.

    /// An init on an instance with no storage returns the storage error and
    /// attaches no supervisor, so a caller learns why, not only that a later
    /// supervisor lookup failed (spec section 17.17).
    #[test]
    fn an_init_with_no_storage_returns_the_storage_error() {
        let storage_error = |r: Result<(), ScpPyError>| {
            assert!(
                matches!(
                    &r,
                    Err(ScpPyError::ContextError { code, .. })
                        if code == scp_ffi_common::error_codes::STORAGE_8000
                ),
                "expected the STORAGE_8000 error, got {r:?}"
            );
        };
        let bi = PyBridgeInstance::new_py();
        storage_error(init_context_manager(&bi, "did:test:no-storage"));
        assert!(!bi.core.has_supervisor(), "no supervisor is attached");

        let event_log = build_event_log_provider(&bi);
        assert!(
            matches!(&event_log, Err(ScpPyError::ContextError { code, .. })
                if code == scp_ffi_common::error_codes::STORAGE_8000),
            "the event log has no store either"
        );
        storage_error(init_context_manager_with(
            &bi,
            "did:test:no-storage",
            Arc::new(NodeMlsFactory::new(
                "did:test:no-storage".to_owned(),
                std::sync::Arc::new(scp_clock::SystemClock),
            )),
            Box::new(scp_core::context::LocalTransportProvider),
            build_event_log_provider(
                &PyBridgeInstance::with_storage_py(StorageConfig::InMemory)
                    .expect("in-memory storage construction is infallible"),
            )
            .expect("a stored event log"),
            None,
        ));
        assert!(!bi.core.has_supervisor(), "no supervisor is attached");
    }

    /// `init_context_manager_for_test(bi)` must attach the `ContextManager`
    /// to `bi.core` (not the default bridge instance).
    #[test]
    fn init_context_manager_for_test_respects_explicit_bi() {
        let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
        let bi = &*bi_arc;
        assert!(
            !bi.core.has_supervisor(),
            "fresh PyBridgeInstance must not have a ContextManager attached"
        );
        init_context_manager_for_test(bi).expect("the test supervisor initializes");
        assert!(
            bi.core.has_supervisor(),
            "init_context_manager_for_test(bi) must attach a ContextManager to bi.core"
        );
    }

    /// Each freshly constructed `PyBridgeInstance` must be able to attach
    /// its own `ContextManager` in isolation, with no dependency on any
    /// other bridge instance.
    ///
    /// Before the fix, `init_context_manager_for_test()` silently targeted
    /// the since-deleted process-wide `DEFAULT_BRIDGE_INSTANCE`, so the
    /// explicit `bi` passed into it appeared unaffected. Phase D (#1695)
    /// deleted that default bridge and this test now verifies that two
    /// independent instances get independent managers.
    #[test]
    fn non_default_bi_gets_its_own_context_manager() {
        let bi_a = PyBridgeInstance::new_py();
        let bi_b = PyBridgeInstance::new_py();
        init_context_manager_for_test(&bi_a).expect("the test supervisor initializes");
        init_context_manager_for_test(&bi_b).expect("the test supervisor initializes");
        assert!(bi_a.core.has_supervisor());
        assert!(bi_b.core.has_supervisor());
        // Each instance holds a distinct Arc<ContextManager>.
        let cm_a = bi_a.core.try_supervisor().unwrap();
        let cm_b = bi_b.core.try_supervisor().unwrap();
        assert!(
            !Arc::ptr_eq(cm_a, cm_b),
            "distinct PyBridgeInstances must hold distinct ContextManager Arcs"
        );
    }

    /// `register_context(bi_b, ...)` must attach `bi_b`'s own `ContextManager`.
    ///
    /// Post-Phase D (#1695) there is no default bridge instance; this test
    /// still verifies that two independent instances get independent managers.
    #[test]
    fn register_context_on_non_default_bi_attaches_cm_to_bi() {
        let first = PyBridgeInstance::new_py();
        init_context_manager_for_test(&first).expect("the test supervisor initializes");
        let first_manager = Arc::clone(first.core.try_supervisor().unwrap());

        let second = PyBridgeInstance::new_py();
        assert!(
            !second.core.has_supervisor(),
            "fresh bi must not inherit a ContextManager from another instance"
        );

        let ctx_id = unique_ctx_id("per-instance-cm");
        let creator = "did:dht:z6MkPerInstanceCm";
        register_context(&second, &ctx_id, creator, &[]).unwrap();

        assert!(
            second.core.has_supervisor(),
            "register_context(second, ...) must attach a ContextManager to it"
        );
        let second_manager = second.core.try_supervisor().unwrap();
        assert!(
            !Arc::ptr_eq(&first_manager, second_manager),
            "second bi must hold a distinct ContextManager — not the first's"
        );
    }

    /// `register_context` rejects a malformed ceiling entry (spec §5.3.1.1) at
    /// the bridge boundary: a single-token custom (`payments`) and stray-wildcard
    /// entries (`*:*`, `*:read`) and a multi-colon entry are all rejected, and NO
    /// FFI state is stored. Proves the `PyO3` reference bridge does not silently
    /// widen a no-colon custom into `payments:*`.
    #[test]
    fn register_context_rejects_malformed_ceiling_entry() {
        for bad in [
            "payments",
            "*:*",
            "*:read",
            "payments:read:write",
            "payments:wr*",
        ] {
            let bi = PyBridgeInstance::new_py();
            let ctx_id = unique_ctx_id("bad-ceiling");
            let creator = "did:dht:z6MkBadCeiling";
            let user_ceiling = vec!["messages:read".to_owned(), (*bad).to_owned()];
            let err = register_context(&bi, &ctx_id, creator, &user_ceiling)
                .expect_err("malformed ceiling entry must be rejected");
            assert!(
                err.to_string().contains("InvalidCeilingCategory"),
                "expected InvalidCeilingCategory for {bad:?}, got: {err}"
            );
            // Defense-in-depth: no FFI state was stored for the rejected context.
            assert!(
                with_ffi_state(&bi, &ctx_id, |_| Ok::<(), ScpPyError>(())).is_err(),
                "rejected context must not have stored FFI state for {bad:?}"
            );
        }
    }

    /// `register_context` accepts a well-formed custom ceiling entry, an explicit
    /// `{resource}:*` wildcard, the parameterized `outlet:call:{outlet_id}`
    /// built-in, and a built-in supplied in its canonical UCAN wire spelling
    /// (`outlet_call:*`, `context_child:create`, `outlet_call:{id}`). Pins the
    /// regression where a UCAN-form built-in entry — the canonical stored ceiling
    /// spelling — was misparsed to a `Custom` lookalike and rejected with
    /// `InvalidCeilingCategory`.
    #[test]
    fn register_context_accepts_wellformed_custom_ceiling() {
        for good in [
            "payments:approve",
            "payments:*",
            "outlet:call:calc",
            "outlet:call:*",
            "context:child:create",
            "outlet_call:*",
            "outlet_call:calc",
            "context_child:create",
        ] {
            let bi = PyBridgeInstance::new_py();
            let ctx_id = unique_ctx_id("good-ceiling");
            let creator = "did:dht:z6MkGoodCeiling";
            let user_ceiling = vec!["messages:read".to_owned(), (*good).to_owned()];
            let result = register_context(&bi, &ctx_id, creator, &user_ceiling);
            assert!(
                result.is_ok(),
                "well-formed ceiling {good:?} must be accepted: {result:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Per-instance known-context registry (bug-catcher follow-up, #1549)
    // -----------------------------------------------------------------------
    //
    // Regression: `known_contexts_for_member`/`register_known_context` used
    // `bridge_instance()` internally, so discovery routed through the default
    // bridge even when called from a non-default `PyScp::load_contexts`.

    /// A known context registered on `bi_b` must persist into `bi_b`'s
    /// registry and be visible via `known_contexts_for_member_on(bi_b, ...)`.
    #[test]
    fn known_contexts_are_per_instance() {
        let bi_a = PyBridgeInstance::new_py();
        let bi_b = PyBridgeInstance::new_py();
        let member = "did:dht:z6MkPerInstanceKnown";
        let ctx_id = unique_ctx_id("known-per-instance");

        let known = KnownContext {
            routing_id: [0x11; 32],
            relay_url: Some("ws://127.0.0.1:9000/scp/v1".to_owned()),
            member_did: member.to_owned(),
            last_seen: 1_700_000_000,
        };

        // Register against bi_b only.
        bi_b.core.register_known_context(&ctx_id, known);

        let found_b = known_contexts_for_member_on(&bi_b, member);
        assert!(
            found_b.iter().any(|(id, _)| id == &ctx_id),
            "bi_b must see its own registered known context"
        );

        // bi_a must NOT see bi_b's registration. Before the fix,
        // known_contexts_for_member routed through the default bridge, which
        // would have surfaced bi_b's entry on the default path.
        let found_a = known_contexts_for_member_on(&bi_a, member);
        assert!(
            !found_a.iter().any(|(id, _)| id == &ctx_id),
            "bi_a must NOT see known contexts registered against bi_b"
        );
    }

    /// `all_known_contexts_on(bi)` is per-instance.
    #[test]
    fn all_known_contexts_is_per_instance() {
        let bi_a = PyBridgeInstance::new_py();
        let bi_b = PyBridgeInstance::new_py();
        let ctx_id = unique_ctx_id("all-known-per-instance");
        let known = KnownContext {
            routing_id: [0x22; 32],
            relay_url: None,
            member_did: "did:dht:z6MkAllKnownPerInstance".to_owned(),
            last_seen: 0,
        };

        bi_a.core.register_known_context(&ctx_id, known);

        let list_a = all_known_contexts_on(&bi_a);
        let list_b = all_known_contexts_on(&bi_b);
        assert!(list_a.iter().any(|(id, _)| id == &ctx_id));
        assert!(
            !list_b.iter().any(|(id, _)| id == &ctx_id),
            "bi_b must not see bi_a's known contexts"
        );
    }

    // -----------------------------------------------------------------------
    // Saga-journal swap: fail-closed proof (PyO3 reference bridge). The
    // structural `pipeline_wiring.rs` gate is presence-only. The SAME-backend
    // property is now enforced BY CONSTRUCTION: `durable_providers_from_bi`
    // returns a `DurableProviders` whose only non-test constructor
    // (`DurableProviders::from_handle`) derives the journal AND the `mls_storage`
    // view from ONE handle, so a divergent wiring is a compile error rather than
    // a runtime defect. The single same-backend behavioral proof on
    // `from_handle` lives next to it in `scp-runtime`
    // (`durable_providers_from_handle_shares_one_backend`), where the bundled
    // journal is reachable for an append/read-back. This test pins the remaining
    // bridge-specific behavior the type cannot encode: the fail-closed
    // STORAGE_8000 refusal when no storage provider has been selected.
    // -----------------------------------------------------------------------

    /// Fail-closed behavioral proof. `durable_providers_from_bi` on a bridge
    /// instance with NO storage provider must return the `STORAGE_8000`
    /// storage-before-supervisor error rather than attaching a Noop/absent
    /// journal. This is the per-bridge fail-closed guard that source-text gates
    /// alone cannot prove behaviorally.
    #[test]
    fn durable_providers_from_bi_fails_closed_without_storage_provider() {
        // A bare bridge instance with no storage provider selected.
        let bi = PyBridgeInstance::new_py();
        assert!(
            bi.storage_provider().is_none(),
            "precondition: the bare bridge instance has no storage provider"
        );

        // Reduce the result to the error code without panicking on success:
        // `Ok` -> None (no error code), the wrong error variant -> a sentinel
        // that fails the STORAGE_8000 assertion below.
        let observed_code = match durable_providers_from_bi(&bi) {
            Ok(_) => None,
            Err(ScpPyError::ContextError { code, .. }) => Some(code),
            Err(other) => Some(format!("unexpected-error-variant: {other:?}")),
        };
        assert_eq!(
            observed_code.as_deref(),
            Some(scp_ffi_common::error_codes::STORAGE_8000),
            "durable_providers_from_bi MUST fail closed with STORAGE_8000 when no storage \
             provider is set (not attach a Noop/absent journal); observed {observed_code:?}"
        );
    }

    // -----------------------------------------------------------------------
    // The UCAN pre-authorization gate and the live role-state reads
    // -----------------------------------------------------------------------

    /// The pre-authorization gate refuses a crashed context, a poisoned one and
    /// an actor that did not answer with the withheld text and the caller's
    /// code, the same refusal a context no actor serves gets.
    ///
    /// `read_live_context_state` reports a context mid-respawn or past a failed
    /// respawn as `ActorCrashed` (`SCP-CTX-2135`), a poisoned one as
    /// `Poisoned`, and an unreachable mailbox as `ActorBusy`. A gate that
    /// passed those through told a caller it had not yet authorized that the
    /// context exists and crashed, which the outlet PRD's SCP-OUT-031 PR-2a
    /// note forbids.
    #[test]
    #[cfg(feature = "testing")]
    fn pre_authz_gate_withholds_crashed_and_busy_states() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi_arc = std::sync::Arc::new(PyBridgeInstance::new_py());
            let bi = &*bi_arc;
            init_context_manager_for_test(bi).expect("the test supervisor initializes");
            let creator = "did:dht:z6MkGateCrashed";
            let sup = Arc::clone(supervisor(bi).expect("supervisor"));
            let rt = crate::runtime().expect("tokio runtime");

            for fault in ["mid_respawn", "respawn_failed", "poisoned", "unreachable"] {
                let ctx_id = unique_ctx_id(&format!("gate-{fault}"));
                create_supervisor_context_for_test(
                    bi,
                    &ctx_id,
                    creator,
                    &["messages:read".to_owned()],
                );
                match fault {
                    "mid_respawn" => rt.block_on(sup.test_hold_context_mid_respawn(&ctx_id)),
                    "respawn_failed" => rt.block_on(sup.test_fail_context_respawn(&ctx_id)),
                    "poisoned" => rt.block_on(sup.test_poison_context(&ctx_id)),
                    _ => sup.test_make_actor_unreachable(&ctx_id),
                }
                assert!(
                    !matches!(
                        read_live_context_state(py, bi, &ctx_id),
                        Ok(Some(scp_core::context::ContextState::Active))
                    ),
                    "the fixture must leave the context unable to read Active ({fault})"
                );

                let err = active_role_state_before_authz(
                    py,
                    bi,
                    &ctx_id,
                    "validate a UCAN in context",
                    |message| ScpPyError::ContextError {
                        message,
                        code: scp_ffi_common::error_codes::CTX_2023.to_owned(),
                    },
                )
                .expect_err("the gate must refuse a context that does not read Active");
                let text = err.to_string();
                assert!(
                    text.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                        && text.contains(scp_ffi_common::error_codes::CTX_2023),
                    "the refusal must carry the withheld text and the caller's code ({fault}): {text}"
                );
                assert!(
                    !text.contains(scp_ffi_common::error_codes::CTX_2135)
                        && !text.contains(scp_ffi_common::error_codes::CTX_2134)
                        && !text.contains("SCP-CTX-2130")
                        && !text.contains(&ctx_id),
                    "the refusal must not disclose the fault or echo the id ({fault}): {text}"
                );
            }

            // The gate admits a context its actor reports `Active`, so the refusals
            // above come from the fault and not from a gate that refuses everything.
            let live = unique_ctx_id("gate-active");
            create_supervisor_context_for_test(bi, &live, creator, &["messages:read".to_owned()]);
            let admitted = active_role_state_before_authz(
                py,
                bi,
                &live,
                "validate a UCAN in context",
                ScpPyError::context,
            )
            .expect("the gate must admit an Active context");
            assert_eq!(
                admitted.creator_did, creator,
                "the gate must hand back the supervisor's role state"
            );
        });
    }

    /// The pre-authorization gate withholds a failure of the role-state read it
    /// runs after the lifecycle read answered `Active`, the window in which a
    /// crash, a poison or a saturated mailbox can land between the two mailbox
    /// round trips. Each inner `Err` `role_state_on` can return there (the
    /// converted `ActorCrashed`, `ContextPoisoned` and `ActorBusy` errors, and
    /// the absent-role-state refusal that names the context) refuses with the
    /// withheld text and the caller's code, and the role state a successful
    /// read returns passes through unchanged. A sync-to-async bridge failure of
    /// the role-state read (the outer `Err`) returns unchanged.
    #[test]
    fn pre_authz_gate_withholds_a_role_state_read_that_fails_after_active() {
        let creator = "did:dht:z6MkGateRoleReadFails";
        let (bi, ctx_id) = live_state_fixture("gate-role-read", creator, &["messages:read"]);
        let role_state = pyo3::Python::with_gil(|py| live_role_state(py, &bi, &ctx_id))
            .expect("the fixture's actor answers");
        let active = || Ok(Some(scp_core::context::ContextState::Active));
        let caller_err = |message: String| ScpPyError::ContextError {
            message,
            code: scp_ffi_common::error_codes::CTX_2023.to_owned(),
        };

        let failures = [
            (
                scp_ffi_common::error_codes::CTX_2135,
                format!("context '{ctx_id}' crashed"),
            ),
            (
                scp_ffi_common::error_codes::CTX_2134,
                format!("context '{ctx_id}' poisoned"),
            ),
            ("SCP-CTX-2130", format!("context '{ctx_id}' actor busy")),
            (
                scp_ffi_common::error_codes::CTX_2023,
                format!("context '{ctx_id}' has no live supervisor role state"),
            ),
        ];
        for (code, message) in failures {
            let err = withhold_before_authz(
                active(),
                || {
                    Ok(Err(ScpPyError::ContextError {
                        message,
                        code: code.to_owned(),
                    }))
                },
                "validate a UCAN in context",
                caller_err,
            )
            .expect_err("a failed role-state read must refuse");
            let text = err.to_string();
            assert!(
                text.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD)
                    && text.contains(scp_ffi_common::error_codes::CTX_2023),
                "the refusal must carry the withheld text and the caller's code ({code}): {text}"
            );
            assert!(
                !text.contains(scp_ffi_common::error_codes::CTX_2135)
                    && !text.contains(scp_ffi_common::error_codes::CTX_2134)
                    && !text.contains("SCP-CTX-2130")
                    && !text.contains(&ctx_id)
                    && !text.contains("no live supervisor role state"),
                "the refusal must not disclose the read failure or echo the id ({code}): {text}"
            );
        }

        let bridge_fault = "live supervisor query ended before the supervisor answered";
        let unchanged = withhold_before_authz(
            active(),
            || Err(ScpPyError::context(bridge_fault.to_owned())),
            "validate a UCAN in context",
            caller_err,
        )
        .expect_err("a failed sync-to-async bridge must refuse");
        let text = unchanged.to_string();
        assert!(
            text.contains(bridge_fault)
                && !text.contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "a sync-to-async bridge failure must return unchanged, not withheld: {text}"
        );

        let passed = withhold_before_authz(
            active(),
            || Ok(Ok(role_state.clone())),
            "validate a UCAN in context",
            caller_err,
        )
        .expect("an Active context whose role state reads must pass");
        assert_eq!(
            passed, role_state,
            "the gate must return the role state it read"
        );

        // A non-Active answer refuses without running the role-state read, even
        // when that read would succeed.
        let role_read_ran = std::cell::Cell::new(false);
        let refused = withhold_before_authz(
            Ok(Some(scp_core::context::ContextState::Closing)),
            || {
                role_read_ran.set(true);
                Ok(Ok(role_state.clone()))
            },
            "validate a UCAN in context",
            caller_err,
        )
        .expect_err("a Closing context must refuse");
        assert!(
            !role_read_ran.get(),
            "the role-state read must not run for a context that is not Active"
        );
        assert!(
            refused
                .to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "a Closing context must refuse with the withheld text: {refused}"
        );
        remove_context(&bi, &ctx_id);
    }

    /// `role_state_on` reads from the supervisor it is handed and never resolves
    /// the bridge's supervisor again, so a bridge suspended after the gate
    /// resolved its supervisor still gets the supervisor's answer. A read that
    /// resolved the supervisor again would return the suspended-bridge error,
    /// which the gate withholds as a context refusal.
    #[test]
    fn role_state_read_runs_on_the_resolved_supervisor_after_a_suspend() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkRoleReadResolvedSup";
            let (bi, ctx_id) =
                live_state_fixture("role-read-resolved", creator, &["messages:read"]);
            let sup = Arc::clone(supervisor(&bi).expect("supervisor"));
            crate::init_runtime().expect("init_runtime");
            crate::actor_wait::block_on_released(
                py,
                bi.core.suspend(std::time::Duration::from_secs(10)),
            )
            .expect("suspend wait")
            .expect("suspend");

            let suspended = live_role_state(py, &bi, &ctx_id)
                .expect_err("a fresh resolution on a suspended bridge must refuse");
            assert!(
                suspended.to_string().contains("bridge is suspended"),
                "a fresh resolution must return the suspended-bridge error: {suspended}"
            );
            let role_state = role_state_on(py, sup, &ctx_id)
                .expect("the sync-to-async bridge answers")
                .expect("the resolved supervisor answers after the suspend");
            assert_eq!(
                role_state.creator_did, creator,
                "the read must return the resolved supervisor's role state"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// `live_role_state` fails closed when the context has no supervisor actor,
    /// so no caller receives a permissive default in place of a membership
    /// record it could not read.
    #[test]
    fn live_role_state_fails_closed_without_a_supervisor_actor() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = Arc::new(PyBridgeInstance::new_py());
            let ctx_id = unique_ctx_id("live-no-actor");
            // FFI state exists; the supervisor never created the context.
            register_context(&bi, &ctx_id, "did:dht:z6MkLiveNoActor", &[]).unwrap();

            let err = live_role_state(py, &bi, &ctx_id)
                .expect_err("a context with no supervisor role state must refuse to authorize");
            let text = format!("{err:?}");
            assert!(
                text.contains("no live supervisor role state")
                    && text.contains(scp_ffi_common::error_codes::CTX_2023),
                "the refusal must name the absent supervisor role state and carry SCP-CTX-2023: {text}"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// `live_role_state` reports a context whose actor does not answer as
    /// `ActorBusy` (`SCP-CTX-2130`), not as a context with no role state
    /// (`SCP-CTX-2023`), so a caller retries a saturated context instead of
    /// treating it as gone.
    #[test]
    #[cfg(feature = "testing")]
    fn live_role_state_reports_an_unreachable_actor_as_busy_not_absent() {
        pyo3::Python::with_gil(|py| {
            let (bi, ctx_id) = live_state_fixture(
                "live-role-busy",
                "did:dht:z6MkLiveRoleBusy",
                &["messages:read"],
            );
            live_role_state(py, &bi, &ctx_id).expect("the fixture's actor answers");
            supervisor(&bi)
                .expect("supervisor")
                .test_make_actor_unreachable(&ctx_id);

            let err = format!(
                "{:?}",
                live_role_state(py, &bi, &ctx_id).expect_err("an unreachable actor must refuse")
            );
            assert!(
                err.contains("SCP-CTX-2130") && !err.contains("no live supervisor role state"),
                "an unreachable actor must read as busy, not absent: {err}"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// `member_context_role_states` reports a member the supervisor actor records.
    #[test]
    #[cfg(feature = "testing")]
    fn member_context_role_states_reads_supervisor_membership() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkIdsForMemberCreator";
            let member = "did:dht:z6MkIdsForMemberJoiner";
            let (bi, ctx_id) = live_state_fixture("ids-for-member", creator, &["messages:read"]);

            assert!(
                !member_context_role_states(py, &bi, member)
                    .unwrap()
                    .iter()
                    .any(|(id, _)| id == &ctx_id),
                "precondition: the member is not in the context yet"
            );

            insert_supervisor_member_for_test(&bi, &ctx_id, member)
                .expect("supervisor must record the member");

            let matched = member_context_role_states(py, &bi, member).unwrap();
            let (_, role_state) = matched.iter().find(|(id, _)| id == &ctx_id).expect(
                "a member the supervisor recorded must be reported, with no bridge-side write",
            );
            assert!(
                role_state.members().contains(member) && role_state.creator_did == creator,
                "the returned role state must be the supervisor's, which lists the member"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// `member_context_role_states` refuses when a context is registered but no
    /// supervisor is attached.
    #[test]
    fn member_context_role_states_fails_closed_without_a_supervisor() {
        pyo3::Python::with_gil(|py| {
            crate::init_runtime().ok();
            let bi = Arc::new(PyBridgeInstance::new_py());
            let ctx_id = unique_ctx_id("ids-no-supervisor");
            let creator = "did:dht:z6MkIdsNoSupervisor";
            select_in_memory_storage_for_test(&bi);
            register_ffi_state(&bi, &ctx_id, &[]).unwrap();

            member_context_role_states(py, &bi, creator)
                .expect_err("a registered context with no supervisor must refuse, not answer");
            remove_context(&bi, &ctx_id);
        });
    }

    /// `member_context_role_states` returns the actor's `ActorBusy` error when a
    /// registered context's actor does not answer, instead of dropping that
    /// context from the result.
    #[test]
    #[cfg(feature = "testing")]
    fn member_context_role_states_propagates_an_unreachable_actor() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkIdsBusyCreator";
            let (bi, ctx_id) = live_state_fixture("ids-busy", creator, &["messages:read"]);
            assert!(
                member_context_role_states(py, &bi, creator)
                    .unwrap()
                    .iter()
                    .any(|(id, _)| id == &ctx_id),
                "precondition: the creator's context is reported while its actor answers"
            );
            supervisor(&bi)
                .expect("supervisor")
                .test_make_actor_unreachable(&ctx_id);

            let err = format!(
                "{:?}",
                member_context_role_states(py, &bi, creator)
                    .expect_err("an unreachable actor must refuse, not drop its context")
            );
            assert!(
                err.contains("SCP-CTX-2130"),
                "the refusal must carry the actor's busy code: {err}"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// The pre-authorization gate returns the ceiling the SUPERVISOR holds. The
    /// fixture gives the supervisor a ceiling narrower than `default_ceiling()`,
    /// so an implementation that answered with the default fails the exclusion
    /// below.
    #[test]
    fn pre_authz_gate_returns_the_supervisor_ceiling() {
        pyo3::Python::with_gil(|py| {
            let creator = "did:dht:z6MkLiveCeilingCreator";
            let (bi, ctx_id) = live_state_fixture(
                "live-ceiling",
                creator,
                &["messages:read", "messages:write"],
            );
            let ceiling = active_role_state_before_authz(
                py,
                &bi,
                &ctx_id,
                "delegate a UCAN in context",
                ScpPyError::context,
            )
            .unwrap()
            .ceiling()
            .to_ucan_string_set();
            assert!(
                ceiling.contains("messages:write"),
                "the supervisor ceiling entry must be present: {ceiling:?}"
            );
            assert!(
                !ceiling.contains("outlet_call:*"),
                "an entry the supervisor ceiling omits must be absent: {ceiling:?}"
            );
            remove_context(&bi, &ctx_id);
        });
    }

    /// `live_role_state` answers from inside `Runtime::block_on`, the regime a
    /// bridge method enters when it drives an async supervisor call and then
    /// needs an authorization read. A plain `Runtime::block_on` here would panic
    /// with "Cannot start a runtime from within a runtime".
    #[test]
    fn live_role_state_answers_from_inside_block_on() {
        let creator = "did:dht:z6MkRegimeBlockOnCreator";
        let (bi, ctx_id) = live_state_fixture("regime-block-on", creator, &["messages:read"]);

        let rt = crate::runtime().unwrap();
        let answer =
            rt.block_on(async { Python::with_gil(|py| live_role_state(py, &bi, &ctx_id)) });
        assert_eq!(
            answer
                .expect("the read must answer from inside block_on")
                .creator_did,
            creator
        );
        remove_context(&bi, &ctx_id);
    }

    /// `live_role_state` answers from inside a spawned task: a synchronous
    /// call on a runtime worker thread, where `Runtime::block_on` panics and
    /// `block_in_place` is the legal bridge.
    #[test]
    fn live_role_state_answers_from_inside_a_spawned_task() {
        let creator = "did:dht:z6MkRegimeSpawnedCreator";
        let (bi, ctx_id) = live_state_fixture("regime-spawned", creator, &["messages:read"]);

        let rt = crate::runtime().unwrap();
        let bi_for_task = Arc::clone(&bi);
        let ctx_for_task = ctx_id.clone();
        let answer = rt.block_on(async move {
            rt.spawn(async move {
                Python::with_gil(|py| live_role_state(py, &bi_for_task, &ctx_for_task))
            })
            .await
            .expect("the spawned task must not panic")
        });
        assert_eq!(
            answer
                .expect("the read must answer from inside a spawned task")
                .creator_did,
            creator
        );
        remove_context(&bi, &ctx_id);
    }

    /// `live_role_state` answers from inside a current-thread runtime, the
    /// regime an async host embedding the bridge on a single-threaded executor
    /// enters. `block_in_place` panics there, so the read runs on a private
    /// runtime on its own thread and hands the answer back.
    #[test]
    fn live_role_state_answers_from_inside_a_current_thread_runtime() {
        let creator = "did:dht:z6MkRegimeCurrentThreadCreator";
        let (bi, ctx_id) = live_state_fixture("regime-current-thread", creator, &["messages:read"]);

        let host = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let answer =
            host.block_on(async { Python::with_gil(|py| live_role_state(py, &bi, &ctx_id)) });
        assert_eq!(
            answer
                .expect("the read must answer from inside a current-thread runtime")
                .creator_did,
            creator
        );
        remove_context(&bi, &ctx_id);
    }

    /// A validation run that recorded no nonce writes nothing: the call
    /// succeeds on an instance with no storage selected and no state for the
    /// context, because it never reaches either. A run that did record a
    /// nonce must reach storage, so the same instance refuses it.
    #[test]
    fn nonce_persist_writes_only_for_a_recorded_nonce() {
        use scp_core::crypto::ucan::validate::NonceTracker as _;
        let bi = Arc::new(PyBridgeInstance::new_py());
        let ctx_id = unique_ctx_id("nonce-persist-recorded");

        persist_ucan_nonces_blocking(&bi, &ctx_id, None)
            .expect("a run that recorded nothing must not touch storage");

        let clock = SystemClock;
        let nonce = scp_core::crypto::ucan::nonce::generate_nonce(&clock);
        let expiry = scp_clock::Clock::now_secs(&clock) + 3600;
        let mut tracker = NonceTracker::new(ctx_id.clone(), clock);
        let mut recorded = None;
        scp_ffi_common::BridgeNonceTracker::new(&mut tracker, &mut recorded)
            .record(&nonce, expiry)
            .expect("a fresh nonce is recorded");
        assert!(
            persist_ucan_nonces_blocking(&bi, &ctx_id, recorded).is_err(),
            "a recorded nonce must reach storage, which this instance lacks"
        );
    }
}
