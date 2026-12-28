//! Shared `ContextManager` instance for the NAPI bridge.
//!
//! Replaces the previous `ContextRuntime` / `DashMap` registry with a single
//! `Arc<ContextManager>` that owns all context state. Bridge functions delegate
//! lifecycle, messaging, governance, broadcast, membership, and TTL operations
//! to the manager.
//!
//! The manager is initialized once (via `OnceLock`) with production provider
//! implementations:
//!
//! - `NodeMlsFactory` — Real OpenMLS-backed encryption, sender key
//!   generation, and group management. Wired in issue #1294.
//! - `NotConfiguredTransportProvider` (from `scp-core`) — Returns descriptive
//!   errors until transport is configured. See issue #501.
//! - `MerkleEventLogProvider` — Persistent Merkle-chained event log backed by
//!   `ProtocolRepositoryEventLogBridge` over encrypted in-memory storage (#484).
//! - `ProtocolRepositoryContextBridge` — context-snapshot persistence over the
//!   SAME storage handle that backs the event log and `DurableProviders`
//!   (spec §17.6: one chosen backend, derived consumers).
//!
//! See issue #388 and `.docs/adrs/phase-4.md` (ADR-022).

use async_trait::async_trait;
use scp_ffi_common::bridge_instance::BridgeInstanceCore;
use scp_ffi_common::bridge_instance::StreamRegistry;
// Re-export `CoreFields` at `crate::runtime::CoreFields` so the
// `napi_check_handle!` macro can refer to it as `$crate::runtime::CoreFields`
// without each caller importing the full `scp_ffi_common` path.
pub use scp_ffi_common::bridge_instance::CoreFields;
use scp_ffi_common::bridge_runtime::EventLogInMemoryStorageHandle;
use scp_ffi_common::error_codes as codes;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use dashmap::DashMap;
#[cfg(test)]
use scp_clock::SystemClock;
use scp_core::context::builder::{ContextEventLogProvider, ContextTransportProvider};
use scp_core::context::outlets::{OutletRegistry, SessionStore};
use scp_core::context::persistence::ContextPersistence;
use scp_core::context::roles::ContextRoleState;
use scp_core::context::state::ContextSnapshot;
#[cfg(test)]
use scp_core::crypto::ucan::nonce::NonceTracker;
#[cfg(test)]
use scp_core::crypto::ucan::revoke::RevocationList;
use scp_core::store::ProtocolRepository;
#[cfg(test)]
use scp_event_log::EventLog;

use crate::context::NapiContextHandle;
use crate::error::ScpNapiError;

// ---------------------------------------------------------------------------
// NapiBridgeInstance — per-bridge concrete bridge instance (#1549 Phase 4 PR 1)
// ---------------------------------------------------------------------------

/// Storage configuration for `NapiBridgeInstance`.
///
/// Two variants are supported:
/// - [`StorageConfig::InMemory`] — encrypted in-memory storage (ephemeral).
/// - [`StorageConfig::Sqlite`] — `SQLCipher`-encrypted storage on disk at
///   `{path}/scp.db`, wired through [`scp_platform::sqlite::SqliteStorage`].
///
/// Kept here (not in `scp-ffi-common`) because each bridge owns its own
/// storage shape until a shared type lands.
#[derive(Debug, Clone, Default)]
pub enum StorageConfig {
    /// Encrypted in-memory storage.
    #[default]
    InMemory,
    /// `SQLCipher`-encrypted on-disk storage at `{path}/scp.db`.
    ///
    /// Persists context snapshots, identity state, and the event log
    /// across process restarts. The encryption key material is selected via
    /// [`SqliteKeyMaterial`] — either raw key bytes or a passphrase run
    /// through Argon2id (spec §17.6). Both forms are held in `Zeroizing` so
    /// the caller's copy is wiped after the variant is consumed.
    Sqlite {
        /// Directory the database file is created in.
        path: std::path::PathBuf,
        /// Encryption key material — raw bytes or passphrase (mutually
        /// exclusive; the [`SqliteKeyMaterial`] sum type enforces "exactly
        /// one").
        key: SqliteKeyMaterial,
    },
}

/// `SQLCipher` key-material selector for [`StorageConfig::Sqlite`] (spec §17.6).
///
/// The caller supplies EITHER raw key material OR a passphrase — never both,
/// never neither. The sum type makes that mutual exclusion unrepresentable as
/// an invalid state: there is exactly one happy path per variant. Both forms
/// are wrapped in `Zeroizing` so they are wiped from memory on drop. This
/// mirrors the `PyO3` and `UniFFI` bridges' `SqliteKeyMaterial`.
///
/// - [`SqliteKeyMaterial::Raw`] feeds [`SqliteStorage::new`](scp_platform::sqlite::SqliteStorage::new) directly (raw-key
///   mode; the existing, unchanged path).
/// - [`SqliteKeyMaterial::Passphrase`] feeds
///   [`SqliteStorage::with_passphrase`](scp_platform::sqlite::SqliteStorage::with_passphrase), which derives the `SQLCipher` PRAGMA
///   key from the passphrase via the shared Argon2id parameterization with a
///   persisted per-database salt sidecar.
#[derive(Clone)]
pub enum SqliteKeyMaterial {
    /// Raw encryption key material (32 bytes recommended).
    Raw(zeroize::Zeroizing<Vec<u8>>),
    /// Human-chosen passphrase; the `SQLCipher` key is derived via Argon2id.
    Passphrase(zeroize::Zeroizing<String>),
}

impl std::fmt::Debug for SqliteKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the key or passphrase bytes — only the variant and a
        // length hint for the raw case (defense in depth). Mirrors the PyO3 /
        // UniFFI redacting impl.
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

/// Bridge-internal error returned by
/// [`NapiBridgeInstance::with_storage_napi`] when a durable storage backend
/// cannot be opened.
///
/// Surfacing this (rather than silently degrading to in-memory or no storage)
/// is the fail-closed contract from spec §17.6: a failed durable-backend open
/// is a terminal error the caller observes, never a condition the system
/// recovers from by downgrading durability. Converted to a JS-thrown
/// `ValidationError` at the [`crate::scp::Scp::with_storage`] factory surface.
///
/// Mirrors the `PyO3` and `UniFFI` bridges' `StorageInitError`. The message
/// never contains key or passphrase bytes.
#[derive(Debug)]
pub enum StorageInitError {
    /// `SqliteStorage::new` / `SqliteStorage::with_passphrase` failed —
    /// directory permission denied, key/passphrase rejected by `SQLCipher` on
    /// an existing DB, salt-sidecar fail-closed condition, corrupt file, and
    /// so on. The message never carries key or passphrase bytes.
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
impl From<StorageInitError> for ScpNapiError {
    fn from(err: StorageInitError) -> Self {
        let message = err.to_string();
        let code = err.code().to_owned();
        match err {
            StorageInitError::SqliteOpen { .. } | StorageInitError::LockHeld { .. } => {
                Self::Validation { message, code }
            }
            StorageInitError::ReleasePointerRefused(_) => Self::Identity { message, code },
        }
    }
}

// `ProtocolRepoVariant` lives in `scp-ffi-common::bridge_runtime`. Re-exported
// here so existing `crate::runtime::ProtocolRepoVariant` references across
// the NAPI bridge keep compiling without mass rename. See ADR-048 §2 for
// the "shared-variant types for storage-backed repositories" exemption.
pub use scp_ffi_common::bridge_runtime::ProtocolRepoVariant;

/// NAPI-specific concrete bridge instance.
///
/// Embeds the bridge-agnostic [`CoreFields`] and adds typed fields for the
/// NAPI-specific registries (UCAN state, identity state, protocol
/// repository). The MCP registries continue to live in [`crate::mcp`] as
/// their own `OnceLock`s during PR 1 — they move onto this struct in PR 2.
///
/// Constructed via [`NapiBridgeInstance::new_napi`] /
/// [`NapiBridgeInstance::with_storage_napi`]. Each `#[napi] Scp` owns an
/// `Arc<NapiBridgeInstance>` exclusively — there is no process-global
/// default bridge (the legacy default bridge was deleted in Phase D).
///
/// Implements [`BridgeInstanceCore`] so shared helpers can operate on
/// `&dyn BridgeInstanceCore`. `shutdown(timeout)` delegates to
/// [`CoreFields::shutdown_core_async`] and then drops the NAPI-specific
/// registries in [`BridgeInstanceCore::bridge_specific_shutdown`].
pub struct NapiBridgeInstance {
    /// Bridge-agnostic core state.
    pub(crate) core: CoreFields,

    /// Per-context UCAN validation state (revocation lists, nonce trackers,
    /// outlet registries, outlet handlers, session stores).
    ///
    /// Previously stored type-erased in `CoreFields::ucan_registry`. Post
    /// PR 1, the registry lives here as a typed field and is cleared by
    /// [`BridgeInstanceCore::bridge_specific_shutdown`].
    pub(crate) ucan_registry: Arc<DashMap<String, UcanContextState>>,

    /// Release marks, keyed by the context id whose `ucan_registry` entry a
    /// release removed.
    ///
    /// [`ensure_registered`] refuses to rebuild an entry for a marked id.
    pub(crate) released_contexts: std::sync::Mutex<HashMap<String, ReleaseMark>>,

    /// Generation the next newly created release mark receives.
    pub(crate) next_release_generation: std::sync::atomic::AtomicU64,

    /// The number of live [`NapiContextHandle`]s this instance minted, per
    /// context id.
    pub(crate) context_handles: Arc<DashMap<String, usize>>,

    /// Retained identity state for registered DIDs.
    ///
    /// Previously stored type-erased in `CoreFields::identity_registry`.
    /// Available in production (not feature-gated) so the callback-custody
    /// path (`identity_create_with_custody`) can retain identity state,
    /// mirroring the `PyO3` bridge. Entries hold an enum-dispatched
    /// [`NapiKeyCustody`](crate::custody::NapiKeyCustody) — the `Callback`
    /// variant in production, the `InMemory` variant only under
    /// `testing`. Cleared on shutdown — dropping the entries
    /// zeroizes any retained key material via the custody provider's `Drop`.
    pub(crate) identity_registry: Arc<DashMap<String, NapiIdentityEntry>>,
    /// Test seam: once set, the supervisor's wrapping custody source answers
    /// an identity with no custody registered on this instance from this one
    /// in-memory custody instead of failing closed. Set only by
    /// `serve_unregistered_wrapping_keys_from_test_custody`, for fixtures that
    /// create contexts for DIDs they never registered; a shipped build does
    /// not compile it.
    #[cfg(feature = "testing")]
    pub(crate) unregistered_identity_wrapping_custody:
        Arc<std::sync::OnceLock<Arc<scp_platform::testing::InMemoryKeyCustody>>>,

    /// Protocol repository used for trust aggregation + event log persistence.
    ///
    /// Previously stored type-erased in `CoreFields::protocol_repository`,
    /// then as a concrete `Arc<ProtocolRepository<EncryptingAdapter<...>>>`
    /// regardless of configured storage. Now a variant so that
    /// [`StorageConfig::Sqlite`] also routes event log entries and trust
    /// attestations into the `SQLCipher` database.
    ///
    /// See [`ProtocolRepoVariant`] for the dispatch details.
    pub(crate) protocol_repository: ProtocolRepoVariant,

    /// The bridge's durable providers — the saga journal + the supervisor's
    /// `OpenMLS` `mls_storage` view — bound into one
    /// [`DurableProviders`](scp_core::context::supervisor::DurableProviders)
    /// GUARANTEED to share a single `Storage` backend (spec §17.6 / §17.16 /
    /// ADR-049).
    ///
    /// Built at instance construction via
    /// [`DurableProviders::from_handle`](scp_core::context::supervisor::DurableProviders::from_handle)
    /// over the single chosen `Storage` backend:
    /// - in-memory path → the un-swallowed
    ///   `Arc<EncryptingAdapter<InMemoryStorage>>` handle (3rd element
    ///   returned by `build_event_log_provider`);
    /// - `SQLite` path → the same `Arc<SqliteStorage>` that backs persistence
    ///   and the event log.
    ///
    /// Because the pair is bound into one newtype whose only non-test
    /// constructor derives both halves from one handle, the journal can never be
    /// wired to a different backend than `mls_storage` — the same-backend
    /// invariant is enforced by the type system, not by two separate `Option`s a
    /// mutated constructor could populate from divergent stores.
    /// `build_supervisor_arc` clones this out (two `Arc` clones, same backend) to
    /// supply `Supervisor::with_providers_and_journal`. The runtime never
    /// defaults storage (spec §17.6 / ADR-049); `None` is the
    /// storage-before-supervisor fail-closed condition. The in-memory backend
    /// always comes from the `build_event_log_provider` handle.
    pub(crate) durable_providers: Option<scp_core::context::supervisor::DurableProviders>,

    // -----------------------------------------------------------------
    // #1549 Phase 4 PR 2 commit 1 — additive typed fields replacing
    // process-global singletons in later commits.
    // -----------------------------------------------------------------
    /// MCP server registry (replaces `mcp_server_registry` `OnceLock` in
    /// `mcp.rs`).
    ///
    /// Migrated from a process-global
    /// `OnceLock<DashMap<String, McpServerEntry>>` singleton in commit 4.
    /// Cleared by [`BridgeInstanceCore::bridge_specific_shutdown`].
    pub(crate) mcp_server_registry: Arc<DashMap<String, crate::mcp::McpServerEntry>>,

    /// MCP client registry (replaces `mcp_client_registry` `OnceLock` in
    /// `mcp.rs`).
    ///
    /// Migrated from a process-global
    /// `OnceLock<DashMap<String, McpClientEntry>>` singleton in commit 4.
    /// Cleared by [`BridgeInstanceCore::bridge_specific_shutdown`].
    pub(crate) mcp_client_registry: Arc<DashMap<String, crate::mcp::McpClientEntry>>,

    /// Shared full-stack test network (replaces `NETWORK` in `testing.rs`).
    ///
    /// Migrated from a process-global
    /// `std::sync::Mutex<Option<FullStackNetwork>>` singleton in commit 9.
    /// Feature-gated behind `testing` to mirror `testing.rs`.
    #[cfg(feature = "testing")]
    pub(crate) network: std::sync::Mutex<Option<scp_testing::fullstack::FullStackNetwork>>,

    /// Bounds concurrent compromise-recovery and custody-migration calls.
    ///
    /// `Scp::identity_execute_recovery` and
    /// `Scp::identity_execute_custody_migration` drive an async orchestrator
    /// via `crate::runtime().block_on(...)` on the napi-rs worker thread.
    /// Each in-flight call pins one libuv worker for the duration of the
    /// `block_on` — the default libuv pool has 4 threads, so a realm-local
    /// attacker (or a buggy app) issuing concurrent recovery requests against
    /// valid DIDs could saturate the pool and starve every other NAPI async
    /// callback.
    ///
    /// The permit cap is enforced via `try_acquire_owned` (non-blocking): if
    /// no permit is available the call returns `SCP-VALID-7140` immediately
    /// rather than queueing on the semaphore, which would itself pin a libuv
    /// worker on the permit wait. The cap is deliberately small
    /// (see [`RECOVERY_CONCURRENCY_CAP`]) so that an attacker flooding
    /// recovery calls burns negligible work per rejected request.
    ///
    /// Shared between recovery and migration because both issue the same
    /// shape of work (async orchestrator on the module runtime) and a
    /// single cap is simpler to reason about than two separate ones.
    ///
    /// Closes RED-PR5-002 / BLACK-PR5-002 (#1549).
    pub(crate) recovery_semaphore: Arc<tokio::sync::Semaphore>,

    /// Per-instance §5.4.5 streaming-outlet registry (SCP-OUT-037, C8a).
    ///
    /// Keyed by `StreamHandleId` (the stream's `request_id` hex). Each
    /// [`StreamEntry`](crate::outlet_stream::StreamEntry) pins the invoker DID,
    /// hosting context/outlet ids, `caveats_binding`, `request_id`,
    /// `stream_epoch`, and `cost_per_chunk` at open, plus the split
    /// control-plane handle + detached chunk receiver. Per-instance (never a
    /// `static` — `check-no-bridge-globals.sh` / `check-handle-affinity.sh`): a
    /// stream opened on one instance is invisible to another, and instance
    /// shutdown drops every live stream with the `Arc`. Mirrors the `PyO3`
    /// reference bridge's `PyBridgeInstance::outlet_stream_registry`.
    pub(crate) outlet_stream_registry:
        Arc<StreamRegistry<String, crate::outlet_stream::StreamEntry>>,

    /// Per-instance §5.4.5 / §6.2.4 cross-context STREAMING-saga registry
    /// (SCP-OUT-047, pass 3a).
    ///
    /// Keyed by the durable `saga_id` string. Each
    /// [`StreamingSagaEntry`](scp_ffi_common::streaming_saga::StreamingSagaEntry)
    /// holds the runtime's promptly-returned plaintext operator-signed chunk
    /// receiver plus the pinned `saga_id`, operating (target) context id,
    /// invoker DID, and `request_id`. Per-instance (never a `static` —
    /// `check-no-bridge-globals.sh` / `check-handle-affinity.sh`): a saga opened
    /// on one instance is invisible to another, and instance shutdown drops every
    /// live saga stream with the `Arc`. Mirrors the `PyO3`
    /// reference bridge's `PyBridgeInstance::outlet_streaming_saga_registry`.
    pub(crate) outlet_streaming_saga_registry:
        Arc<StreamRegistry<String, scp_ffi_common::streaming_saga::StreamingSagaEntry>>,

    /// The push platform enabled on this instance, whose wake signal
    /// `pushHandleWake` checks each payload against (ADR-025 criterion 4).
    ///
    /// Story PUSH-037's `pushEnable` fills it; until then only the `testing`
    /// installer does, so a shipped build's wake returns `SCP-TRANS-5105`.
    /// Cleared on shutdown.
    pub(crate) push: scp_ffi_common::push::PushSlot<scp_core::discovery::PushPlatform>,
}

/// Permit cap for [`NapiBridgeInstance::recovery_semaphore`].
///
/// Bounds the number of concurrent `block_on`-driven
/// `identityExecuteRecovery` + `identityExecuteCustodyMigration` calls on a
/// single NAPI bridge instance. Chosen to allow at most one recovery plus
/// one migration (or two of one) to run simultaneously while leaving the
/// remaining libuv workers free for other NAPI async callbacks. The
/// happy-path caller sees no throttling; a misbehaving or hostile caller
/// gets `SCP-VALID-7140` on the N+1 concurrent invocation.
pub(crate) const RECOVERY_CONCURRENCY_CAP: usize = 2;

impl NapiBridgeInstance {
    /// Constructs a new `NapiBridgeInstance` with EXPLICIT in-memory storage.
    ///
    /// This is the internal explicit in-memory builder (the dev/test
    /// selection; spec §17.6). The public `SCP` constructor no longer calls
    /// it implicitly — `new SCP(config)` requires an explicit storage dict
    /// and routes in-memory only through `with_storage_napi(InMemory)`,
    /// which delegates here. The ~63 internal `new_napi()` callers (parity
    /// harness, tests, server bootstrap) keep using it directly as their
    /// explicit in-memory selection.
    ///
    /// Allocates a fresh `CoreFields` (new `instance_id`, new
    /// `CancellationToken`, empty `JoinSet`) and populates the protocol
    /// repository + typed registries. No `ContextManager` is attached —
    /// callers attach one later via `CoreFields::set_context_manager`.
    #[must_use]
    pub fn new_napi() -> Self {
        let (_event_log, protocol_repository, storage_handle) =
            scp_ffi_common::bridge_runtime::build_event_log_provider();
        // The un-swallowed in-memory storage handle backs the supervisor's
        // `mls_storage` view. The SAME store backs the event-log repository
        // above (spec §17.6 — one chosen backend, derived consumers). The
        // durable saga journal and the `mls_storage` view are bound into one
        // `DurableProviders` derived from the SAME `Arc`, so they cannot diverge
        // by construction (§17.6 / §17.16).
        let durable_providers = durable_providers_from_handle(storage_handle);
        // The context persistence bridges over the SAME repository (spec
        // §17.6), so every snapshot lands in the chosen backend — the
        // supervisor never receives a persistence the caller did not choose
        // (§17.17 `SCP-CAPSEL-8000`).
        let persistence: Arc<dyn ContextPersistence + Send + Sync> = Arc::new(
            scp_core::store::context::ProtocolRepositoryContextBridge::new(Arc::clone(
                &protocol_repository,
            )),
        );
        let core = CoreFields::with_persistence_arc(
            persistence,
            // The relay connections' delete tokens over the same in-memory
            // store (ADR-004 operations 1 and 5).
            scp_ffi_common::bridge_runtime::delete_token_store(Arc::clone(
                protocol_repository.storage(),
            )),
        );
        let outlet_stream_registry = Arc::new(StreamRegistry::new(&core));
        let outlet_streaming_saga_registry = Arc::new(StreamRegistry::new(&core));
        Self {
            core,
            ucan_registry: Arc::new(DashMap::new()),
            released_contexts: std::sync::Mutex::new(HashMap::new()),
            next_release_generation: std::sync::atomic::AtomicU64::new(0),
            context_handles: Arc::new(DashMap::new()),
            identity_registry: Arc::new(DashMap::new()),
            #[cfg(feature = "testing")]
            unregistered_identity_wrapping_custody: Arc::default(),
            protocol_repository: ProtocolRepoVariant::InMemory(protocol_repository),
            durable_providers: Some(durable_providers),
            mcp_server_registry: Arc::new(DashMap::new()),
            mcp_client_registry: Arc::new(DashMap::new()),
            #[cfg(feature = "testing")]
            network: std::sync::Mutex::new(None),
            recovery_semaphore: Arc::new(tokio::sync::Semaphore::new(RECOVERY_CONCURRENCY_CAP)),
            outlet_stream_registry,
            outlet_streaming_saga_registry,
            push: scp_ffi_common::push::PushSlot::default(),
        }
    }

    /// Constructs a new `NapiBridgeInstance` honoring a [`StorageConfig`].
    ///
    /// - [`StorageConfig::InMemory`] — equivalent to
    ///   `NapiBridgeInstance::new_napi`; the supervisor's `mls_storage` view is
    ///   backed by the same encrypted in-memory store as the event log
    ///   (dev/test affordance; spec §17.6).
    /// - [`StorageConfig::Sqlite`] — opens a `SQLCipher`-encrypted database at
    ///   `{path}/scp.db`. The raw-key path feeds [`SqliteStorage::new`](scp_platform::sqlite::SqliteStorage::new); the
    ///   passphrase path feeds [`SqliteStorage::with_passphrase`](scp_platform::sqlite::SqliteStorage::with_passphrase) (Argon2id;
    ///   spec §17.6). The ONE `Arc<SqliteStorage>` backs the context-snapshot
    ///   persistence bridge, the Merkle event log + trust aggregation
    ///   repository, AND the supervisor's `mls_storage` `OpenMLS` view, so all
    ///   three consumers share a single `SQLCipher` connection. Downstream
    ///   `init_supervisor*` picks the shared persistence `Arc` up via
    ///   `persistence_arc_clone()`.
    ///
    /// # Errors
    ///
    /// Returns [`StorageInitError::SqliteOpen`] if the `SQLCipher` database
    /// cannot be opened (bad key/passphrase, permission denied, corrupt file,
    /// or a salt-sidecar fail-closed condition), and
    /// [`StorageInitError::LockHeld`] if another store holds the directory's
    /// advisory lock. FAIL CLOSED (spec §17.6): the bridge does NOT silently
    /// degrade to in-memory or no-storage on a failed
    /// durable-backend open. The error is surfaced to the `SCP.withStorage`
    /// factory and thrown as a JS `ValidationError`.
    pub fn with_storage_napi(config: StorageConfig) -> Result<Self, StorageInitError> {
        // The build's release pointer is judged before any store opens: a
        // pointer the constructor refuses never starts an SDK (spec 09
        // §9.6.4), and a build with no pointer starts.
        scp_ffi_common::release_pointer::judge_build_release_pointer()
            .map_err(StorageInitError::ReleasePointerRefused)?;
        match config {
            StorageConfig::InMemory => Ok(Self::new_napi()),
            StorageConfig::Sqlite { path, key } => {
                // Open the database ONCE — the same `Arc<SqliteStorage>` is
                // shared across persistence, event log, and `mls_storage` (a
                // second open would hit `SQLITE_BUSY` on first write).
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
                            scp_platform::sqlite::SqliteStorage::new(&fence, &path, raw)
                        }),
                    SqliteKeyMaterial::Passphrase(pass) => scp_sqlite_pools::ConnectionFence::new()
                        .map_err(scp_platform::PlatformError::from)
                        .and_then(|fence| {
                            scp_platform::sqlite::SqliteStorage::with_passphrase(
                                &fence,
                                &path,
                                pass.as_bytes(),
                            )
                        }),
                };
                // Zero our copy of the raw key / passphrase regardless of
                // outcome. The error message never carries key bytes.
                drop(key);

                let storage = open_result.map_err(|e| {
                    // FAIL CLOSED (spec §17.6): surface the error rather than
                    // degrading to in-memory. No silent fallback.
                    tracing::error!(
                        error = %e,
                        path = %path.display(),
                        "with_storage_napi: SQLCipher open failed — failing closed, no in-memory fallback"
                    );
                    StorageInitError::from_open_failure(path.display().to_string(), &e)
                })?;

                let arc_storage = Arc::new(storage);
                // The same `Arc<SqliteStorage>` backs the context-snapshot
                // persistence bridge, the Merkle event log + trust aggregation
                // repository, AND the supervisor's `mls_storage` `OpenMLS`
                // view.
                let persistence_repo = Arc::new(ProtocolRepository::new(Arc::clone(&arc_storage)));
                let persistence: Arc<dyn ContextPersistence + Send + Sync> = Arc::new(
                    scp_core::store::context::ProtocolRepositoryContextBridge::new(
                        persistence_repo,
                    ),
                );
                let event_log_repo = Arc::new(ProtocolRepository::new(Arc::clone(&arc_storage)));
                // Derive the supervisor's `mls_storage` view AND the durable
                // saga journal from the same `Arc<SqliteStorage>` in one call —
                // `mls_storage` is erased ONCE via `SpawnBlockingStorageAdapter`
                // and the journal is built over the SAME handle, so saga replay
                // reads and writes the one `SQLCipher` connection (§17.6 /
                // §17.16). They cannot diverge by construction.
                let durable_providers = durable_providers_from_handle(Arc::clone(&arc_storage));
                drop(arc_storage);

                Ok(Self::with_persistence_napi_arc_and_repo(
                    persistence,
                    ProtocolRepoVariant::Sqlite(event_log_repo),
                    durable_providers,
                ))
            }
        }
    }

    /// Internal helper: constructs a new `NapiBridgeInstance` pre-populated
    /// with a shared [`ContextPersistence`] provider.
    ///
    /// Accepts an `Arc<dyn ContextPersistence + Send + Sync>` so the same
    /// persistence provider is later picked up by
    /// `init_context_manager*` via
    /// [`scp_ffi_common::bridge_instance::CoreFields::persistence_arc_clone`],
    /// avoiding duplicate `SqliteStorage` connections to the same database.
    /// Constructs a `NapiBridgeInstance` with both the
    /// [`ContextPersistence`] provider and the [`ProtocolRepoVariant`]
    /// explicitly configured.
    ///
    /// `with_storage_napi(StorageConfig::Sqlite)` uses this so the event log
    /// repository and the snapshot persistence bridge share a single
    /// `Arc<SqliteStorage>`.
    #[must_use]
    fn with_persistence_napi_arc_and_repo(
        persistence: Arc<dyn ContextPersistence + Send + Sync>,
        protocol_repository: ProtocolRepoVariant,
        durable_providers: scp_core::context::supervisor::DurableProviders,
    ) -> Self {
        let core = CoreFields::with_persistence_arc(
            persistence,
            // The relay connections' delete tokens over the repository's own
            // storage (ADR-004 operations 1 and 5).
            protocol_repository.delete_token_store(),
        );
        let outlet_stream_registry = Arc::new(StreamRegistry::new(&core));
        let outlet_streaming_saga_registry = Arc::new(StreamRegistry::new(&core));
        Self {
            core,
            ucan_registry: Arc::new(DashMap::new()),
            released_contexts: std::sync::Mutex::new(HashMap::new()),
            next_release_generation: std::sync::atomic::AtomicU64::new(0),
            context_handles: Arc::new(DashMap::new()),
            identity_registry: Arc::new(DashMap::new()),
            #[cfg(feature = "testing")]
            unregistered_identity_wrapping_custody: Arc::default(),
            protocol_repository,
            durable_providers: Some(durable_providers),
            mcp_server_registry: Arc::new(DashMap::new()),
            mcp_client_registry: Arc::new(DashMap::new()),
            #[cfg(feature = "testing")]
            network: std::sync::Mutex::new(None),
            recovery_semaphore: Arc::new(tokio::sync::Semaphore::new(RECOVERY_CONCURRENCY_CAP)),
            outlet_stream_registry,
            outlet_streaming_saga_registry,
            push: scp_ffi_common::push::PushSlot::default(),
        }
    }

    /// Returns this bridge instance's durable providers — the saga journal + the
    /// supervisor's `mls_storage` (`OpenMLS`) view bound into one
    /// same-backend-by-construction
    /// [`DurableProviders`](scp_core::context::supervisor::DurableProviders) — if
    /// populated.
    ///
    /// Populated at construction time via
    /// [`DurableProviders::from_handle`](scp_core::context::supervisor::DurableProviders::from_handle)
    /// over the single chosen `Storage` backend. `build_supervisor_arc` clones it
    /// out to supply `Supervisor::with_providers_and_journal`; a `None` here is
    /// the storage-before-supervisor fail-closed condition (spec §17.6 / §17.16).
    #[must_use]
    pub(crate) const fn durable_providers_ref(
        &self,
    ) -> Option<&scp_core::context::supervisor::DurableProviders> {
        self.durable_providers.as_ref()
    }

    /// Returns the monotonic instance id for this bridge.
    #[must_use]
    pub const fn instance_id(&self) -> u64 {
        self.core.instance_id()
    }

    /// Returns a reference to the MCP server registry.
    ///
    /// `pub(crate)` because `McpServerEntry` is itself `pub(crate)`.
    #[must_use]
    pub(crate) const fn mcp_server_registry(
        &self,
    ) -> &Arc<DashMap<String, crate::mcp::McpServerEntry>> {
        &self.mcp_server_registry
    }

    /// Returns a reference to the MCP client registry.
    ///
    /// `pub(crate)` — see `mcp_server_registry`.
    #[must_use]
    pub(crate) const fn mcp_client_registry(
        &self,
    ) -> &Arc<DashMap<String, crate::mcp::McpClientEntry>> {
        &self.mcp_client_registry
    }

    /// Returns a reference to the shared full-stack test network slot.
    #[cfg(feature = "testing")]
    #[must_use]
    pub const fn network(
        &self,
    ) -> &std::sync::Mutex<Option<scp_testing::fullstack::FullStackNetwork>> {
        &self.network
    }

    /// Returns a reference to the attached `Supervisor`, if any.
    ///
    /// Inherent method mirror of the free [`supervisor`] helper. Unlike the
    /// free helper this does NOT check suspension/shutdown state — it simply
    /// reflects whether a `Supervisor` has been attached to the embedded
    /// `CoreFields` via
    /// [`scp_ffi_common::bridge_instance::CoreFields::set_supervisor`].
    ///
    /// Callers that need suspension-aware error reporting should use the
    /// free [`supervisor`] helper instead; callers that want raw access
    /// (e.g. `Scp::method` paths that already guard lifecycle explicitly)
    /// use this method.
    #[must_use]
    pub fn try_supervisor(&self) -> Option<&Arc<scp_core::context::supervisor::Supervisor>> {
        self.core.try_supervisor()
    }
}

#[async_trait]
impl BridgeInstanceCore for NapiBridgeInstance {
    fn core(&self) -> &CoreFields {
        &self.core
    }

    // `resume` inherits the `BridgeInstanceCore` default (ADR-049 §11,
    // landed in commit 6): flag flip + transport reconnect +
    // persisted-context restore. Overriding here would diverge from
    // the shared contract and be caught by the cross-bridge consistency
    // gate `scripts/check-bridge-instance-lifecycle.py`.

    // `shutdown` inherits the `BridgeInstanceCore` default (ADR-049 §11,
    // landed in commit 6). Overriding here would diverge from
    // the shared contract and be caught by the cross-bridge consistency
    // gate `scripts/check-bridge-instance-lifecycle.py`.

    fn durable_store_closer(&self) -> Option<scp_ffi_common::bridge_instance::DurableStoreCloser> {
        // The `Sqlite` variant's advisory lock on `{dir}/scp.db.lock` is
        // released after the Supervisor drain, so a later
        // `new SCP({ storage: { type: 'sqlite', path, key } })` against the
        // same directory succeeds once a shutdown finished in time.
        self.protocol_repository.durable_store_closer()
    }

    fn release_streams(&self) {
        // Drop every live §5.4.5 stream on this instance — dropping the
        // `StreamEntry` `Arc`s releases the control handle + chunk receiver
        // (SCP-OUT-037, C8a).
        self.outlet_stream_registry.clear();
        // Drop every live §5.4.5 / §6.2.4 cross-context streaming saga on this
        // instance — dropping the `StreamingSagaEntry` `Arc`s releases each
        // saga's chunk receiver (SCP-OUT-047).
        self.outlet_streaming_saga_registry.clear();
    }

    fn bridge_specific_shutdown(&self) {
        // Clear typed registries. Dropping the `Arc<NapiKeyCustody>` values
        // (callback custody in production, in-memory custody under
        // `testing`) zeroizes any key material they hold via
        // the custody provider's `Drop` impl (matching the behavior of the
        // previous `clear_fn` closures).
        self.ucan_registry.clear();
        lock_release_marks(self).clear();
        self.context_handles.clear();
        self.identity_registry.clear();
        // Clear MCP registries so server shutdown senders and client
        // connections drop, allowing background tasks to terminate cleanly.
        // Migrated off `crate::mcp::clear_registries` (called by a
        // shutdown-hook closure) in #1549 Phase 4 PR 2 commit 4.
        self.mcp_server_registry.clear();
        self.mcp_client_registry.clear();
        self.push.clear();
        // Reset the full-stack test network slot. Best-effort: on lock
        // poisoning we leave the slot alone — a poisoned mutex means
        // another thread panicked while holding it, which is a larger
        // problem than a stale `FullStackNetwork` reference.
        #[cfg(feature = "testing")]
        if let Ok(mut net) = self.network.lock() {
            *net = None;
        }
    }
}

/// Emergency cancellation for `NapiBridgeInstance` dropped without a
/// prior `shutdown(timeout)`.
///
/// The graceful path is `BridgeInstanceCore::shutdown(timeout)` — callers
/// that want deterministic cleanup of subscriptions, timers, and relay
/// connections must still invoke that. This `Drop` is the safety net for
/// the case where a caller constructs a `NapiBridgeInstance` (typically
/// via `Scp::new` on the JS/TS side), spawns background work (the
/// `context_subscribe` task in particular captures an
/// `Arc<NapiBridgeInstance>` for the lifetime of the subscription), and
/// then drops the SCP without awaiting `shutdown(timeout)`. Without this
/// impl, those tasks hold their captures forever and leak a
/// `ContextManager`, relay connection, and attached JS threadsafe
/// functions.
///
/// See ADR-048 for the multi-instance lifecycle contract.
impl Drop for NapiBridgeInstance {
    fn drop(&mut self) {
        self.core.emergency_cancel_tasks();
    }
}

/// A outlet handler is a closure that takes validated JSON input and returns
/// JSON output or an error string. Registered via [`register_outlet_handler`].
pub type OutletHandler =
    Arc<dyn Fn(serde_json::Value) -> Result<serde_json::Value, String> + Send + Sync>;

// ---------------------------------------------------------------------------
// Global ContextManager instance
// ---------------------------------------------------------------------------

/// Global shared [`FfiDhtClient`](scp_ffi_common::dht::FfiDhtClient) used by the
/// DID resolver.
///
/// The shipped client is the real Mainline `PkarrDhtClient` (built fail-closed
/// via [`ClientDhtConfig::into_client`](scp_ffi_common::dht::ClientDhtConfig::into_client));
/// the in-memory arm exists only under the `testing` feature (ADR-062
/// §Decision 1 / spec §17.17.3). It is never an in-memory nullifier on a
/// shipped path.
///
/// # Why this remains a process-global after the #1549 Phase 4 singleton purge
///
/// Every other bridge-level `OnceLock` was migrated onto
/// `NapiBridgeInstance` so that an `SCP` instance can be constructed, used,
/// and dropped without leaking state into a second instance. `SHARED_DHT_CLIENT`
/// intentionally stays process-global because the cross-identity Alice+Bob
/// integration flows published and read from a single DHT:
///
///   1. `Alice.identity_create(...)` publishes a DID document into the DHT.
///   2. `Bob.ucan_validate(token_minted_by_alice)` must resolve Alice's DID
///      document to verify her signature — in the **same process** — using
///      the **same DHT instance** Alice published to.
///
/// If this were per-bridge, Alice's document would land in her instance's DHT
/// and Bob's resolver would see an empty DHT, and the test would spuriously
/// report a missing DID document. That was the behaviour before #1144, and it
/// broke every parity test that exercises multi-identity UCAN paths. Under the
/// `testing` in-memory arm the shared scope emulates the public network the
/// shipped Pkarr client uses; both store only signed, public DID documents.
///
/// # Ratchet justification
///
/// The #1549 Phase 4 PR 2 plan explicitly retains `SHARED_DHT_CLIENT` alongside
/// the legacy default bridge, `RUNTIME`, `HANDLE_COUNT`, and `INSTANCE_ID_COUNTER`
/// in the enforcement allowlist. See `scripts/check-no-bridge-globals.sh`.
///
/// See issue #1144 (UCAN validation tests require shared DHT state).
static SHARED_DHT_CLIENT: OnceLock<Arc<scp_ffi_common::dht::FfiDhtClient>> = OnceLock::new();

/// Returns the production DID resolver on the given bridge instance, if
/// initialized.
///
/// Reads the bridge instance's embedded [`CoreFields`] and returns its
/// configured DID resolver. The resolver is a shared, thread-safe handle
/// to an [`scp_ffi_common::IdentityBackedDidResolver`].
#[must_use]
pub fn did_resolver(
    bi: &NapiBridgeInstance,
) -> Option<&Arc<scp_ffi_common::IdentityBackedDidResolver>> {
    bi.core.did_resolver()
}

/// Returns the shared [`FfiDhtClient`](scp_ffi_common::dht::FfiDhtClient), if
/// initialized.
///
/// Used by `identity_create` to publish DID documents so that the resolver
/// can later find them during UCAN validation (#1144).
#[must_use]
pub fn shared_dht_client() -> Option<&'static Arc<scp_ffi_common::dht::FfiDhtClient>> {
    SHARED_DHT_CLIENT.get()
}

/// Stores the shared [`FfiDhtClient`](scp_ffi_common::dht::FfiDhtClient) for the
/// DID resolver.
///
/// Called by `ensure_did_resolver_initialized_on` in `identity.rs`. Subsequent
/// calls are no-ops (`OnceLock` guarantees single initialization).
pub fn init_shared_dht_client(client: Arc<scp_ffi_common::dht::FfiDhtClient>) {
    let _ = SHARED_DHT_CLIENT.set(client);
}

/// Initializes the production DID resolver on the given bridge instance.
///
/// Wraps the resolver in an [`scp_ffi_common::IdentityBackedDidResolver`]
/// and stores it on the bridge instance's `CoreFields`.
pub fn init_did_resolver<R>(
    bi: &NapiBridgeInstance,
    resolver: Arc<R>,
    handle: tokio::runtime::Handle,
) where
    R: scp_identity::resolver::DidResolver + 'static,
{
    bi.core
        .set_did_resolver(Arc::new(scp_ffi_common::IdentityBackedDidResolver::new(
            resolver, handle,
        )));
}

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
    did_resolver: Arc<scp_ffi_common::IdentityBackedDidResolver>,
) -> scp_core::context::governance::KeyResolver {
    scp_ffi_common::bridge_runtime::document_vm_key_resolver(did_resolver)
}

/// Returns the per-instance
/// [`Supervisor`](scp_core::context::supervisor::Supervisor) on the given
/// bridge instance.
///
/// Per ADR-049 the FFI bridge no longer hands out an `Arc<ContextManager>`.
/// Every bridge function that previously routed through `context_manager()`
/// now goes through this accessor and uses the supervisor's
/// [`dispatch_*`](scp_core::context::supervisor::Supervisor) family or
/// the per-method passthrough surface added on the supervisor.
///
/// # Errors
///
/// Returns `napi::Error` if the supervisor has not been attached via
/// [`init_supervisor`], or if the instance is currently suspended.
pub fn supervisor(
    bi: &NapiBridgeInstance,
) -> napi::Result<&Arc<scp_core::context::supervisor::Supervisor>> {
    typed_supervisor(bi).map_err(napi::Error::from)
}

/// [`supervisor`] with the refusal kept as the typed [`ScpNapiError`], so a
/// caller that returns `ScpNapiError` passes the `SCP-CTX-2000` refusal on
/// as built instead of re-wrapping the rendered `napi::Error` text.
fn typed_supervisor(
    bi: &NapiBridgeInstance,
) -> Result<&Arc<scp_core::context::supervisor::Supervisor>, ScpNapiError> {
    // Suspended: return error (recoverable — caller should resume()).
    // AlreadyShutDown: warn only — shutdown already destroyed state,
    // operations will fail naturally at MLS/transport layer.
    if bi.core.is_suspended() {
        return Err(ScpNapiError::Context {
            message: "bridge is suspended — call resume() before performing operations".to_owned(),
            code: codes::CTX_2000.to_owned(),
        });
    }
    if bi.core.is_shutdown() {
        tracing::warn!("supervisor() called after shutdown — operations may fail");
    }
    bi.core
        .try_supervisor()
        .ok_or_else(|| ScpNapiError::Context {
            message: "Supervisor not yet attached — call context_create, \
                  context_import, reserve_key_package, or context_join_from_welcome first"
                .to_owned(),
            code: codes::CTX_2000.to_owned(),
        })
}

// ---------------------------------------------------------------------------
// Phase D (#1695): the legacy process-global default bridge static and its
// lookup helpers have been deleted. Every FFI entry point routes through
// an explicit `&NapiBridgeInstance` — typically `&*self.inner` inside a
// `#[napi] impl Scp` block. Tests construct fresh
// `NapiBridgeInstance::new_napi()` instances directly.
// ---------------------------------------------------------------------------

/// Uniform accessor for the instance id carried by every `#[napi]` handle type.
///
/// Implemented for `NapiContextHandle`, `NapiIdentity`, `NapiUcanToken`,
/// `NapiTransportManager`, `NapiMcpServerHandle`, `NapiMcpClientHandle`, etc.
/// Consumed by the [`crate::napi_check_handle!`] macro so every bridge
/// entry can run the affinity check uniformly regardless of the handle's
/// internal field layout.
pub trait HandleInstance {
    /// Returns the id of the bridge instance that minted this handle.
    fn instance_id(&self) -> u64;
}

impl HandleInstance for crate::context::NapiContextHandle {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

impl HandleInstance for crate::identity::NapiIdentity {
    fn instance_id(&self) -> u64 {
        // Delegate to the `NapiIdentity` inherent method which accesses
        // the private `inner.instance_id` field.
        Self::instance_id(self)
    }
}

impl HandleInstance for crate::ucan::NapiUcanToken {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

impl HandleInstance for crate::transport::NapiTransportManager {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

impl HandleInstance for crate::mcp::NapiMcpServerHandle {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

impl HandleInstance for crate::mcp::NapiMcpClientHandle {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

#[cfg(feature = "server")]
impl HandleInstance for crate::server::NapiRelayHandle {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

#[cfg(feature = "server")]
impl HandleInstance for crate::server::NapiNodeHandle {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

#[cfg(feature = "testing")]
impl HandleInstance for crate::testing::NapiFullStackNode {
    fn instance_id(&self) -> u64 {
        self.instance_id
    }
}

/// Initializes the given bridge instance's per-instance `Supervisor` with
/// production
/// providers.
///
/// Uses `NodeMlsFactory` (real MLS encryption, #1294),
/// `NotConfiguredTransportProvider`, `MerkleEventLogProvider` (persistent,
/// #484), and the bridge's configured persistence.
///
/// The `local_did` is passed to `NodeMlsFactory::new` which uses it as
/// the MLS credential identity for group operations and sender key generation.
///
/// Event log persistence is wired via `MerkleEventLogProvider::with_persistence`
/// backed by a `ProtocolRepositoryEventLogBridge` over the configured
/// storage provider. This ensures event log entries are persisted on each
/// append (issue #484 AC).
///
/// The `local_did` is consumed only by `NodeMlsFactory::new` — the
/// `BridgeInstance` container carries no DID of its own.
///
/// No-op if the bridge already has a `Supervisor` attached (first
/// attach wins — `CoreFields::set_supervisor` is `OnceLock`-backed).
pub fn init_supervisor(bi: &NapiBridgeInstance, local_did: &str) {
    if bi.core.has_supervisor() {
        tracing::debug!(
            requested_did = %local_did,
            "init_supervisor: Supervisor already attached — using existing instance"
        );
        return;
    }
    let did = local_did.to_owned();
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        did,
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let transport = Box::new(scp_core::context::NotConfiguredTransportProvider);
    let event_log = event_log_provider_from_existing_repo(bi);
    let Some(persistence) = persistence_box_for_init(bi) else {
        tracing::error!(
            "storage-before-supervisor precondition failed — no context persistence on \
             the bridge instance; refusing to attach a supervisor (fail closed, spec \
             §17.6 / §17.17)"
        );
        return;
    };
    // Storage-before-supervisor precondition (spec §17.6): the chosen storage
    // must already be erased into the `mls_storage` view. The runtime never
    // defaults storage, so a missing backend fails closed — no supervisor is
    // attached and subsequent operations error, rather than fabricating an
    // in-memory default. Every constructor populates this, so this is a
    // defense-in-depth guard.
    let Some(durable) = bi.durable_providers_ref().cloned() else {
        tracing::error!(
            "init_supervisor: storage-before-supervisor precondition failed — no \
             durable providers (saga journal + mls_storage) on the bridge instance; \
             refusing to attach a supervisor (fail closed, spec §17.6 / §17.16)"
        );
        return;
    };
    let supervisor_arc = build_supervisor_arc(
        crypto,
        transport,
        event_log,
        persistence,
        durable,
        key_resolver_for(bi),
        wrapping_custody_source(bi),
    );

    bi.core.set_supervisor(supervisor_arc);
}

/// Derives the bridge's durable providers — the saga journal and the supervisor's
/// `mls_storage` (`OpenMLS`) view — bound into one
/// [`DurableProviders`](scp_core::context::supervisor::DurableProviders) from a
/// SINGLE `Storage` handle (§17.6 / §17.16 / ADR-049).
///
/// This is the ONLY construction-site entry point: it takes one `Arc<S>` and
/// returns the pair built from it via
/// [`DurableProviders::from_handle`](scp_core::context::supervisor::DurableProviders::from_handle),
/// so a caller physically cannot wire the saga journal to a different backend
/// than `mls_storage`. (A reviewer proved that deriving the two providers via
/// separate calls let a single mutated constructor pass a fresh `InMemoryStorage`
/// to the journal while leaving every gate/test green — silently disabling
/// crash-recovery replay. Binding the pair into one newtype whose only non-test
/// constructor derives both halves from one handle makes that divergence a
/// compile error.) The single chosen backend
/// (`Arc<EncryptingAdapter<InMemoryStorage>>` for the dev/in-memory path,
/// or `Arc<SqliteStorage>` for the durable path) feeds both halves.
fn durable_providers_from_handle<S>(
    handle: Arc<S>,
) -> scp_core::context::supervisor::DurableProviders
where
    S: scp_platform::Storage + 'static,
{
    scp_core::context::supervisor::DurableProviders::from_handle(handle)
}

/// Bounded capacity of the supervisor's `ContextEvent` broadcast channel.
///
/// Every production supervisor built here enables this channel so that local
/// context events can be consumed by external sinks — the MCP server's
/// resource notifications (`mcp_server_bundle` in `crate::mcp`). Lagging consumers drop the oldest events (logged, never panics);
/// `1024` matches the documented default shared with the `PyO3` reference
/// bridge.
const EVENT_CHANNEL_CAPACITY: usize = 1024;

/// Constructs an `Arc<Supervisor>` with the given providers (ADR-049
/// commit 12c.9g.3.6 — bridge layer no longer touches
/// `ContextManager`). [`scp_core::context::supervisor::Supervisor::with_providers_and_journal`]
/// is the single entry point that constructs the supervisor +
/// populates the lifted-provider slots.
///
/// `durable` is REQUIRED (non-Option): the runtime never defaults storage; the
/// bridge supplies it (spec §17.6 / ADR-049). It bundles the single chosen
/// `Storage` erased once into the `OpenMLS` view AND the durable saga journal
/// built over the SAME backend, derived from the bridge instance's
/// `durable_providers_ref()`. Binding them into `DurableProviders` makes the
/// same-backend invariant a type guarantee.
///
/// The event broadcast channel is always enabled (capacity
/// [`EVENT_CHANNEL_CAPACITY`]) so downstream consumers — the MCP server's
/// resource notifications — can subscribe via
/// [`Supervisor::subscribe_events`](scp_core::context::supervisor::Supervisor::subscribe_events).
/// When no consumer subscribes, emitting into the channel is a cheap no-op: the
/// retained sender has no receivers, so `send` returns `Err` and the event is
/// simply dropped without blocking context operations.
fn build_supervisor_arc(
    crypto: Arc<scp_core::crypto::mls::provider::NodeMlsFactory>,
    transport: Box<dyn ContextTransportProvider>,
    event_log: Box<dyn ContextEventLogProvider>,
    persistence: Box<dyn ContextPersistence>,
    durable: scp_core::context::supervisor::DurableProviders,
    key_resolver: scp_core::context::governance::KeyResolver,
    wrapping_custody: scp_core::context::supervisor::WrappingCustodySource,
) -> Arc<scp_core::context::supervisor::Supervisor> {
    // Enable the event broadcast channel so `subscribe_events()` yields a
    // receiver for the MCP server's resource notifications. The unused receiver
    // is dropped immediately; the retained sender keeps the channel open.
    let (event_tx, _rx) = tokio::sync::broadcast::channel(EVENT_CHANNEL_CAPACITY);
    // Share the provider's exact hardened `Clock` Arc with the supervisor so the
    // "one hardened clock per node" invariant (see the `NodeMlsFactory::clock`
    // field doc, ADR-057 §Prereq-1) holds by construction — the supervisor does
    // not fabricate a second `SystemClock`. Read before `crypto` is moved below.
    let clock = crypto.clock();
    // Wire the durable saga journal (§17.16 / ADR-049): replay loads unresolved
    // saga entries from the SAME storage backend as `mls_storage` on restart.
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
        wrapping_custody,
        scp_core::context::domain_handlers(),
    )
}

/// The supervisor's wrapping custody source for this bridge instance (spec 09
/// §9.16.1): the custody registered for the identity, through
/// [`registry_wrapping_custody_source`](scp_ffi_common::wrapping_custody::registry_wrapping_custody_source).
/// An unregistered identity gets `None`, which fails the actor build closed
/// with `WrappingKeyCustodyUnavailable`.
#[cfg(not(feature = "testing"))]
fn wrapping_custody_source(
    bi: &NapiBridgeInstance,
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
    bi: &NapiBridgeInstance,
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
const fn entry_custody(entry: &NapiIdentityEntry) -> &Arc<crate::custody::NapiKeyCustody> {
    &entry.custody
}

/// Test seam: serves unregistered identities' wrapping keys from one custody.
///
/// Every identity with no custody registered on `bi` gets its wrapping key
/// from one in-memory custody, so a fixture can create a context for a DID it
/// never registered. Idempotent; a registered identity still resolves to its
/// own custody.
#[cfg(feature = "testing")]
pub fn serve_unregistered_wrapping_keys_from_test_custody(bi: &NapiBridgeInstance) {
    bi.unregistered_identity_wrapping_custody
        .get_or_init(|| Arc::new(scp_platform::testing::InMemoryKeyCustody::new()));
}

/// Selects the governance key resolver for this bridge instance.
///
/// Wires the production VM-aware document resolver when a DID resolver is
/// configured; otherwise fails closed with the always-`None`
/// [`not_configured_key_resolver`] so vote-signature verification is never
/// silently permissive.
fn key_resolver_for(bi: &NapiBridgeInstance) -> scp_core::context::governance::KeyResolver {
    bi.core
        .did_resolver()
        .map_or_else(not_configured_key_resolver, |r| {
            document_vm_key_resolver(Arc::clone(r))
        })
}

/// Returns the supervisor's `Box<dyn ContextPersistence>`: the shared
/// provider every constructor attaches to `CoreFields::persistence`, built
/// over the same storage handle as the event log and `DurableProviders`
/// (spec §17.6), so the supervisor and the `CoreFields` mirror share one
/// backend.
///
/// `None` means no persistence was attached. Every constructor attaches one,
/// so callers treat `None` as the storage-before-supervisor fail-closed
/// condition and attach no supervisor; there is no in-process fallback
/// (§17.17 `SCP-CAPSEL-8000`).
fn persistence_box_for_init(bi: &NapiBridgeInstance) -> Option<Box<dyn ContextPersistence>> {
    bi.core
        .persistence_arc_clone()
        .map(|shared| Box::new(ArcContextPersistence::new(shared)) as Box<dyn ContextPersistence>)
}

/// Initializes the given bridge instance's per-instance `Supervisor` with
/// `LocalTransportProvider`.
///
/// Identical to [`init_supervisor`] except the transport provider is
/// `LocalTransportProvider` (silently succeeds on all send/publish calls)
/// instead of `NotConfiguredTransportProvider` (rejects everything).
///
/// **Must be called before any `context_create` / `context_import` /
/// `reserve_key_package` / `context_join_from_welcome`** — those functions
/// call `init_supervisor`, which wins the `OnceLock` race if called first.
///
/// Exposed to JS/TS via `crate::transport::configure_local_transport` so
/// that E2E tests can exercise `contextSend` and `broadcastPublish` without
/// a real relay server.
///
/// No-op if the bridge already has a `Supervisor` attached.
pub fn init_supervisor_with_local_transport(bi: &NapiBridgeInstance, local_did: &str) {
    if bi.core.has_supervisor() {
        tracing::warn!(
            requested_did = %local_did,
            "init_supervisor_with_local_transport: Supervisor already attached — ignoring"
        );
        return;
    }
    let did = local_did.to_owned();
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        did,
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let transport = Box::new(scp_core::context::LocalTransportProvider);
    let event_log = event_log_provider_from_existing_repo(bi);
    let Some(persistence) = persistence_box_for_init(bi) else {
        tracing::error!(
            "storage-before-supervisor precondition failed — no context persistence on \
             the bridge instance; refusing to attach a supervisor (fail closed, spec \
             §17.6 / §17.17)"
        );
        return;
    };
    let Some(durable) = bi.durable_providers_ref().cloned() else {
        tracing::error!(
            "init_supervisor_with_local_transport: storage-before-supervisor \
             precondition failed — no durable providers (saga journal + mls_storage) on \
             the bridge instance; refusing to attach a supervisor (fail closed, spec \
             §17.6 / §17.16)"
        );
        return;
    };
    let supervisor_arc = build_supervisor_arc(
        crypto,
        transport,
        event_log,
        persistence,
        durable,
        key_resolver_for(bi),
        wrapping_custody_source(bi),
    );

    bi.core.set_supervisor(supervisor_arc);
}

/// Initializes the given bridge instance's per-instance `Supervisor` with a
/// `RelayTransportProvider`.
///
/// Identical to [`init_supervisor`] except the transport provider is a
/// `RelayTransportProvider` wrapping a real `NativeRelayAdapter` connected to
/// the given relay URL. This allows the supervisor's send pipeline (and
/// thus `contextSend`) to publish encrypted payloads through the relay.
///
/// **Must be called before any `context_create` / `context_import` /
/// `reserve_key_package` / `context_join_from_welcome`** — those functions
/// call `init_supervisor`, which wins the `OnceLock` race if called first.
///
/// Exposed to JS/TS via `crate::transport::configure_relay_transport` so
/// that E2E tests can exercise the full send → relay → subscribe → receive
/// pipeline.
///
/// # Arguments
///
/// * `bi` — The bridge instance to attach the manager to.
/// * `local_did` — The DID of the first identity (MLS credential identity).
/// * `adapter` — A connected `NativeRelayAdapter` to wrap in
///   `RelayTransportProvider`.
///
/// No-op if the bridge already has a `Supervisor` attached.
pub fn init_supervisor_with_relay_transport(
    bi: &NapiBridgeInstance,
    local_did: &str,
    adapter: Box<dyn scp_transport::TransportAdapter>,
) {
    if bi.core.has_supervisor() {
        tracing::warn!(
            requested_did = %local_did,
            "init_supervisor_with_relay_transport: Supervisor already attached — ignoring"
        );
        return;
    }
    let did = local_did.to_owned();
    let crypto = Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
        did,
        std::sync::Arc::new(scp_clock::SystemClock),
    ));
    let transport = Box::new(scp_transport::RelayTransportProvider::new(adapter));
    let event_log = event_log_provider_from_existing_repo(bi);
    let Some(persistence) = persistence_box_for_init(bi) else {
        tracing::error!(
            "storage-before-supervisor precondition failed — no context persistence on \
             the bridge instance; refusing to attach a supervisor (fail closed, spec \
             §17.6 / §17.17)"
        );
        return;
    };
    let Some(durable) = bi.durable_providers_ref().cloned() else {
        tracing::error!(
            "init_supervisor_with_relay_transport: storage-before-supervisor \
             precondition failed — no durable providers (saga journal + mls_storage) on \
             the bridge instance; refusing to attach a supervisor (fail closed, spec \
             §17.6 / §17.16)"
        );
        return;
    };
    let supervisor_arc = build_supervisor_arc(
        crypto,
        transport,
        event_log,
        persistence,
        durable,
        key_resolver_for(bi),
        wrapping_custody_source(bi),
    );

    bi.core.set_supervisor(supervisor_arc);
}

/// Returns the given bridge instance's `ProtocolRepoVariant`.
///
/// Used by the trust aggregation bridge to construct a
/// `ProtocolRepositoryTrustBridge` backed by the configured storage (either
/// encrypted in-memory or `SQLCipher`-on-disk).
#[must_use]
pub const fn protocol_repository(bi: &NapiBridgeInstance) -> &ProtocolRepoVariant {
    &bi.protocol_repository
}

/// Constructs a persistent event log provider backed by encrypted in-memory
/// storage.
///
/// Delegates to [`scp_ffi_common::bridge_runtime::build_event_log_provider`].
/// Returns three handles to the SAME underlying store: the event log provider,
/// the underlying `ProtocolRepository` (for registration in
/// `NapiBridgeInstance`), and the raw
/// [`EventLogInMemoryStorageHandle`](scp_ffi_common::bridge_runtime::EventLogInMemoryStorageHandle)
/// — the un-swallowed in-memory storage handle the bridge wraps via
/// `SpawnBlockingStorageAdapter` into the supervisor's required `mls_storage`
/// consumer (spec §17.6 — one chosen backend, derived consumers).
//
// Retained as a thin re-export of the shared `scp-ffi-common` helper; the
// per-instance constructors call the common helper directly, so the bridge's
// local wrapper has no live caller.
#[allow(dead_code)]
pub(crate) fn build_event_log_provider() -> (
    Box<dyn ContextEventLogProvider>,
    Arc<scp_ffi_common::bridge_runtime::EventLogInMemoryRepo>,
    EventLogInMemoryStorageHandle,
) {
    scp_ffi_common::bridge_runtime::build_event_log_provider()
}

/// Builds an event log provider that reuses the bridge instance's
/// already-registered `ProtocolRepoVariant`.
///
/// Called by `init_context_manager*` after the bridge was constructed.
/// Reusing the repository is critical — a fresh repository would have a
/// different encryption key, rendering any already persisted event log
/// entries unreadable. When the bridge is SQLite-backed, this returns an
/// event log provider that writes into the same `SQLCipher` database as
/// context snapshots.
fn event_log_provider_from_existing_repo(
    bi: &NapiBridgeInstance,
) -> Box<dyn ContextEventLogProvider> {
    bi.protocol_repository.event_log_provider()
}

// `bridge_lifecycle_serial` (and its backing `BRIDGE_LIFECYCLE_SERIAL`
// `OnceLock`) were deleted in #1549 Phase 4 PR 2 commit 11. They existed
// solely to serialize the `scp_suspend_resume_roundtrip` test — which
// mutated the legacy process-wide default bridge's suspended flag —
// against every other test that touched shared bridge state. The
// roundtrip test has been rewritten to use a caller-owned `Scp::new()`
// instance (see `scp_class_suspend_resume_roundtrip` in `lib.rs`), and
// Phase 4 PR 4 (#1549) subsequently deleted the process-wide default
// bridge entirely, so no shared suspended flag exists for lifecycle
// tests to race on and the serial is no longer required. Other tests
// that previously acquired the guard now simply run without it.

/// Test variant of [`init_supervisor`] that uses
/// [`LocalTransportProvider`](scp_core::context::LocalTransportProvider)
/// instead of
/// [`NotConfiguredTransportProvider`](scp_core::context::NotConfiguredTransportProvider)
/// and a no-op crypto provider for Rust unit tests that pass `None` key
/// package bytes with `did:key:` test DIDs.
///
/// Initializes the given bridge instance's per-instance `Supervisor` with
/// test-only providers (local transport).
///
/// Must be called before the first `supervisor(bi)` call in tests.
/// First-call-wins semantics via `CoreFields::set_supervisor`.
#[cfg(test)]
pub(crate) fn init_supervisor_for_test_on(bi: &NapiBridgeInstance) {
    init_supervisor_for_test_on_with_did(bi, "did:test:napi-bridge-test");
}

/// Like [`init_supervisor_for_test_on`] but wires the MLS provider with a
/// production-valid `did:dht:z*` `local_did` instead of the `did:test:` value.
///
/// `NodeMlsFactory::validate_creator_identity` only accepts `did:test:` /
/// `did:key:` under `scp-runtime`'s `testing` feature; a `did:dht:z*` identity
/// is accepted in plain production builds. The custody-signed context-export
/// tests use it so the MLS identity has the shape a shipped build accepts.
/// Gated on `testing` with them: their contexts take a wrapping-key custody
/// from the `testing` seam, since a shipped build registers no identity
/// (ADR-062 §Decision 6).
#[cfg(all(test, feature = "testing"))]
pub(crate) fn init_production_supervisor_for_test_on(bi: &NapiBridgeInstance) {
    init_supervisor_for_test_on_with_did(bi, "did:dht:z6MkNapiBridgeProductionTest");
}

/// Shared body for the two test supervisor initializers above. Wires a
/// per-instance `Supervisor` with test-only providers (local transport),
/// using `local_did` as the MLS credential identity. First-call-wins via
/// `has_supervisor`.
///
/// The in-memory `mls_storage` backend is populated at construction (the
/// dev/test affordance, spec §17.6). Read it directly; a missing backend
/// fails closed.
#[cfg(test)]
fn init_supervisor_for_test_on_with_did(bi: &NapiBridgeInstance, local_did: &str) {
    // Test fixtures create contexts for DIDs they never register.
    #[cfg(feature = "testing")]
    serve_unregistered_wrapping_keys_from_test_custody(bi);
    init_supervisor_with_transport_for_test(
        bi,
        local_did,
        Box::new(scp_core::context::LocalTransportProvider),
    );
}

/// Test seam: attaches a `Supervisor` whose context sends go to `transport`.
///
/// `local_did` is the MLS credential identity. First call wins via
/// `has_supervisor`; a missing storage backend attaches nothing.
#[cfg(any(test, feature = "testing"))]
pub(crate) fn init_supervisor_with_transport_for_test(
    bi: &NapiBridgeInstance,
    local_did: &str,
    transport: Box<dyn ContextTransportProvider>,
) {
    if bi.core.has_supervisor() {
        return;
    }
    let event_log = event_log_provider_from_existing_repo(bi);
    let Some(durable) = bi.durable_providers_ref().cloned() else {
        tracing::error!(
            local_did,
            "init_supervisor_with_transport_for_test: storage-before-supervisor precondition failed — \
             no durable providers (saga journal + mls_storage) on the bridge instance"
        );
        return;
    };
    let Some(persistence) = persistence_box_for_init(bi) else {
        tracing::error!(
            local_did,
            "init_supervisor_with_transport_for_test: storage-before-supervisor precondition failed — \
             no context persistence on the bridge instance"
        );
        return;
    };
    let supervisor_arc = build_supervisor_arc(
        Arc::new(scp_core::crypto::mls::provider::NodeMlsFactory::new(
            local_did.to_owned(),
            std::sync::Arc::new(scp_clock::SystemClock),
        )),
        transport,
        event_log,
        persistence,
        durable,
        key_resolver_for(bi),
        wrapping_custody_source(bi),
    );

    bi.core.set_supervisor(supervisor_arc);
}

// ---------------------------------------------------------------------------
// In-memory event-log storage — previously a bridge-local `Storage`
// reimplementation. Now the durability-only
// `scp_platform::in_memory::InMemoryStorage` adapter, wrapped by
// `EncryptingAdapter` inside
// `scp-ffi-common::bridge_runtime::build_event_log_provider` (ADR-062 §0,
// #1447 / #484).
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Global identity registry — retained identity state for UCAN delegation
//
// The NAPI bridge stores key custody on the NapiIdentity JS object, but
// bridge functions like `ucan_delegate` need to look up the *delegator's*
// key, not the context creator's key. This registry provides that lookup.
// ---------------------------------------------------------------------------

/// Retained identity state for a single DID in the NAPI bridge.
///
/// Stores the `ScpIdentity` (key handles), retained custody — the
/// [`NapiKeyCustody`](crate::custody::NapiKeyCustody) enum, either the
/// `InMemory` test variant (key material) or the `Callback` production variant
/// (delegating to a caller-supplied `KeyCustodyProvider`) — and `DidDocument`
/// so that bridge functions can look up any registered identity by DID —
/// including `identity_load` and `identity_resolve` which need the document
/// without DHT access (#1144 C6).
pub(crate) struct NapiIdentityEntry {
    /// The scp-core identity handle (DID string, key handles).
    pub(crate) identity: scp_identity::dht::ScpIdentity,
    /// The key custody provider holding (or delegating to) the key material.
    ///
    /// Enum-dispatched ([`NapiKeyCustody`](crate::custody::NapiKeyCustody)) so
    /// the same registry entry can back either an in-memory test identity or a
    /// caller-provided callback custody (`identityCreateWithCustody`). The
    /// `KeyCustody` trait is not object-safe (RPITIT), so this is a concrete
    /// enum rather than `Arc<dyn KeyCustody>`.
    ///
    /// A callback custody holds the namespace slot of its custody records
    /// (SCP-345 decision D1), so the entry keeps the namespace for as long as
    /// it keeps the identity, and the slot refuses a second adapter over the
    /// same records while this one lives.
    pub(crate) custody: Arc<crate::custody::NapiKeyCustody>,
    /// The DID document at the time of creation (or last key rotation).
    pub(crate) document: scp_did::DidDocument,
    /// Identity link attestations (§3.5.1). Stored locally per identity.
    pub(crate) identity_link_attestations:
        Vec<scp_core::identity::attestation::IdentityLinkAttestation>,
    /// Cold-storage handle for the pre-rotation key associated with this
    /// identity. Returned by `dht.create()` / `dht.migrate_identity()` and
    /// must be presented to the next `migrate_identity` call to reveal the
    /// committed key (spec §9.7.4.1, ADR-003 §4b).
    ///
    /// Test-harness-only (`testing`-gated), like `pre_rotation_custody`: the
    /// handle is only produced and consumed by the in-memory pre-rotation
    /// nullifier flow, which is severed from every production dependency line.
    /// On a shipped build no identity can be created, so no entry carrying this
    /// handle is ever built (ADR-062 §Decision 6).
    #[cfg(feature = "testing")]
    pub(crate) pre_rotation_handle: scp_platform::PreRotationKeyHandle,
    /// Cold-storage custody provider for the pre-rotation key. Held alongside
    /// the operational `custody` so that migration can hand the old handle
    /// back to the same custody instance that issued it (spec §9.7.4.1 §3:
    /// storage isolation — distinct from operational `KeyCustody`).
    ///
    /// Test-harness-only (`testing`-gated). The only `PreRotationCustody`
    /// implementation is the in-memory nullifier `InMemoryPreRotationCustody`,
    /// which is severed from every production dependency line (ADR-062 §Decision
    /// 6). On a shipped (no-`testing`) build no identity can be created — every
    /// production create path fails closed with `codes::IDENT_1100` before any
    /// `NapiIdentityEntry` is built — so this field, and the type it names,
    /// exist only under `testing`.
    #[cfg(feature = "testing")]
    pub(crate) pre_rotation_custody: Arc<scp_platform::testing::InMemoryPreRotationCustody>,
}

/// Returns a reference to the given bridge instance's identity registry.
///
/// The registry is a typed `Arc<DashMap<String, NapiIdentityEntry>>` field
/// on [`NapiBridgeInstance`].
pub(crate) fn identity_registry(bi: &NapiBridgeInstance) -> &DashMap<String, NapiIdentityEntry> {
    bi.identity_registry.as_ref()
}

/// Returns `true` iff `did` is an identity hosted by this bridge instance.
///
/// The per-instance identity registry is populated only by the identity
/// creation paths on THIS instance, so membership here is the co-resident
/// bridge's notion of a "channel-authenticated principal". Used by the §6.2.4
/// cross-context saga export's caller-principal binding (ADR-049 §3a) to reject
/// an envelope-asserted caller that this instance does not host. Mirrors the
/// `PyO3` reference `identity_registry_contains`.
pub(crate) fn identity_registry_contains(bi: &NapiBridgeInstance, did: &str) -> bool {
    identity_registry(bi).contains_key(did)
}

/// Registers an identity in the bridge instance's identity registry.
///
/// Called by `identity_create` and `identity_create_with_custody` after
/// successfully creating an identity, and by the key-rotation and migration
/// paths (`rotate_key`, `migrate`) which re-register under the same or new DID. Bridge functions
/// (`ucan_delegate`) look up the retained custody — the
/// [`NapiKeyCustody`](crate::custody::NapiKeyCustody) enum (in-memory test
/// variant or callback production variant) — and `KeyHandle`s via
/// [`with_identity`].
///
/// Overwrites any existing entry for the same DID (idempotent — supports
/// key rotation where the same DID gets new key material).
///
/// On a shipped build every create path fails closed before an entry is
/// built (ADR-062 §Decision 6); `identityLoadWithCustody` registers the
/// identity it loads on both builds.
pub(crate) fn register_identity(bi: &NapiBridgeInstance, did: &str, entry: NapiIdentityEntry) {
    identity_registry(bi).insert(did.to_owned(), entry);
}

/// Removes an identity from the bridge instance's identity registry.
///
/// Called when an identity is migrated to a new DID or during cleanup.
/// The registry's entry (its custody `Arc` and retained state) is dropped.
/// The supervisor's loaded wrapping key for the DID still holds the same
/// custody `Arc` and is released only at supervisor shutdown, so removal
/// destroys no key material in custody.
///
/// Idempotent: no-op if the DID is not present.
pub(crate) fn remove_identity(bi: &NapiBridgeInstance, did: &str) {
    identity_registry(bi).remove(did);
}

/// Removes an identity from the bridge instance's identity registry if present.
///
/// Returns `true` if the identity was found and removed, `false` if the
/// DID was not in the registry.
///
/// Provided as a cleanup mechanism for long-running processes alongside
/// [`remove_identity`] which is unconditional.
///
/// Custody-agnostic registry teardown (only touches the identity registry, no
/// custody backend) — available in production, mirroring the `PyO3` bridge.
#[must_use]
pub(crate) fn remove_identity_if_present(bi: &NapiBridgeInstance, did: &str) -> bool {
    identity_registry(bi).remove(did).is_some()
}

/// Builds the `#active` custody signer of the locally-custodied identity
/// `did`. The private key stays in custody (ADR-049 Decision 7a); every
/// operation that signs as an identity's `#active` key builds its signer here.
///
/// # Errors
///
/// The [`with_identity`] error (`SCP-IDENT-1001`) when `did` is not a
/// locally-custodied identity, and the custody's own code when the signer
/// cannot be built (a destroyed key is `SCP-CRYPTO-4006`).
pub(crate) async fn identity_active_signer(
    bi: &NapiBridgeInstance,
    did: &str,
) -> napi::Result<scp_core::context::actor::CommandSigner> {
    let (custody, active_handle) = with_identity(bi, did, |entry| {
        Ok((entry.custody.clone(), entry.identity.active_signing_key))
    })
    .map_err(napi::Error::from)?;
    scp_ffi_common::signer::identity_command_signer(custody, active_handle)
        .await
        .map_err(|e| napi::Error::from(ScpNapiError::from(e)))
}

/// Executes a closure with a reference to an identity's retained state on
/// the given bridge instance.
///
/// Looks up the identity by DID in the bridge's registry and calls `f` with
/// a reference to the [`NapiIdentityEntry`].
///
/// # Errors
///
/// Returns `ScpNapiError::Identity` (SCP-IDENT-1001) if the DID is not found
/// (the identity was not created via `identity_create` on this bridge).
/// Aligned with the `PyO3` canonical bridge for cross-bridge parity.
pub(crate) fn with_identity<T, F>(
    bi: &NapiBridgeInstance,
    did: &str,
    f: F,
) -> Result<T, ScpNapiError>
where
    F: FnOnce(&NapiIdentityEntry) -> Result<T, ScpNapiError>,
{
    let entry = identity_registry(bi)
        .get(did)
        .ok_or_else(|| ScpNapiError::Identity {
            message: format!(
                "identity '{did}' is not registered on this bridge instance — \
                 create it via identityCreate / identityCreateWithCustody"
            ),
            code: codes::IDENT_1001.to_owned(),
        })?;

    f(entry.value())
}

/// Executes a closure with mutable access to an identity's retained state on
/// the given bridge instance.
///
/// Uses `DashMap::get_mut` for fine-grained per-key write locking.
///
/// # Errors
///
/// Returns `ScpNapiError::Identity` (SCP-IDENT-1001) if the DID is not found.
/// Aligned with the `PyO3` canonical bridge for cross-bridge parity.
pub(crate) fn with_identity_mut<T, F>(
    bi: &NapiBridgeInstance,
    did: &str,
    f: F,
) -> Result<T, ScpNapiError>
where
    F: FnOnce(&mut NapiIdentityEntry) -> Result<T, ScpNapiError>,
{
    let mut entry = identity_registry(bi)
        .get_mut(did)
        .ok_or_else(|| ScpNapiError::Identity {
            message: format!(
                "identity '{did}' is not registered on this bridge instance — \
                 create it via identityCreate / identityCreateWithCustody"
            ),
            code: codes::IDENT_1001.to_owned(),
        })?;

    f(entry.value_mut())
}

// ---------------------------------------------------------------------------
// Per-context UCAN state — retained for the UCAN validation pipeline
//
// The ContextManager does not own UCAN revocation lists or nonce trackers.
// Those are validation-layer concerns that live in the bridge. We keep a
// lightweight registry for them, keyed by context ID.
// ---------------------------------------------------------------------------

/// Per-context UCAN validation state (NAPI bridge).
///
/// Wraps [`scp_ffi_common::bridge_runtime::UcanContextStateCore`] with
/// NAPI-specific fields for outlet management.
pub struct UcanContextState {
    /// Core UCAN validation state shared with `UniFFI` bridge.
    pub core: scp_ffi_common::bridge_runtime::UcanContextStateCore,
    /// Outlet registry for this context (cross-context + session support).
    pub outlet_registry: OutletRegistry,
    /// Registered outlet handlers keyed by outlet ID.
    ///
    /// When an outlet is invoked, the handler is looked up here and called with
    /// the validated JSON input. If no handler is registered, the invocation
    /// falls back to echoing the validated input (echo mode).
    pub outlet_handlers: HashMap<String, OutletHandler>,
    /// Session store for stateful outlet sessions (spec section 6.2.1).
    pub session_store: SessionStore,
}

/// Returns a reference to the given bridge instance's UCAN state registry.
///
/// The registry is a typed `Arc<DashMap<String, UcanContextState>>` field
/// on [`NapiBridgeInstance`].
pub(crate) fn ucan_registry(bi: &NapiBridgeInstance) -> &DashMap<String, UcanContextState> {
    bi.ucan_registry.as_ref()
}

/// Builds a fresh [`UcanContextState`] for a context after rejecting a caller
/// ceiling entry that violates the §5.3.1.1 grammar.
///
/// Shared by [`ensure_registered`] (lazy, idempotent — the UCAN-op path) and
/// [`register_ffi_state`] (eager, fail-closed — the Welcome-join path) so the
/// two cannot drift in how they construct per-context FFI state.
///
/// `user_ceiling` reaches this function for that grammar check alone. The state
/// this function builds stores no role state, no ceiling, and no creator DID.
///
/// The revocation list and nonce tracker are rebuilt from this instance's
/// durable store before the state is returned (see
/// [`load_ucan_state_blocking`]), so a token revoked before the process
/// restarted is already revoked in the state this function hands back. Both
/// registration paths run through here, which is why hydration lives here
/// rather than at each caller.
///
/// # Errors
///
/// Returns `ScpNapiError::Validation` if a ceiling entry violates the §5.3.1.1
/// grammar, and `ScpNapiError::Context` if the durable UCAN state cannot be
/// read — the bridge fails closed rather than answering validations from an
/// empty revocation list.
fn build_ucan_context_state(
    bi: &NapiBridgeInstance,
    context_id: &str,
    user_ceiling: &[String],
) -> Result<UcanContextState, ScpNapiError> {
    // Ceiling-entry grammar enforcement (spec §5.3.1.1) on each user entry.
    // Validate the PARSED enum (`Capability::new(entry).validate_as_ceiling_entry()`)
    // — NOT the raw string — so the validation checks EXACTLY the capability that
    // gets enforced. `Capability::new` strips a `custom:` prefix: the raw
    // string `"custom:payments"` has one colon (would pass a raw-string check)
    // but parses to `Custom("payments")`, whose enforced form
    // (`ucan_capability_name` → `payments:payments`) corresponds to a no-colon
    // custom that `validate_as_ceiling_entry` REJECTS. Routing through the
    // parsed enum keeps the raw-string validation and the enforced parse in
    // agreement on one canonical form (BLACK-003), and still rejects a
    // no-colon `payments` that would otherwise be widened to `payments:*`.
    for entry in user_ceiling {
        // Fail-closed: a malformed capability string (deleted legacy
        // outlet-invoke / pre-rename outlet-invoke stems, invalid §5.4.2.1
        // outlet suffix) parses to `None` and is rejected at the FFI
        // boundary rather than silently dropped.
        let cap = scp_core::context::roles::Capability::new(entry).ok_or_else(|| {
            ScpNapiError::Validation {
                message: format!(
                    "invalid capability {entry:?} in ceiling (fails §5.4.2.1 parser) (use \"outlet:call:*\" for actions, \"outlet:query:*\" for reads)"
                ),
                code: codes::VALID_7000.to_owned(),
            }
        })?;
        cap.validate_as_ceiling_entry()
            .map_err(|e| ScpNapiError::Validation {
                message: e.to_string(),
                code: codes::VALID_7000.to_owned(),
            })?;
    }

    Ok(UcanContextState {
        core: load_ucan_state_blocking(bi, context_id)?,
        outlet_registry: OutletRegistry::new(),
        outlet_handlers: HashMap::new(),
        session_store: SessionStore::new(),
    })
}

/// Builds a context's [`UcanContextStateCore`] from this instance's durable
/// revocation and nonce records.
///
/// `build_ucan_context_state` is synchronous and both of its callers are
/// synchronous, while `Storage` is async, so this bridges the two through
/// [`scp_ffi_common::ucan_durable_state::block_on_storage`].
///
/// [`UcanContextStateCore`]: scp_ffi_common::bridge_runtime::UcanContextStateCore
///
/// # Errors
///
/// Returns `ScpNapiError::Context` if the durable record cannot be read or
/// decoded, or if the call arrives from inside a current-thread tokio runtime
/// where the sync-to-async bridge cannot run. Either way the bridge fails
/// closed: an unreadable revocation record must not present as "nothing was
/// revoked".
fn load_ucan_state_blocking(
    bi: &NapiBridgeInstance,
    context_id: &str,
) -> Result<scp_ffi_common::bridge_runtime::UcanContextStateCore, ScpNapiError> {
    let to_error = durable_state_error("rebuild durable UCAN state", context_id);
    scp_ffi_common::ucan_durable_state::block_on_storage(
        Some(crate::runtime()),
        protocol_repository(bi).load_ucan_state(context_id),
    )
    .map_err(to_error)?
    .map_err(to_error)
}

/// Builds the `SCP-CTX-2023` error a durable UCAN state read or write reports.
fn durable_state_error<'a>(
    action: &'static str,
    context_id: &'a str,
) -> impl Fn(scp_ffi_common::ucan_durable_state::UcanDurableStateError) -> ScpNapiError + Copy + 'a
{
    move |e| ScpNapiError::Context {
        message: format!("failed to {action} for '{context_id}': {e}"),
        code: codes::CTX_2023.to_owned(),
    }
}

/// Writes the nonce a validation run recorded to this instance's durable
/// store, through
/// [`scp_ffi_common::ucan_durable_state::persist_recorded_nonce`].
///
/// Called after every UCAN-validation pipeline run that can record a nonce,
/// because that pipeline is the only writer of nonce state. A nonce accepted
/// now is therefore still refused after the bridge instance is rebuilt.
/// `recorded` is what the run's nonce adapter reported; when it is `None` the
/// run recorded nothing and this writes nothing. Otherwise it writes that one
/// nonce's key, and deletes expired nonce keys when the record pruned the
/// tracker. The write runs while this call holds the context's registry entry,
/// so it reads the tracker entry the run just recorded.
///
/// # Errors
///
/// Returns `ScpNapiError::Context` if the context holds no UCAN state on this
/// instance or the write fails. The caller propagates the failure rather than
/// reporting a validation whose replay record did not become durable.
pub(crate) fn persist_ucan_nonces_blocking(
    bi: &NapiBridgeInstance,
    context_id: &str,
    recorded: Option<scp_ffi_common::NonceRecorded>,
) -> Result<(), ScpNapiError> {
    let Some(recorded) = recorded else {
        return Ok(());
    };
    let to_error = durable_state_error("persist UCAN nonce state", context_id);
    with_context(bi, context_id, |rt| {
        scp_ffi_common::ucan_durable_state::block_on_storage(
            Some(crate::runtime()),
            protocol_repository(bi).persist_ucan_recorded_nonce(
                context_id,
                &rt.core.nonce_tracker,
                recorded,
            ),
        )
        .map_err(to_error)?
        .map_err(to_error)
    })
}

/// Eagerly registers per-context FFI (UCAN validation) state for a
/// Welcome-join, failing CLOSED on a pre-existing entry.
///
/// The join-side analog of the `PyO3` reference bridge's `register_ffi_state`:
/// [`crate::context::context_join_from_welcome_on`] calls this as a REVERSIBLE
/// precheck BEFORE the irreversible `Supervisor::spawn_actor_from_welcome`.
/// Unlike [`ensure_registered`] (idempotent `or_insert` for the lazy UCAN-op
/// path), an already-registered context is a HARD error here: the collision
/// fails the join at this precheck — BEFORE the single-use `KeyPackage` is
/// consumed — and leaves the pre-existing entry untouched (the bridge must
/// never roll back state it did not create).
///
/// The registered state holds no role state, membership, capability ceiling,
/// or creator DID.
///
/// `user_ceiling` is validated against the ceiling-entry grammar (spec
/// §5.3.1.1) by [`build_ucan_context_state`] and then discarded; no ceiling is
/// stored. The Welcome-join path passes an empty slice, because the ceiling
/// the creator signed reaches the actor through `spawn_actor_from_welcome`.
///
/// # Errors
///
/// Returns `ScpNapiError::Context` if the context's FFI state is already
/// registered, plus the errors of [`build_ucan_context_state`].
pub fn register_ffi_state(
    bi: &NapiBridgeInstance,
    context_id: &str,
    user_ceiling: &[String],
) -> Result<(), ScpNapiError> {
    use dashmap::mapref::entry::Entry;

    let already_registered = || ScpNapiError::Context {
        message: format!("context '{context_id}' FFI state is already registered"),
        code: codes::CTX_2023.to_owned(),
    };
    if ucan_registry(bi).contains_key(context_id) {
        return Err(already_registered());
    }
    // Build (and hydrate from durable storage) BEFORE taking the shard's
    // `Entry` write guard, so the storage read never stalls every other key in
    // that shard. The `Occupied`/`Vacant` decision below stays atomic; a
    // collision discards this state.
    let state = build_ucan_context_state(bi, context_id, user_ceiling)?;
    match ucan_registry(bi).entry(context_id.to_owned()) {
        Entry::Occupied(_) => Err(already_registered()),
        Entry::Vacant(vacant) => {
            // This insert leaves the release mark in place.
            vacant.insert(state);
            Ok(())
        }
    }
}

/// Ensures UCAN validation state is registered for a context on the given
/// bridge instance.
///
/// If the context is already registered, this is a no-op. Otherwise, creates
/// UCAN state from the `NapiContextHandle` metadata via
/// [`build_ucan_context_state`], unless [`release_context`] released the id.
///
/// The released-id check and the insert run under the registry entry's shard
/// lock, so a mark that lands before this call takes the lock refuses the
/// rebuild, and a mark that lands after it finds the entry this call built.
///
/// # Errors
///
/// Returns `ScpNapiError::Context` (`SCP-CTX-2023`) when a release marked the
/// context's id on this bridge instance and the registry holds no state for
/// it, and the errors of
/// [`build_ucan_context_state`].
pub fn ensure_registered(
    bi: &NapiBridgeInstance,
    handle: &NapiContextHandle,
) -> Result<(), ScpNapiError> {
    ensure_registered_id(bi, &handle.context_id(), &handle.ceiling())
}

/// Ensures UCAN validation state is registered for `context_id` on the given
/// bridge instance.
///
/// It checks each entry of `ceiling` against the ceiling-entry grammar when it
/// builds the state; [`ensure_registered`] names the id and the ceiling by a
/// handle.
///
/// A caller that holds no handle for the context (the target of a
/// cross-context invocation) passes the ceiling of the role state the
/// context's supervisor actor returned, so the state is built from the
/// actor's ceiling, never a bridge copy.
///
/// # Errors
///
/// The errors of [`ensure_registered`].
pub fn ensure_registered_id(
    bi: &NapiBridgeInstance,
    context_id: &str,
    ceiling: &[String],
) -> Result<(), ScpNapiError> {
    use dashmap::mapref::entry::Entry;

    let context_id = context_id.to_owned();
    let released = || ScpNapiError::Context {
        // The refusal withholds the lifecycle state: this call authorizes no
        // one, so its answer must not say whether the context closed.
        message: format!(
            "cannot use context: {}",
            scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
        ),
        code: codes::CTX_2023.to_owned(),
    };
    if ucan_registry(bi).contains_key(&context_id) {
        return Ok(());
    }
    if lock_release_marks(bi).contains_key(&context_id) {
        return Err(released());
    }
    // Build (and hydrate from durable storage) BEFORE taking the shard's
    // `Entry` write guard, so the storage read never stalls every other key in
    // that shard. The released-id check and the insert below still run under
    // that guard; a concurrent registration that wins the race keeps its own
    // state and this one is discarded.
    let state = build_ucan_context_state(bi, &context_id, ceiling)?;
    if let Entry::Vacant(vacant) = ucan_registry(bi).entry(context_id) {
        if lock_release_marks(bi).contains_key(vacant.key()) {
            return Err(released());
        }
        vacant.insert(state);
    }
    Ok(())
}

/// One release mark: the number of closes that set it and have not yet
/// settled, and the generation it took when it was created.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReleaseMark {
    pub(crate) in_flight: usize,
    pub(crate) generation: u64,
}

/// One close's claim on a release mark: the context id and the mark
/// generation the close set or joined.
#[derive(Debug)]
pub(crate) struct ReleaseTicket {
    context_id: String,
    generation: u64,
}

/// Locks `bi`'s release marks.
pub(crate) fn lock_release_marks(
    bi: &NapiBridgeInstance,
) -> std::sync::MutexGuard<'_, HashMap<String, ReleaseMark>> {
    bi.released_contexts
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sets the release mark on `context_id`, adds `in_flight` to its count of
/// unsettled closes, and returns the mark's generation. A mark created by this
/// call takes a generation no earlier mark of this instance took; a mark that
/// already stands keeps its generation.
fn set_release_mark(
    marks: &mut HashMap<String, ReleaseMark>,
    next_generation: &std::sync::atomic::AtomicU64,
    context_id: &str,
    in_flight: usize,
) -> u64 {
    let mark = marks
        .entry(context_id.to_owned())
        .or_insert_with(|| ReleaseMark {
            in_flight: 0,
            generation: next_generation.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        });
    mark.in_flight = mark.in_flight.saturating_add(in_flight);
    mark.generation
}

/// Returns the mark on `ticket`'s context id when it stands under `ticket`'s
/// generation.
fn ticketed_mark<'m>(
    marks: &'m mut HashMap<String, ReleaseMark>,
    ticket: &ReleaseTicket,
) -> Option<&'m mut ReleaseMark> {
    marks
        .get_mut(&ticket.context_id)
        .filter(|mark| mark.generation == ticket.generation)
}

/// Removes the UCAN state `entry` holds, if any, and releases the registry
/// shard lock `entry` holds.
fn remove_registry_entry(entry: dashmap::mapref::entry::Entry<'_, String, UcanContextState>) {
    if let dashmap::mapref::entry::Entry::Occupied(occupied) = entry {
        occupied.remove();
    }
}

/// Releases a closed context's [`UcanContextState`] and marks the id so
/// [`ensure_registered`] does not rebuild it.
///
/// The mark, both removals, and the handle-count check run while this call
/// holds the registry entry for `context_id` and then the release-mark lock,
/// the order [`ensure_registered`] takes them in. When no live
/// [`NapiContextHandle`] for the id remains, this call drops the mark again.
pub fn release_context(bi: &NapiBridgeInstance, context_id: &str) {
    let entry = ucan_registry(bi).entry(context_id.to_owned());
    let mut marks = lock_release_marks(bi);
    set_release_mark(&mut marks, &bi.next_release_generation, context_id, 0);
    bi.core.remove_known_context(context_id);
    remove_registry_entry(entry);
    prune_marked(bi, &mut marks, context_id);
    drop(marks);
}

/// Marks `context_id` released with one unsettled close, and returns the
/// ticket that names the mark generation this close set or joined.
pub(crate) fn mark_released(bi: &NapiBridgeInstance, context_id: &str) -> ReleaseTicket {
    let generation = set_release_mark(
        &mut lock_release_marks(bi),
        &bi.next_release_generation,
        context_id,
        1,
    );
    ReleaseTicket {
        context_id: context_id.to_owned(),
        generation,
    }
}

/// Removes `ticket`'s context id's [`UcanContextState`] and known-context
/// entry and runs `teardown`, only while the release mark stands under
/// `ticket`'s generation, and returns whether it stood. When it stood, settles
/// `ticket`'s close on it.
///
/// The mark check, both removals, and `teardown` run while this call holds the
/// release-mark lock, which [`readmit_context`] also takes, so a readmit that
/// clears the mark first leaves the readmitted context's state in place and
/// `teardown` unrun, and a readmit that comes second waits for `teardown` to
/// finish. No registry guard is held while `teardown` runs.
pub(crate) fn remove_context_while_released(
    bi: &NapiBridgeInstance,
    ticket: ReleaseTicket,
    teardown: impl FnOnce(),
) -> bool {
    let entry = ucan_registry(bi).entry(ticket.context_id.clone());
    let mut marks = lock_release_marks(bi);
    let Some(mark) = ticketed_mark(&mut marks, &ticket) else {
        return false;
    };
    mark.in_flight = mark.in_flight.saturating_sub(1);
    bi.core.remove_known_context(&ticket.context_id);
    remove_registry_entry(entry);
    teardown();
    drop(marks);
    true
}

/// Clears the release mark on `context_id`.
///
/// It clears the mark while holding the release-mark lock.
pub fn readmit_context(bi: &NapiBridgeInstance, context_id: &str) {
    lock_release_marks(bi).remove(context_id);
}

/// Settles `ticket`'s close and clears its context id's release mark when no
/// unsettled close remains on it, if the mark stands under `ticket`'s
/// generation.
fn readmit_ticketed(bi: &NapiBridgeInstance, ticket: &ReleaseTicket) {
    let mut marks = lock_release_marks(bi);
    if let Some(mark) = ticketed_mark(&mut marks, ticket) {
        mark.in_flight = mark.in_flight.saturating_sub(1);
        if mark.in_flight == 0 {
            marks.remove(&ticket.context_id);
        }
    }
}

/// Marks `context_id` released, re-reads the supervisor, and removes the
/// context's bridge state and runs `teardown` only when the re-read does not
/// report `Active`.
///
/// A close decides from a lifecycle read taken before it releases, so the id
/// can return to `Active`, and be readmitted, in between. When the re-read,
/// taken after the mark went in, reports `Active`, this removes nothing, runs
/// nothing, returns `false`, and settles this call's close, clearing the mark
/// once no unsettled close remains on it, so the readmitted context keeps its
/// revocation list, nonce tracker, outlets, and sessions. On any other
/// answer, a failed read included, it runs [`remove_context_while_released`]
/// with `teardown` and returns its result: `true` when the mark stood under
/// the generation this call set or joined, so the state was removed and
/// `teardown` ran, and `false` otherwise.
pub async fn release_context_unless_readmitted(
    bi: &NapiBridgeInstance,
    context_id: &str,
    teardown: impl FnOnce(),
) -> bool {
    let ticket = mark_released(bi, context_id);
    if matches!(
        read_live_context_state(bi, context_id).await,
        Ok(Some(scp_core::context::ContextState::Active))
    ) {
        readmit_ticketed(bi, &ticket);
        return false;
    }
    if !remove_context_while_released(bi, ticket, teardown) {
        return false;
    }
    prune_release_mark(bi, context_id);
    true
}

/// Counts one more live [`NapiContextHandle`] for `context_id` on this
/// instance.
///
/// [`untrack_context_handle`] undoes one call.
pub(crate) fn track_context_handle(bi: &NapiBridgeInstance, context_id: &str) {
    *bi.context_handles.entry(context_id.to_owned()).or_insert(0) += 1;
}

/// Counts one fewer live [`NapiContextHandle`] for `context_id`, and drops the
/// id's release mark when the count reaches zero and no close on the id is
/// unsettled.
///
/// Dropping it keeps `released_contexts` from holding a mark for every closed
/// context whose handles are gone. A count this instance does not hold (after a
/// shutdown cleared the counts) changes nothing.
pub(crate) fn untrack_context_handle(bi: &NapiBridgeInstance, context_id: &str) {
    use dashmap::mapref::entry::Entry;

    let last = match bi.context_handles.entry(context_id.to_owned()) {
        Entry::Occupied(mut occupied) => {
            let remaining = occupied.get().saturating_sub(1);
            if remaining == 0 {
                occupied.remove();
                true
            } else {
                *occupied.get_mut() = remaining;
                false
            }
        }
        Entry::Vacant(_) => false,
    };
    if last {
        prune_release_mark(bi, context_id);
    }
}

/// Returns whether `context_id` holds a release mark on `bi`.
#[cfg(test)]
pub(crate) fn has_release_mark(bi: &NapiBridgeInstance, context_id: &str) -> bool {
    lock_release_marks(bi).contains_key(context_id)
}

/// Drops `context_id`'s release mark when no live [`NapiContextHandle`] for
/// the id remains and no close on it is unsettled.
///
/// The handle-count check and the removal run under the registry entry's
/// shard lock and then the release-mark lock, the order [`ensure_registered`]
/// takes them in while it reads the mark.
fn prune_release_mark(bi: &NapiBridgeInstance, context_id: &str) {
    let _shard = ucan_registry(bi).entry(context_id.to_owned());
    prune_marked(bi, &mut lock_release_marks(bi), context_id);
}

/// The body of [`prune_release_mark`], for a caller that already holds the
/// release-mark lock.
fn prune_marked(
    bi: &NapiBridgeInstance,
    marks: &mut HashMap<String, ReleaseMark>,
    context_id: &str,
) {
    if bi.context_handles.contains_key(context_id)
        || marks.get(context_id).is_some_and(|mark| mark.in_flight > 0)
    {
        return;
    }
    marks.remove(context_id);
}

/// Executes a closure with mutable access to a context's UCAN state on the
/// given bridge instance.
///
/// # Errors
///
/// Returns `ScpNapiError::Context` if the context is not found in the registry.
pub fn with_context<T, F>(
    bi: &NapiBridgeInstance,
    context_id: &str,
    f: F,
) -> Result<T, ScpNapiError>
where
    F: FnOnce(&mut UcanContextState) -> Result<T, ScpNapiError>,
{
    let map = ucan_registry(bi);

    let mut entry = map
        .get_mut(context_id)
        .ok_or_else(|| ScpNapiError::Context {
            message: format!(
                "context '{context_id}' not found in UCAN state registry \
             -- call a UCAN or event log function with the context handle first"
            ),
            code: codes::CTX_2023.to_owned(),
        })?;

    f(entry.value_mut())
}

/// Removes UCAN state for a context on the given bridge instance.
///
/// Idempotent.
pub fn remove_context(bi: &NapiBridgeInstance, context_id: &str) {
    ucan_registry(bi).remove(context_id);
    // Clean up known-context discovery entry on the same instance.
    bi.core.remove_known_context(context_id);
}

/// Reads a context's lifecycle state from that context's supervisor actor.
///
/// A context with no registered actor reads as `None` instead of as an error,
/// unless the supervisor holds a poison flag or a recovery in progress for it:
/// an absent actor the crash watchdog poisoned reads as `Some(Poisoned)`,
/// because the supervisor keeps that flag outside the actor (ADR-049 §10), and
/// an absent actor the supervisor is still recovering reads as an error (see
/// `# Errors`). A crash-window record that is neither poisoned, respawning, nor
/// marked failed does not change the answer: that context reads as `None`.
///
/// [`require_active_context`] is the gate form: it turns `None` into an error so
/// a gate never admits an operation on an absent answer.
///
/// An actor the supervisor still holds but this call got no answer from — a
/// mailbox send that failed or timed out (a saturated mailbox, or a closed one
/// because the actor task has terminated and the watchdog has not yet
/// despawned it), a reply channel the actor dropped, or a reply that missed
/// the reply timeout — reads as an error, never as `Ok(None)`.
/// `Supervisor::read_context_state` folds that outcome into `None`; this
/// function calls `Supervisor::read_context_state_checked`, which
/// keeps the two outcomes apart.
///
/// # Errors
///
/// Returns [`ScpNapiError::Context`] with:
///
/// - `SCP-CTX-2000` when this instance holds no supervisor, or when the bridge
///   is suspended (the supervisor stays attached; call `resume()` and retry);
/// - `SCP-CTX-2130` when an actor serves `context_id` but the mailbox send
///   failed or timed out, or the actor dropped its reply to the state read or
///   missed the reply timeout;
/// - `SCP-CTX-2135` when no actor is registered for `context_id` because the
///   crash watchdog despawned it and has not finished the respawn, because an
///   operator's `clear_poison` cleared its poison flag and has not yet
///   respawned it, because an import despawned it and has not yet registered
///   the imported actor, or because its last respawn failed and the context is
///   not yet poisoned (ADR-049 §10).
///
/// It also returns whatever error the actor's `ReadContextState` handler
/// returned, translated by `From<ContextError>`. The state read reports a
/// context the supervisor neither serves nor is recovering as `Ok(None)`, so
/// a caller distinguishes "no actor serves this context" from "this bridge
/// could not get an answer".
pub async fn read_live_context_state(
    bi: &NapiBridgeInstance,
    context_id: &str,
) -> Result<Option<scp_core::context::ContextState>, ScpNapiError> {
    let sup = Arc::clone(typed_supervisor(bi)?);
    sup.read_context_state_checked(context_id)
        .await
        .map_err(ScpNapiError::from)
}

/// Refuses `verb` unless `context_id`'s supervisor actor reports `Active`.
///
/// The lifecycle gate reads the supervisor actor, never the `state` string
/// [`NapiContextHandle`](crate::context::NapiContextHandle) caches. That string
/// records only the transitions THIS bridge observed, so a TTL expiry the
/// supervisor applied on its own timer, a close another member initiated, a
/// migration that tombstoned the context, and an actor the watchdog poisoned
/// all leave it reading `"active"`. A gate reading that string admits an
/// operation into a context the supervisor stopped serving.
///
/// Fails closed: a context no actor serves refuses the operation. `mk_err`
/// wraps the refusal message in the error variant and the error code the
/// calling operation reports, so a lifecycle refusal keeps whichever
/// [`ScpNapiError`] variant that operation already returned. A poisoned
/// context is the exception: it refuses with `ContextPoisoned`
/// (`SCP-CTX-2134`), the code ADR-049 §10 names as the consumer's signal to
/// start operator recovery.
///
/// # Errors
///
/// Returns [`ScpNapiError::Context`] with `SCP-CTX-2134` when the supervisor
/// reports `Poisoned`; whatever `mk_err` builds when it reports any other state
/// than `Active` and when no actor serves `context_id`; and the supervisor's
/// own error (`SCP-CTX-2130` busy, `SCP-CTX-2135` crashed or mid-respawn) when
/// the supervisor query itself fails, or `SCP-CTX-2000` when this bridge has no
/// supervisor or is suspended (call `resume()` and retry).
pub async fn require_active_context<F>(
    bi: &NapiBridgeInstance,
    context_id: &str,
    verb: &str,
    mk_err: F,
) -> Result<(), ScpNapiError>
where
    F: FnOnce(String) -> ScpNapiError,
{
    match read_live_context_state(bi, context_id).await? {
        Some(scp_core::context::ContextState::Active) => Ok(()),
        // ADR-049 §10: a caller detects a poisoned context by the
        // `SCP-CTX-2134` code on its next per-context operation, not by
        // polling `state()`, so the gate surfaces `ContextPoisoned` rather
        // than the operation's own non-active code.
        Some(scp_core::context::ContextState::Poisoned) => Err(ScpNapiError::from(
            scp_core::context::ContextError::ContextPoisoned(context_id.to_owned()),
        )),
        Some(other) => Err(mk_err(format!(
            "cannot {verb} in '{}' state -- context must be active",
            context_state_str(&other)
        ))),
        None => Err(mk_err(format!(
            "context '{context_id}' has no live supervisor state -- refusing to run a \
             lifecycle-gated operation against a context no actor serves"
        ))),
    }
}

/// Refuses `verb` unless `context_id`'s supervisor actor reports `Active`, and
/// withholds the lifecycle state from the refusal.
///
/// The outlet PRD's SCP-OUT-031 PR-2a note records the rule this form keeps: the raw lifecycle state never reaches an
/// FFI caller before authorization. The refusal therefore reads the same for
/// every non-`Active` state, for a context no actor serves, and for a state
/// read that failed: a closing or closed context, a context mid-respawn or
/// past a failed respawn (`ActorCrashed`), a poisoned context, and an actor
/// that did not answer (`ActorBusy`) refuse with the same text and the
/// caller's code, and the text never names the context.
///
/// `mk_err` wraps the refusal message in the error variant and the error code
/// the calling entry point reports.
///
/// # Errors
///
/// Returns whatever `mk_err` builds when the supervisor reports any state other
/// than `Active`, when no actor serves `context_id`, and when the state read
/// fails. Returns [`ScpNapiError::Context`] with `SCP-CTX-2000` when this
/// bridge has no supervisor or is suspended (call `resume()` and retry); that
/// refusal describes this bridge's own state, not the context, so it passes
/// through unchanged.
pub async fn require_active_context_before_authz<F>(
    bi: &NapiBridgeInstance,
    context_id: &str,
    verb: &str,
    mk_err: F,
) -> Result<(), ScpNapiError>
where
    F: FnOnce(String) -> ScpNapiError,
{
    let sup = Arc::clone(typed_supervisor(bi)?);
    let state = sup
        .read_context_state_checked(context_id)
        .await
        .map_err(ScpNapiError::from);
    if let Err(ref e) = state {
        tracing::debug!(
            context_id,
            error = %e,
            "pre-authorization lifecycle read failed; withholding the cause from the caller"
        );
    }
    match state {
        Ok(Some(scp_core::context::ContextState::Active)) => Ok(()),
        Ok(Some(_) | None) | Err(_) => Err(mk_err(withheld_refusal(verb))),
    }
}

/// Reads `context_id`'s role state for an authorization decision after its
/// supervisor actor reports `Active`, and withholds the lifecycle state from
/// the refusal.
///
/// The function resolves the bridge's supervisor once and hands it to
/// `active_role_state_on`, which runs both reads and takes no
/// `&NapiBridgeInstance`, so neither read can resolve the supervisor again. The
/// two reads are two mailbox round trips, and a close, a crash, or a saturated
/// mailbox can land between them. The outlet PRD's SCP-OUT-031 PR-2a note
/// records the rule this function keeps: the raw lifecycle state never reaches
/// an FFI caller before authorization. The refusal therefore reads the same
/// for every non-`Active` state, for a context no actor serves, for an actor
/// fault either read meets (`ActorBusy`, `ActorCrashed`, `ContextPoisoned`),
/// and for an actor that returned no role state: each refuses with the same
/// text and the caller's code, and the text never names the context. The
/// cause goes to the `debug` log, where an operator can still read it.
///
/// `mk_err` wraps the refusal message in the error variant and the error code
/// the calling entry point reports.
///
/// # Errors
///
/// Returns whatever `mk_err` builds when the supervisor reports any state other
/// than `Active`, when no actor serves `context_id`, when either read fails,
/// and when the supervisor holds no role state for `context_id`. Returns
/// [`ScpNapiError::Context`] with `SCP-CTX-2000` when this bridge has no
/// supervisor or is suspended (call `resume()` and retry); that refusal
/// describes this bridge's own state, not the context, so it passes through
/// unchanged.
pub async fn active_role_state_before_authz<F>(
    bi: &NapiBridgeInstance,
    context_id: &str,
    verb: &str,
    mk_err: F,
) -> Result<ContextRoleState, ScpNapiError>
where
    F: FnOnce(String) -> ScpNapiError,
{
    active_role_state_on(Arc::clone(typed_supervisor(bi)?), context_id, verb, mk_err).await
}

/// Runs both [`active_role_state_before_authz`] reads, the lifecycle state
/// read and then the role-state read, on `sup`, the supervisor that function
/// resolved.
async fn active_role_state_on<F>(
    sup: Arc<scp_core::context::supervisor::Supervisor>,
    context_id: &str,
    verb: &str,
    mk_err: F,
) -> Result<ContextRoleState, ScpNapiError>
where
    F: FnOnce(String) -> ScpNapiError,
{
    let state = sup
        .read_context_state_checked(context_id)
        .await
        .map_err(ScpNapiError::from);
    withhold_before_authz(
        context_id,
        state,
        || async move {
            sup.get_role_state_checked(context_id)
                .await
                .map_err(ScpNapiError::from)
        },
        verb,
        mk_err,
    )
    .await
}

/// Applies the [`active_role_state_before_authz`] refusal rule to a lifecycle
/// state answer and a role-state read: `read_role_state` runs only after
/// `state` reads `Active`. Every outcome other than an `Active` state followed
/// by a present role state becomes the one withheld refusal `mk_err` builds,
/// and its cause goes to the `debug` log.
async fn withhold_before_authz<F, R, Fut>(
    context_id: &str,
    state: Result<Option<scp_core::context::ContextState>, ScpNapiError>,
    read_role_state: R,
    verb: &str,
    mk_err: F,
) -> Result<ContextRoleState, ScpNapiError>
where
    F: FnOnce(String) -> ScpNapiError,
    R: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Option<ContextRoleState>, ScpNapiError>>,
{
    let cause = match state {
        Ok(Some(scp_core::context::ContextState::Active)) => match read_role_state().await {
            Ok(Some(role_state)) => return Ok(role_state),
            Ok(None) => "the supervisor holds no role state".to_owned(),
            Err(e) => format!("role-state read failed: {e}"),
        },
        Ok(Some(other)) => format!("lifecycle state is {}", context_state_str(&other)),
        Ok(None) => "no actor serves the context".to_owned(),
        Err(e) => format!("lifecycle read failed: {e}"),
    };
    tracing::debug!(
        context_id,
        cause = %cause,
        "pre-authorization gate refused; withholding the cause from the caller"
    );
    Err(mk_err(withheld_refusal(verb)))
}

/// The refusal text both pre-authorization forms report: `verb` plus the
/// shared withheld message, with no lifecycle state and no context id.
fn withheld_refusal(verb: &str) -> String {
    format!(
        "cannot {verb}: {}",
        scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
    )
}

/// Reads a context's role state from that context's supervisor actor.
///
/// Reports each failure as itself.
///
/// Fails closed. A context whose actor returns no role state yields
/// [`ScpNapiError::Context`] with `SCP-CTX-2023`; no caller receives a
/// permissive default.
///
/// # Errors
///
/// Returns [`ScpNapiError::Context`] with `SCP-CTX-2000` when this instance
/// holds no supervisor or is suspended, and with `SCP-CTX-2023` when the
/// supervisor holds no role state for `context_id`. Returns the converted
/// `ActorBusy` (`SCP-CTX-2130`), `ActorCrashed` (`SCP-CTX-2135`), or
/// `ContextPoisoned` (`SCP-CTX-2134`) error when the context's actor is
/// saturated, wedged, mid-respawn, or poisoned, so a caller never reads an
/// actor that did not answer as an absent context.
pub async fn live_role_state(
    bi: &NapiBridgeInstance,
    context_id: &str,
) -> Result<ContextRoleState, ScpNapiError> {
    let sup = Arc::clone(typed_supervisor(bi)?);
    sup.get_role_state_checked(context_id)
        .await?
        .ok_or_else(|| ScpNapiError::Context {
            message: format!(
                "context '{context_id}' has no live supervisor role state -- refusing to \
                 authorize against an absent membership record"
            ),
            code: codes::CTX_2023.to_owned(),
        })
}

/// Renders a [`ContextState`](scp_core::context::ContextState) as the lowercase
/// name a lifecycle-gate error reports.
#[must_use]
pub const fn context_state_str(state: &scp_core::context::ContextState) -> &'static str {
    scp_ffi_common::context_state_str(state)
}

/// Registers an outlet handler for an outlet in a context.
///
/// The handler will be called when the outlet is invoked. The outlet must already
/// be registered in the context's outlet registry.
///
/// # Errors
///
/// Returns `ScpNapiError::Context` if the context is not found or the outlet
/// is not registered.
pub fn register_outlet_handler(
    bi: &NapiBridgeInstance,
    context_id: &str,
    outlet_id: &str,
    handler: OutletHandler,
) -> Result<(), ScpNapiError> {
    with_context(bi, context_id, |st| {
        if st.outlet_registry.get(outlet_id).is_none() {
            return Err(ScpNapiError::Context {
                message: format!(
                    "outlet '{outlet_id}' not found in context '{context_id}' \
                     -- register the outlet before adding a handler"
                ),
                code: codes::CTX_2023.to_owned(),
            });
        }
        st.outlet_handlers.insert(outlet_id.to_owned(), handler);
        Ok(())
    })
}

/// Queries event counts for trust scoring within a context on the given
/// bridge instance.
///
/// Returns `(message_count, governance_count)` derived from the context's
/// event log. Returns `(0, 0)` if the context is not registered.
#[must_use]
pub fn query_trust_event_counts(
    bi: &NapiBridgeInstance,
    context_id: &str,
    _did: &str,
) -> (u64, u64) {
    let map = ucan_registry(bi);
    match map.get(context_id) {
        Some(entry) => {
            let total = u64::try_from(entry.core.event_log.leaves().len()).unwrap_or(u64::MAX);
            (total, 0)
        }
        None => (0, 0),
    }
}

// ---------------------------------------------------------------------------
// Invitation rate limit tracker registry (#614)
//
// Delegates to the `BridgeInstance`'s `rate_limiters` DashMap (#1549).
// ---------------------------------------------------------------------------

// Phase D (#1695): `with_rate_limit_tracker` default-bridge shim deleted.
// Callers pass a `&NapiBridgeInstance` and call
// `bi.core.with_rate_limit_tracker(identity_did, f)` directly.

/// Registers a test context in the UCAN state registry.
#[cfg(test)]
pub fn register_test_context(bi: &NapiBridgeInstance, context_id: &str) {
    let map = ucan_registry(bi);

    let state = UcanContextState {
        core: scp_ffi_common::bridge_runtime::UcanContextStateCore {
            event_log: EventLog::new(context_id.to_owned()),
            revocation_list: RevocationList::new(context_id.to_owned()),
            nonce_tracker: NonceTracker::new(context_id.to_owned(), SystemClock),
        },
        outlet_registry: OutletRegistry::new(),
        outlet_handlers: HashMap::new(),
        session_store: SessionStore::new(),
    };

    map.entry(context_id.to_owned()).or_insert(state);
}

/// Attaches a supervisor to `bi` if none is attached, then creates `context_id`
/// inside it under `creator_did` with `default_ceiling()` as the capability
/// ceiling.
///
/// [`register_test_context`] alone registers the bridge's UCAN state; it does
/// NOT create the context inside a supervisor, so every lifecycle gate refuses
/// a context a test only registered. Tests call this to give the context the
/// actor a real `context_create` would have spawned.
///
/// Gated on `testing` as well as `test`: its only callers are `testing`-gated
/// tests, and the production test lane (`--features server`) must compile it
/// out rather than warn that it is unused.
///
/// # Errors
///
/// Returns the bridge error when no supervisor is attached or when
/// `create_context` rejects the request. The calling test fails on either,
/// because both are a broken fixture rather than a condition under test.
#[cfg(all(test, feature = "testing"))]
pub(crate) async fn create_supervisor_context_for_test(
    bi: &NapiBridgeInstance,
    context_id: &str,
    creator_did: &str,
) -> napi::Result<()> {
    let ceiling: Vec<scp_core::context::roles::Capability> =
        scp_core::context::roles::default_ceiling()
            .iter()
            .cloned()
            .collect();
    create_supervisor_context_with_capabilities(bi, context_id, creator_did, ceiling).await
}

/// [`create_supervisor_context_for_test`] with `ceiling` as the context's
/// capability ceiling instead of `default_ceiling()`.
///
/// A test that gives the supervisor a ceiling different from the handle's
/// (`NapiContextHandle::test_active_on` writes an empty `ceiling`) proves an
/// entry point read the supervisor: the handle would answer differently.
/// `ceiling` entries take the colon form the TypeScript surface accepts
/// (`"messages:read"`, `"outlet:call:*"`).
///
/// # Errors
///
/// Returns a validation error when a `ceiling` entry fails the capability
/// parser, and the bridge error when no supervisor is attached or when
/// `create_context` rejects the request. The calling test fails on each,
/// because each is a broken fixture rather than a condition under test.
#[cfg(all(test, feature = "testing"))]
pub(crate) async fn create_supervisor_context_with_ceiling_for_test(
    bi: &NapiBridgeInstance,
    context_id: &str,
    creator_did: &str,
    ceiling: &[&str],
) -> napi::Result<()> {
    let ceiling = ceiling
        .iter()
        .map(|entry| {
            scp_core::context::roles::Capability::new(entry).ok_or_else(|| {
                napi::Error::from(ScpNapiError::Validation {
                    message: format!("test ceiling entry {entry:?} does not parse"),
                    code: codes::VALID_7004.to_owned(),
                })
            })
        })
        .collect::<napi::Result<Vec<_>>>()?;
    create_supervisor_context_with_capabilities(bi, context_id, creator_did, ceiling).await
}

/// A creator DID that no identity and no supervisor context carries. Tests
/// name it in a [`crate::context::NapiContextHandle`], so an entry point that
/// took the creator from the handle instead of the supervisor fails to resolve
/// that creator's signing key.
#[cfg(all(
    test,
    any(feature = "testing", feature = "outlet-capability-test-grant")
))]
pub(crate) const KEYLESS_HANDLE_CREATOR: &str = "did:dht:z6MkNapiKeylessHandleCreator";

/// The shared body of the two supervisor-context test fixtures.
#[cfg(all(test, feature = "testing"))]
async fn create_supervisor_context_with_capabilities(
    bi: &NapiBridgeInstance,
    context_id: &str,
    creator_did: &str,
    ceiling: Vec<scp_core::context::roles::Capability>,
) -> napi::Result<()> {
    init_supervisor_for_test_on(bi);
    let params = scp_core::context::ContextParams {
        ceiling,
        ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(creator_did))
    };
    let sup = Arc::clone(supervisor(bi)?);
    sup.create_context(
        context_id.to_owned(),
        params,
        scp_did::DID(creator_did.to_owned()),
        None,
        Vec::new(),
    )
    .await
    .map_err(|e| napi::Error::from(ScpNapiError::from(e)))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Transport provider — uses NotConfiguredTransportProvider from scp-core
// ---------------------------------------------------------------------------
//
// The NAPI bridge uses `scp_core::context::NotConfiguredTransportProvider`
// instead of a bridge-local no-op. This returns descriptive errors when
// transport operations are attempted without configuring a relay, rather
// than silently succeeding. See issue #501.

// NapiBridgeEventLogProvider removed — replaced by MerkleEventLogProvider
// with ProtocolRepositoryEventLogBridge persistence (issue #484).

// ---------------------------------------------------------------------------
// ArcContextPersistence — shared-Arc adapter
// ---------------------------------------------------------------------------

/// Adapter that lets a shared `Arc<dyn ContextPersistence + Send + Sync>` be
/// consumed by `ContextManager::with_persistence` which requires a `Box`.
///
/// Mirrors the `UniFFI` and `PyO3` bridges' `ArcContextPersistence`.
/// `ContextManager::with_persistence` converts the `Box` back into an
/// `Arc` internally, but the call-site signature is `Box`-only. Rather
/// than cloning the underlying backend (which would open a second
/// `SQLite` connection), we box a thin wrapper that delegates every
/// trait method to the shared `Arc`. The manager's internal `Arc` and
/// the `CoreFields::persistence` mirror end up pointing at the same
/// provider instance.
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
        snapshot: &ContextSnapshot,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.inner.persist_context(context_id, snapshot).await
    }

    async fn load_context(
        &self,
        context_id: &str,
    ) -> Result<Option<ContextSnapshot>, Box<dyn std::error::Error + Send + Sync>> {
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

// ---------------------------------------------------------------------------
// Economy state registries
// ---------------------------------------------------------------------------

// Antispam state is owned by NapiBridgeInstance. Callers access it via
// `bi.core.with_economy_antispam(...)` on an explicit bridge. A member's
// budget lives in the context actor's governance budget tracker, read through
// `scp_ffi_common::economy_budget::read_budget_remaining`.

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use scp_core::context::roles::default_ceiling;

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
        let bi = NapiBridgeInstance::new_napi();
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

    // -----------------------------------------------------------------------
    // BridgeInstance tests (#1549)
    // -----------------------------------------------------------------------

    #[test]
    fn bridge_instance_populated_by_init_supervisor() {
        // A fresh NapiBridgeInstance must accept a Supervisor via
        // init_supervisor_for_test_on and make it visible through
        // supervisor(&bi).
        let bi = NapiBridgeInstance::new_napi();
        init_supervisor_for_test_on(&bi);

        let sup = supervisor(&bi).expect("supervisor should be initialized");

        // Both should point to the same Supervisor allocation.
        assert!(
            Arc::ptr_eq(sup, bi.core.try_supervisor().unwrap()),
            "supervisor(&bi) must match bi.core.try_supervisor()"
        );
    }

    /// `read_live_context_state` passes the `SCP-CTX-2000` refusal on as
    /// `supervisor` built it: one code, and no rendered `napi::Error` status
    /// inside the message. Covers a bridge with no supervisor, a suspended
    /// one, and an attached one that answers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_live_context_state_keeps_the_ctx_2000_refusal_as_built() {
        let assert_refusal = |err: ScpNapiError, expected: &str| {
            let rendered = err.to_string();
            assert!(
                matches!(&err, ScpNapiError::Context { code, .. } if code == codes::CTX_2000),
                "expected an SCP-CTX-2000 context error, got {err:?}"
            );
            assert!(
                rendered.starts_with(&format!("[{}] context error: {expected}", codes::CTX_2000)),
                "rendered: {rendered}"
            );
            assert_eq!(
                rendered.matches(codes::CTX_2000).count(),
                1,
                "the code appears once: {rendered}"
            );
            assert!(
                !rendered.contains("GenericFailure"),
                "the message re-wraps a rendered napi::Error: {rendered}"
            );
        };

        let bi = NapiBridgeInstance::new_napi();
        let err = read_live_context_state(&bi, "ctx-none").await.unwrap_err();
        assert_refusal(err, "Supervisor not yet attached");

        init_supervisor_for_test_on(&bi);
        assert_eq!(
            read_live_context_state(&bi, "ctx-none").await.unwrap(),
            None,
            "an attached supervisor answers for a context it does not serve"
        );

        bi.core
            .suspend(std::time::Duration::from_secs(10))
            .await
            .expect("suspend");
        let err = read_live_context_state(&bi, "ctx-none").await.unwrap_err();
        assert_refusal(err, "bridge is suspended");
    }

    #[test]
    fn bridge_instance_not_shutdown_initially() {
        let bi = NapiBridgeInstance::new_napi();
        init_supervisor_for_test_on(&bi);

        assert!(
            !bi.core.is_shutdown(),
            "fresh bridge instance should not be shutdown after init"
        );
    }

    #[tokio::test]
    async fn shutdown_hook_runs_with_external_state() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // Build an isolated NapiBridgeInstance (not the global one) to avoid
        // interfering with the OnceLock-based singleton used by other tests.
        let bi = Arc::new(NapiBridgeInstance::new_napi());

        let ran = Arc::new(AtomicBool::new(false));
        let ran2 = Arc::clone(&ran);

        bi.core.register_shutdown_hook(Box::new(move || {
            ran2.store(true, Ordering::SeqCst);
        }));

        assert!(
            !ran.load(Ordering::SeqCst),
            "hook must not fire before shutdown"
        );
        bi.core
            .shutdown_core_async(std::time::Duration::from_secs(5), None)
            .await
            .expect("shutdown");
        assert!(
            ran.load(Ordering::SeqCst),
            "shutdown hook must execute during CoreFields::shutdown_core_async()"
        );
    }

    // -----------------------------------------------------------------------
    // NapiBridgeInstance tests (#1549 Phase 4 PR 1)
    // -----------------------------------------------------------------------

    #[test]
    fn test_napi_bridge_instance_typed_registries() {
        let bi = NapiBridgeInstance::new_napi();

        // Typed registries are accessible and start empty.
        assert!(
            bi.ucan_registry.is_empty(),
            "ucan_registry must start empty"
        );
        assert!(
            bi.identity_registry.is_empty(),
            "identity_registry must start empty"
        );
        // protocol_repository is a live variant — default construction is
        // the in-memory variant.
        assert!(
            matches!(&bi.protocol_repository, ProtocolRepoVariant::InMemory(_)),
            "default NapiBridgeInstance must use in-memory protocol repository"
        );
    }

    #[test]
    fn test_with_storage_sqlite_uses_sqlite_variant() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let bi = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x11u8; 32])),
        })
        .expect("raw-key sqlite open must succeed");
        assert!(
            matches!(&bi.protocol_repository, ProtocolRepoVariant::Sqlite(_)),
            "with_storage(Sqlite) must produce ProtocolRepoVariant::Sqlite so event log \
             entries persist to the same `SQLCipher` database as context snapshots"
        );
        assert!(
            bi.durable_providers_ref().is_some(),
            "Sqlite path must populate the durable providers (saga journal + mls_storage) \
             (spec §17.6 / §17.16)"
        );
    }

    #[test]
    fn test_in_memory_populates_mls_storage_backend() {
        // The dev/in-memory path must populate the durable providers from the
        // un-swallowed in-memory storage handle (spec §17.6 — one chosen
        // backend, derived consumers): the build_event_log_provider handle.
        let bi = NapiBridgeInstance::new_napi();
        assert!(
            bi.durable_providers_ref().is_some(),
            "in-memory dev path must populate the durable providers"
        );
        // The context persistence derives from the same handle, so the
        // supervisor initializers find one and attach a supervisor.
        assert!(
            bi.core.persistence_arc_clone().is_some(),
            "in-memory dev path must attach the repository-backed context persistence"
        );
        init_supervisor(&bi, "did:dht:z6MkNapiInMemoryPersistence");
        assert!(
            bi.core.has_supervisor(),
            "an instance with its context persistence attached must get a supervisor"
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
            ScpNapiError::from(refused),
            ScpNapiError::Identity { ref code, .. } if code == scp_ffi_common::error_codes::IDENT_1138
        ));
        let unopened = StorageInitError::SqliteOpen {
            path: "/unwritable".to_owned(),
            message: "permission denied".to_owned(),
        };
        assert!(matches!(
            ScpNapiError::from(unopened),
            ScpNapiError::Validation { ref code, .. } if code == scp_ffi_common::error_codes::STORAGE_8004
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
            NapiBridgeInstance::with_storage_napi(StorageConfig::InMemory),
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
        let opened = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x33u8; 31])),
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
        let bi = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x33u8; 32])),
        })
        .expect("first open");
        let bi = std::sync::Arc::new(bi);
        let second = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x33u8; 32])),
        });
        assert!(
            matches!(second, Err(StorageInitError::LockHeld { .. })),
            "a second open of a live store's directory must fail with LockHeld"
        );
        let outcome = crate::runtime()
            .block_on(std::sync::Arc::clone(&bi).shutdown(std::time::Duration::from_secs(10)));
        assert!(
            matches!(outcome, Ok(ShutdownOutcome::GracefulWithin { .. })),
            "{outcome:?}"
        );
        let reopened = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: tmp.path().to_path_buf(),
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x33u8; 32])),
        });
        assert!(
            reopened.is_ok(),
            "a reopen after a shutdown that finished in time must succeed on its first attempt"
        );
        drop(bi);
    }

    #[test]
    fn test_sqlite_open_failure_fails_closed() {
        // FAIL CLOSED (spec §17.6): a Sqlite open at an unwritable path must
        // return an error, NOT silently fall back to in-memory/no storage.
        // Point at a path whose parent is a regular file so the directory
        // cannot be created.
        let tmp = tempfile::tempdir().expect("tempdir");
        let blocker = tmp.path().join("not-a-dir");
        std::fs::write(&blocker, b"x").expect("write blocker file");
        let bad_dir = blocker.join("scp-data");
        let result = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: bad_dir,
            key: SqliteKeyMaterial::Raw(zeroize::Zeroizing::new(vec![0x22u8; 32])),
        });
        assert!(
            matches!(result, Err(StorageInitError::SqliteOpen { .. })),
            "Sqlite open failure must fail closed with SqliteOpen, but the open \
             unexpectedly succeeded (in-memory fallback is forbidden)"
        );
    }

    #[test]
    fn test_sqlite_passphrase_round_trip() {
        // Create with a passphrase, write data, reopen the same dir with the
        // same passphrase, and confirm the data survives — the passphrase
        // re-derives the same SQLCipher key via the persisted salt sidecar.
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        let bi = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: dir.clone(),
            key: SqliteKeyMaterial::Passphrase(zeroize::Zeroizing::new(
                "correct horse battery staple".to_owned(),
            )),
        })
        .expect("passphrase sqlite open must succeed");
        // Write through the mls_storage backend (the OpenMLS view shares the
        // one SQLCipher connection).
        let backend = bi
            .durable_providers_ref()
            .map(scp_core::context::supervisor::DurableProviders::mls_storage)
            .expect("passphrase path must populate the durable providers");
        crate::runtime().block_on(async {
            backend
                .store("scp-test/persist", b"durable-value")
                .await
                .expect("store via mls_storage backend");
        });
        drop(backend);
        drop(bi);

        // Reopen with the SAME passphrase.
        let bi2 = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: dir,
            key: SqliteKeyMaterial::Passphrase(zeroize::Zeroizing::new(
                "correct horse battery staple".to_owned(),
            )),
        })
        .expect("reopen with same passphrase must succeed");
        let backend2 = bi2
            .durable_providers_ref()
            .map(scp_core::context::supervisor::DurableProviders::mls_storage)
            .expect("reopened passphrase path must populate the durable providers");
        let read_back = crate::runtime().block_on(async {
            backend2
                .retrieve("scp-test/persist")
                .await
                .expect("retrieve via reopened backend")
        });
        assert_eq!(
            read_back.as_deref(),
            Some(b"durable-value".as_slice()),
            "data written under the passphrase must survive a reopen with the same passphrase"
        );
    }

    #[test]
    fn test_sqlite_wrong_passphrase_fails_closed() {
        // Security-critical (spec §17.6): reopening an existing DB with the
        // WRONG passphrase must fail closed — never silently open a fresh,
        // empty database.
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();

        let bi = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: dir.clone(),
            key: SqliteKeyMaterial::Passphrase(zeroize::Zeroizing::new(
                "the-right-passphrase".to_owned(),
            )),
        })
        .expect("initial passphrase open must succeed");
        let backend = bi
            .durable_providers_ref()
            .map(scp_core::context::supervisor::DurableProviders::mls_storage)
            .expect("durable providers present");
        crate::runtime().block_on(async {
            backend
                .store("scp-test/secret", b"top-secret")
                .await
                .expect("store secret");
        });
        drop(backend);
        drop(bi);

        // Reopen with the WRONG passphrase: must fail closed.
        let result = NapiBridgeInstance::with_storage_napi(StorageConfig::Sqlite {
            path: dir,
            key: SqliteKeyMaterial::Passphrase(zeroize::Zeroizing::new(
                "the-WRONG-passphrase".to_owned(),
            )),
        });
        assert!(
            matches!(result, Err(StorageInitError::SqliteOpen { .. })),
            "wrong passphrase must fail closed (no silent fresh DB), but the open \
             unexpectedly succeeded"
        );
    }

    #[test]
    fn test_napi_bridge_instance_unique_ids() {
        let a = NapiBridgeInstance::new_napi();
        let b = NapiBridgeInstance::new_napi();
        assert_ne!(
            a.instance_id(),
            b.instance_id(),
            "fresh NapiBridgeInstance instances must have distinct ids"
        );
    }

    // -----------------------------------------------------------------------
    // Saga-journal swap: same-backend seam proof.
    //
    // The same-backend invariant is now enforced BY CONSTRUCTION: the bridge
    // derives its durable providers via `DurableProviders::from_handle`, whose
    // only non-test constructor binds the saga journal AND the `mls_storage` view
    // to one handle, so a divergent wiring is a compile error rather than a
    // runtime defect the presence-only `pipeline_wiring.rs` gate would miss. The
    // single canonical same-backend behavioral proof on `from_handle` lives next
    // to it in `scp-runtime`
    // (`durable_providers_from_handle_shares_one_backend`), where the bundled
    // journal is reachable for an append/read-back.
    // -----------------------------------------------------------------------

    // Phase D (#1695): `test_default_instance_is_same_arc` deleted — the
    // legacy default bridge no longer exists. Each caller owns its own
    // `NapiBridgeInstance` and `Scp::new()` verifies uniqueness via
    // `test_napi_bridge_instance_unique_ids` above.

    // -----------------------------------------------------------------------
    // The UCAN pre-authorization gate and the live role-state reads
    // -----------------------------------------------------------------------

    /// The refusal a test caller builds, with a code no UCAN entry point uses,
    /// so an assertion on it proves the gate kept the caller's code.
    fn caller_refusal(message: String) -> ScpNapiError {
        ScpNapiError::Validation {
            message,
            code: codes::VALID_7004.to_owned(),
        }
    }

    /// The pre-authorization gate refuses a context no actor serves, a
    /// poisoned context, a context mid-respawn or past a failed respawn, and an
    /// actor that does not answer, with the withheld text and the caller's
    /// code, and admits an Active context.
    ///
    /// `read_live_context_state` reports the poisoned context as
    /// `Some(Poisoned)`, the crashed ones as `ActorCrashed` (`SCP-CTX-2135`),
    /// and the unreachable mailbox as `ActorBusy` (`SCP-CTX-2130`). A gate
    /// that passed any of those through told a caller it had not yet
    /// authorized that the context exists and is faulted, which the outlet
    /// PRD's SCP-OUT-031 PR-2a note forbids.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_authz_gate_withholds_absent_poisoned_crashed_and_busy_states() {
        let bi = NapiBridgeInstance::new_napi();
        init_supervisor_for_test_on(&bi);
        let creator = "did:key:z6MkNapiPreAuthzGate";
        let sup = Arc::clone(supervisor(&bi).expect("supervisor"));

        let active = format!("napi-preauthz-active-{}", uuid::Uuid::new_v4());
        create_supervisor_context_for_test(&bi, &active, creator)
            .await
            .expect("test supervisor context creation must succeed");
        require_active_context_before_authz(&bi, &active, "probe", caller_refusal)
            .await
            .expect("the gate must admit an Active context");
        let role_state = active_role_state_before_authz(&bi, &active, "probe", caller_refusal)
            .await
            .expect("the gate-and-read must admit an Active context");
        assert_eq!(role_state.creator_did, creator);

        for fault in [
            "absent",
            "poisoned",
            "mid_respawn",
            "respawn_failed",
            "unreachable",
        ] {
            let ctx_id = format!("napi-preauthz-{fault}-{}", uuid::Uuid::new_v4());
            if fault != "absent" {
                create_supervisor_context_for_test(&bi, &ctx_id, creator)
                    .await
                    .expect("test supervisor context creation must succeed");
            }
            match fault {
                "poisoned" => sup.test_poison_context(&ctx_id).await,
                "mid_respawn" => sup.test_hold_context_mid_respawn(&ctx_id).await,
                "respawn_failed" => sup.test_fail_context_respawn(&ctx_id).await,
                "unreachable" => sup.test_make_actor_unreachable(&ctx_id),
                _ => {}
            }

            let gate_err =
                require_active_context_before_authz(&bi, &ctx_id, "probe", caller_refusal)
                    .await
                    .expect_err("the gate must refuse a context that is not Active");
            let read_err = active_role_state_before_authz(&bi, &ctx_id, "probe", caller_refusal)
                .await
                .expect_err("the gate-and-read must refuse a context that is not Active");
            for (form, err) in [("gate", gate_err), ("gate-and-read", read_err)] {
                let text = err.to_string();
                assert!(
                    text.contains(&format!(
                        "cannot probe: {}",
                        scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
                    )) && text.contains(codes::VALID_7004),
                    "the {form} refusal must carry the withheld text and the caller's code \
                     ({fault}): {text}"
                );
                for leaked in [
                    ctx_id.as_str(),
                    codes::CTX_2130,
                    codes::CTX_2134,
                    codes::CTX_2135,
                ] {
                    assert!(
                        !text.contains(leaked),
                        "the {form} refusal must not disclose {leaked:?} ({fault}): {text}"
                    );
                }
            }
        }
    }

    /// The pre-authorization gate passes the `SCP-CTX-2000` refusal through
    /// for a bridge with no supervisor and for a suspended bridge, so the
    /// caller reads "call `resume()`" rather than "context is not active", and
    /// admits the same Active context once the bridge resumes.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_authz_gate_passes_the_bridge_local_ctx_2000_refusal_through() {
        let bi = NapiBridgeInstance::new_napi();
        let err = require_active_context_before_authz(&bi, "ctx-none", "probe", caller_refusal)
            .await
            .expect_err("a bridge with no supervisor must refuse");
        assert!(
            matches!(&err, ScpNapiError::Context { code, message }
                if code == codes::CTX_2000 && message.contains("Supervisor not yet attached")),
            "expected the no-supervisor SCP-CTX-2000 refusal, got {err:?}"
        );

        init_supervisor_for_test_on(&bi);
        let ctx_id = format!("napi-preauthz-suspended-{}", uuid::Uuid::new_v4());
        create_supervisor_context_for_test(&bi, &ctx_id, "did:key:z6MkNapiPreAuthzSuspend")
            .await
            .expect("test supervisor context creation must succeed");
        bi.core
            .suspend(std::time::Duration::from_secs(10))
            .await
            .expect("suspend");
        let err = require_active_context_before_authz(&bi, &ctx_id, "probe", caller_refusal)
            .await
            .expect_err("a suspended bridge must refuse");
        assert!(
            matches!(&err, ScpNapiError::Context { code, message }
                if code == codes::CTX_2000 && message.contains("bridge is suspended")),
            "expected the suspended SCP-CTX-2000 refusal, got {err:?}"
        );
        assert!(
            !err.to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "a suspended bridge must not report the context as not active: {err}"
        );

        bi.core.resume().await.expect("resume");
        require_active_context_before_authz(&bi, &ctx_id, "probe", caller_refusal)
            .await
            .expect("the gate must admit the Active context after resume");
    }

    /// A role-state read that fails after the lifecycle state read `Active`
    /// becomes the same withheld refusal, a read that finds no role state does
    /// too, and a read that succeeds passes through unchanged.
    ///
    /// Each input carries what a raw failure would hand an unauthorized
    /// caller: the context id the absent-role-state refusal names, or an actor
    /// fault code.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_read_that_fails_after_the_gate_is_withheld() {
        let ctx_id = "ctx-withheld-after-gate";
        let active = || Ok(Some(scp_core::context::ContextState::Active));
        for raw in [
            ScpNapiError::Context {
                message: format!("context '{ctx_id}' has no live supervisor role state"),
                code: codes::CTX_2023.to_owned(),
            },
            ScpNapiError::from(scp_core::context::ContextError::ActorBusy(format!(
                "actor for '{ctx_id}' did not answer"
            ))),
            ScpNapiError::from(scp_core::context::ContextError::ActorCrashed(
                ctx_id.to_owned(),
            )),
            ScpNapiError::from(scp_core::context::ContextError::ContextPoisoned(
                ctx_id.to_owned(),
            )),
        ] {
            let raw_text = raw.to_string();
            let err = withhold_before_authz(
                ctx_id,
                active(),
                || async { Err(raw) },
                "probe",
                caller_refusal,
            )
            .await
            .expect_err("a failed read must stay a refusal");
            let text = err.to_string();
            assert!(
                text.contains(&format!(
                    "cannot probe: {}",
                    scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
                )) && text.contains(codes::VALID_7004),
                "the refusal must be the withheld one with the caller's code: {text}"
            );
            assert!(
                !text.contains(ctx_id),
                "the refusal must not echo the context id that {raw_text:?} carried: {text}"
            );
        }

        let err = withhold_before_authz(
            ctx_id,
            active(),
            || async { Ok(None) },
            "probe",
            caller_refusal,
        )
        .await
        .expect_err("an absent role state must stay a refusal");
        assert!(
            err.to_string().contains(&format!(
                "cannot probe: {}",
                scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
            )) && !err.to_string().contains(ctx_id),
            "an absent role state must be the withheld refusal: {err}"
        );

        let creator = "did:key:z6MkNapiWithholdPassThrough";
        let role_state = ContextRoleState::new(
            ctx_id,
            creator,
            scp_core::context::ContextMode::Encrypted,
            default_ceiling(),
            Vec::new(),
            &SystemClock,
        )
        .expect("default role state");
        let passed = withhold_before_authz(
            ctx_id,
            active(),
            || async { Ok(Some(role_state)) },
            "probe",
            caller_refusal,
        )
        .await
        .expect("a successful read passes through");
        assert_eq!(passed.creator_did, creator);
    }

    /// The gate-and-read keeps the bridge-local `SCP-CTX-2000` refusal on a
    /// bridge with no supervisor and on a suspended bridge, so the caller reads
    /// "call `resume()`" rather than "context is not active". Once the bridge
    /// resumes, a context with no role state is withheld again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_read_that_fails_on_a_suspended_bridge_keeps_the_ctx_2000_refusal() {
        let ctx_id = "ctx-suspended-after-gate";

        let bare = NapiBridgeInstance::new_napi();
        let err = active_role_state_before_authz(&bare, ctx_id, "probe", caller_refusal)
            .await
            .expect_err("a bridge with no supervisor must refuse");
        assert!(
            matches!(&err, ScpNapiError::Context { code, message }
                if code == codes::CTX_2000 && message.contains("Supervisor not yet attached")),
            "expected the no-supervisor SCP-CTX-2000 refusal, got {err:?}"
        );

        let bi = NapiBridgeInstance::new_napi();
        init_supervisor_for_test_on(&bi);
        bi.core
            .suspend(std::time::Duration::from_secs(10))
            .await
            .expect("suspend");
        let err = active_role_state_before_authz(&bi, ctx_id, "probe", caller_refusal)
            .await
            .expect_err("a suspended bridge must refuse");
        assert!(
            matches!(&err, ScpNapiError::Context { code, message }
                if code == codes::CTX_2000 && message.contains("bridge is suspended")),
            "expected the suspended SCP-CTX-2000 refusal, got {err:?}"
        );
        assert!(
            !err.to_string()
                .contains(scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD),
            "a suspended bridge must not report the context as not active: {err}"
        );

        bi.core.resume().await.expect("resume");
        let err = active_role_state_before_authz(&bi, ctx_id, "probe", caller_refusal)
            .await
            .expect_err("a context no actor serves must stay a refusal");
        assert!(
            err.to_string().contains(&format!(
                "cannot probe: {}",
                scp_ffi_common::CONTEXT_NOT_ACTIVE_WITHHELD
            )) && err.to_string().contains(codes::VALID_7004),
            "after resume the refusal must be withheld again: {err}"
        );
    }

    /// `live_role_state` reports an actor that does not answer as busy
    /// (`SCP-CTX-2130`), a poisoned context as `SCP-CTX-2134`, and a context
    /// the supervisor never held as absent (`SCP-CTX-2023`), and returns the
    /// role state of an Active context with the creator and ceiling the
    /// supervisor holds.
    ///
    /// A read that folded a busy actor into "absent" told its caller the
    /// context does not exist when the caller should retry.
    #[cfg(feature = "testing")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_role_state_reports_busy_poisoned_and_absent_apart() {
        let bi = NapiBridgeInstance::new_napi();
        init_supervisor_for_test_on(&bi);
        let creator = "did:key:z6MkNapiLiveRoleState";
        let sup = Arc::clone(supervisor(&bi).expect("supervisor"));

        let active = format!("napi-live-role-active-{}", uuid::Uuid::new_v4());
        create_supervisor_context_with_ceiling_for_test(&bi, &active, creator, &["messages:read"])
            .await
            .expect("test supervisor context creation must succeed");
        let role_state = live_role_state(&bi, &active)
            .await
            .expect("an Active context answers");
        assert_eq!(role_state.creator_did, creator);
        assert_eq!(
            role_state.ceiling().to_ucan_string_set(),
            std::collections::HashSet::from(["messages:read".to_owned()]),
        );

        for (fault, expected) in [
            ("unreachable", codes::CTX_2130),
            ("poisoned", codes::CTX_2134),
            ("absent", codes::CTX_2023),
        ] {
            let ctx_id = format!("napi-live-role-{fault}-{}", uuid::Uuid::new_v4());
            if fault != "absent" {
                create_supervisor_context_for_test(&bi, &ctx_id, creator)
                    .await
                    .expect("test supervisor context creation must succeed");
            }
            match fault {
                "unreachable" => sup.test_make_actor_unreachable(&ctx_id),
                "poisoned" => sup.test_poison_context(&ctx_id).await,
                _ => {}
            }
            let err = live_role_state(&bi, &ctx_id)
                .await
                .expect_err("a context that does not answer has no role state to return");
            assert!(
                err.to_string().contains(expected),
                "expected {expected} ({fault}), got: {err}"
            );
        }
    }

    /// `live_role_state` refuses with `SCP-CTX-2000` on a bridge instance with
    /// no supervisor, rather than answering with a default role state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_role_state_fails_closed_without_a_supervisor() {
        let bi = NapiBridgeInstance::new_napi();
        let err = live_role_state(&bi, "ctx-no-supervisor")
            .await
            .expect_err("no supervisor, no role state");
        assert!(
            err.to_string().contains(codes::CTX_2000),
            "expected SCP-CTX-2000, got: {err}"
        );
    }
}
