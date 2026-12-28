//! Bridge-agnostic core state for FFI bridges.
//!
//! [`CoreFields`] holds the state every FFI bridge needs
//! (`ContextManager`, transport, known contexts, rate limiters, economy
//! trackers, DID resolver, lifecycle flags,
//! persistence, relay URL, shutdown hooks). Per-bridge concrete structs
//! (`PyBridgeInstance`, `NapiBridgeInstance`, `UniffiBridgeInstance`) embed
//! one `CoreFields` and add their own typed fields for bridge-specific
//! registries (identity, UCAN, MCP, custody, etc.). They implement the
//! [`BridgeInstanceCore`] trait so shared helpers can operate on
//! `&dyn BridgeInstanceCore`.
//!
//! This is the Phase 4 refactor of the former `BridgeInstance` type
//! (see #1549 Phase 4 remainder plan). The prior `Box<dyn Any>` slots
//! for `identity_registry`/`ucan_registry`/`storage_provider`/
//! `protocol_repository` are gone — each bridge now owns concrete typed
//! fields. The transitional `pub type BridgeInstance = CoreFields;`
//! alias was deleted in PR 1 post-review; callers reference
//! [`CoreFields`] directly.
//!
//! # No local DID on the container
//!
//! The FFI bridge instance is *infrastructure*, not a
//! protocol entity. It has NO DID requirement — the authoritative local DID
//! lives inside the `ContextManager`'s `NodeMlsFactory`. An SDK consumer
//! may hold a bridge instance purely to resolve DIDs or verify attestations
//! without ever creating a local identity.
//!
//! # Owned state (bridge-agnostic, in [`CoreFields`])
//!
//! - `ContextManager` — context lifecycle (MLS, membership, governance, broadcast)
//! - Transport manager — relay connections
//! - Known contexts — context discovery registry
//! - Rate limiters — invitation auto-accept
//! - Economy budgets + antispam — economic governance trackers
//! - DID resolver — production identity-backed resolver
//! - `instance_id: u64` — monotonic counter used for runtime handle-affinity
//!   checks so a handle created against instance A is rejected on instance B
//! - [`CancellationToken`] — flipped during shutdown; long-running tasks
//!   spawned under the instance's `JoinSet` can cooperatively exit
//! - [`tokio::task::JoinSet`] — owns in-flight async tasks; shutdown awaits
//!   graceful completion up to a deadline, then aborts the rest
//! - MCP stdio allowlist — per-instance subprocess-spawn policy for
//!   `mcp_client_connect_stdio`. Migrated from a process-global
//!   `OnceLock<Mutex<…>>` in `scp-mcp::allowlist`; one bridge unrestricting
//!   no longer leaks into another (closes the realm-local RCE-pivot per
//!   ADR-048 §1).
//!
//! # Thread Safety
//!
//! [`CoreFields`] is `Send + Sync`. The `ContextManager` is behind `Arc`
//! (interior `RwLock`/`DashMap`). Lifecycle flags (`shutdown`, `suspended`)
//! use `AtomicBool` with `Ordering::SeqCst` for cross-thread visibility.
//! Transport uses `std::sync::RwLock` for infrequent writes (connect/
//! disconnect) and concurrent reads (probe/query). Known contexts and rate
//! limiters use `DashMap` for lock-free concurrent access. The `JoinSet`
//! is wrapped in `tokio::sync::Mutex` because accesses happen across
//! `.await` points.

use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::PoisonError;
use std::sync::RwLock;
use std::sync::Weak;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use dashmap::DashMap;
use scp_core::context::ContextPersistence;
use scp_core::context::builder::ContextTransportProvider;
use scp_core::context::supervisor::TransportSlot;
use scp_core::context::supervisor::{DrainWithDeadline, JoinFailure, Supervisor};
use scp_core::discovery::handles::HandleRegistry;
use scp_core::discovery::petnames::PetnameMap;
use scp_core::discovery::scope::ScopeRegistry;
use scp_protocol::economy::antispam::SenderVelocityTracker;
use scp_protocol::economy::budget::MemberBudgetTracker;
use scp_protocol_ext::context::invitation::RateLimitTracker;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// The result of [`CoreFields::dial_relays`]: a transport manager holding
/// every relay that connected, not yet installed on the bridge.
pub struct DialedRelays {
    /// The relays that connected, registered sorted by URL. Empty when every
    /// dial failed. Dropping it closes every socket.
    pub manager: scp_transport::TransportManager,
    /// The first per-URL dial failure or dial-task panic, if any.
    pub first_failure: Option<LifecycleError>,
    /// Whether a dial task panicked, which is a defect, not a routine dial
    /// failure.
    pub any_task_panicked: bool,
    /// Every dialed URL the manager does not hold, with the reason: a failed
    /// or timed-out dial, a panicked dial task, or a connection-budget
    /// eviction. A URL is either held by `manager` or listed here.
    pub failed: std::collections::BTreeMap<String, String>,
}

/// The connection budget of the manager [`CoreFields::dial_relays`] builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialBudget {
    /// The platform profile's `max_connections`; a dial set larger than it
    /// evicts the oldest relays, each listed in [`DialedRelays::failed`]. The
    /// installed transport of a resume reconnect.
    Profile,
    /// One connection per dialed URL, so no relay is evicted. The push-wake
    /// pull's transient transport, which lives for one wake and must reach
    /// every Active context's relays (ADR-029 §2 push-wake pull mode step 3).
    DialSet,
}

/// Registers each connected adapter of `results` in `manager`, sorted by URL
/// so the adapter order does not depend on network timing. Records each
/// failed dial and each evicted relay in `failed`, and the first dial failure
/// in `first_failure` when none is set.
/// The dial tasks of [`CoreFields::dial_relays`]: one per URL, each bounded by
/// `RECONNECT_PER_URL_TIMEOUT` and yielding its URL with the adapter or the
/// failure reason. Every adapter keeps its PUBLISH delete tokens in
/// `delete_tokens` (ADR-004 operations 1 and 5).
fn spawn_dials(
    urls: Vec<String>,
    cover: scp_transport::native::adapter::CoverTraffic,
    delete_tokens: &Arc<dyn scp_transport::delete_token::DeleteTokenStore>,
) -> tokio::task::JoinSet<(
    String,
    Result<scp_transport::native::adapter::NativeRelayAdapter, String>,
)> {
    let profile = scp_transport::profile::TransportProfile::platform_default();
    let mut join_set = tokio::task::JoinSet::new();
    for url in urls {
        let sourced = scp_transport::relay::connection::SourcedRelayUrl {
            url: url.clone(),
            source: scp_transport::relay::connection::RelayUrlSource::Explicit,
        };
        let delete_tokens = Arc::clone(delete_tokens);
        join_set.spawn(async move {
            let outcome = match tokio::time::timeout(
                RECONNECT_PER_URL_TIMEOUT,
                scp_transport::native::adapter::NativeRelayAdapter::connect_sourced(
                    &sourced,
                    Some(&profile),
                    cover,
                    delete_tokens,
                ),
            )
            .await
            {
                Ok(Ok(adapter)) => Ok(adapter),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_elapsed) => Err(format!(
                    "connect timeout after {}s",
                    RECONNECT_PER_URL_TIMEOUT.as_secs()
                )),
            };
            (url, outcome)
        });
    }
    join_set
}

fn register_dialed(
    mut manager: scp_transport::TransportManager,
    mut results: Vec<(
        String,
        Result<scp_transport::native::adapter::NativeRelayAdapter, String>,
    )>,
    first_failure: &mut Option<LifecycleError>,
    failed: &mut std::collections::BTreeMap<String, String>,
) -> scp_transport::TransportManager {
    results.sort_by(|a, b| a.0.cmp(&b.0));
    for (url, outcome) in results {
        match outcome {
            Ok(adapter) => {
                // The manager records `url` with the adapter, so a budget
                // eviction here removes the evicted relay from the set
                // `context_relay_urls` reads in the same operation.
                if let Some(eviction) = manager.add_adapter(url, Box::new(adapter)) {
                    tracing::info!(
                        evicted_relay_url = %eviction.evicted_relay_url,
                        "dial_relays: connection budget evicted a relay"
                    );
                    failed.insert(
                        eviction.evicted_relay_url,
                        format!(
                            "evicted by the connection budget of {}",
                            manager.max_connections()
                        ),
                    );
                }
            }
            Err(reason) => {
                tracing::warn!(url = %url, error = %reason, "dial_relays: relay dial failed");
                failed.insert(url.clone(), reason.clone());
                if first_failure.is_none() {
                    *first_failure = Some(LifecycleError::ReconnectFailed { url, reason });
                }
            }
        }
    }
    manager
}

/// Per-URL timeout for the parallel relay reconnect pass in
/// [`CoreFields::reconnect_transport_if_pending`]. Bounds the worst case
/// when a single slow (or attacker-controlled) relay would otherwise
/// stall the entire reconnect. 5 seconds accommodates real-world TLS +
/// relay handshake overhead while still failing fast on an unresponsive
/// peer. See red-hat RED-1003.
const RECONNECT_PER_URL_TIMEOUT: Duration = Duration::from_secs(5);

use crate::IdentityBackedDidResolver;

/// Monotonic counter for [`CoreFields::instance_id`].
///
/// Starts at 1. The value `0` is reserved as "unset" so handle types that
/// default-initialize the affinity id never accidentally match a live
/// instance.
static INSTANCE_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Reserved instance id meaning "no instance bound yet."
///
/// Handles constructed before they are attached to a bridge instance should
/// carry `UNSET_INSTANCE_ID`; [`CoreFields::check_handle`] treats this as a
/// mismatch, forcing callers to attach the handle explicitly.
pub const UNSET_INSTANCE_ID: u64 = 0;

/// Allocates the next monotonically increasing instance id.
///
/// Each call returns a fresh `u64`. Wraparound would require 2^64 calls and
/// is not defended against; it is not reachable in practice.
#[must_use]
fn next_instance_id() -> u64 {
    INSTANCE_ID_COUNTER.fetch_add(1, Ordering::SeqCst)
}

/// A live component a bridge instance started, which borrows a resource that
/// same instance owns and releases at shutdown.
///
/// # Why an instance tracks its borrowers
///
/// A bridge instance owns exactly one storage backend, chosen at construction
/// (`SCP.with_storage({...})`). `node_start`, and on a `testing` build the dev
/// `start_node_local`, hand a node a clone of that backend's `Arc`, so an
/// instance and a node write through one handle.
/// Each bridge's [`BridgeInstanceCore::durable_store_closer`] then reaches
/// [`scp_platform::sqlite::SqliteStorage::close`], which drops an advisory
/// `flock(2)` on `{dir}/scp.db.lock`. That lock is what stops a second process
/// from opening one `SQLCipher` database while a first writer still holds it,
/// so releasing it while a node keeps writing invites split-brain writes and
/// WAL corruption (red-hat RED-1002).
///
/// [`CoreFields`] therefore records every borrower a node-start path produced,
/// and [`CoreFields::stop_borrowers`] signals each live one to stop before any
/// bridge releases anything. `scp_ffi_common::server::RunningNode` implements
/// this trait; `scp_ffi_common::server::register_node` is a single canonical
/// path that wraps a started node and registers it in one call.
///
/// # Weak references only
///
/// [`CoreFields`] stores [`Weak`], never [`Arc`], so a registry entry never
/// keeps a node alive past its handle and a dropped node leaves nothing to
/// leak. `stop_borrowers` skips whichever entries already died.
pub trait InstanceBorrower: Send + Sync {
    /// Signals this borrower to stop writing through whatever it borrowed.
    ///
    /// Must be idempotent, because a caller can invoke shutdown twice and a
    /// borrower can also stop on its own.
    fn stop(&self);

    /// Reports whether this borrower already stopped.
    fn stopped(&self) -> bool;
}

/// A bridge's stream or streaming-saga registry, which
/// [`BridgeInstanceCore::release_streams`] clears.
///
/// [`insert`](Self::insert) is the only way to add an entry, and it refuses
/// once shutdown of the [`CoreFields`] passed to [`new`](Self::new) has begun,
/// so no bridge open site can register a stream behind shutdown's back.
pub struct StreamRegistry<K, V> {
    entries: DashMap<K, V>,
    closed: Arc<AtomicBool>,
}

impl<K: Eq + std::hash::Hash, V> StreamRegistry<K, V> {
    /// An empty registry whose inserts refuse once `core`'s shutdown begins.
    #[must_use]
    pub fn new(core: &CoreFields) -> Self {
        Self {
            entries: DashMap::new(),
            closed: Arc::clone(&core.stream_registration_closed),
        }
    }

    /// Inserts `value` under `key` unless shutdown has begun, and returns
    /// whether the entry stayed registered.
    ///
    /// Returns `false`, with the entry removed again, when the check that
    /// follows the insert finds shutdown begun: [`CoreFields::stop_borrowers`]
    /// has run, or the instance is shutting down.
    /// [`BridgeInstanceCore::shutdown`] calls [`CoreFields::stop_borrowers`]
    /// before `release_streams`, so an entry this inserts is either cleared by
    /// that release or removed here.
    ///
    /// A bridge registers through [`CoreFields::register_or_refuse`], which
    /// returns the refusal that [`late_registration_refusal`] builds. A call
    /// that discards the result does not compile under
    /// `deny(unused_must_use)`:
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use scp_ffi_common::bridge_instance::{CoreFields, StreamRegistry};
    /// let core = CoreFields::new(std::sync::Arc::new(
    ///     scp_transport::delete_token::UnavailableDeleteTokenStore,
    /// ));
    /// let registry: StreamRegistry<String, u8> = StreamRegistry::new(&core);
    /// registry.insert("key".to_owned(), 1);
    /// ```
    ///
    /// The same call compiles when it reads the result:
    ///
    /// ```
    /// #![deny(unused_must_use)]
    /// use scp_ffi_common::bridge_instance::{CoreFields, StreamRegistry};
    /// let core = CoreFields::new(std::sync::Arc::new(
    ///     scp_transport::delete_token::UnavailableDeleteTokenStore,
    /// ));
    /// let registry: StreamRegistry<String, u8> = StreamRegistry::new(&core);
    /// assert!(registry.insert("key".to_owned(), 1));
    /// ```
    #[must_use = "a refused insert drops a stream the caller must report refused"]
    pub fn insert(&self, key: K, value: V) -> bool
    where
        K: Clone,
    {
        let removal = key.clone();
        self.entries.insert(key, value);
        let begun = self.closed.load(Ordering::SeqCst);
        if begun {
            self.entries.remove(&removal);
        }
        !begun
    }

    /// The entry under `key`, if registered.
    pub fn get<Q>(&self, key: &Q) -> Option<dashmap::mapref::one::Ref<'_, K, V>>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        self.entries.get(key)
    }

    /// Removes and returns the entry under `key`, if registered.
    pub fn remove<Q>(&self, key: &Q) -> Option<(K, V)>
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        self.entries.remove(key)
    }

    /// Whether an entry is registered under `key`.
    pub fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: std::borrow::Borrow<Q>,
        Q: Eq + std::hash::Hash + ?Sized,
    {
        self.entries.contains_key(key)
    }

    /// Whether no entry is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes every entry.
    pub fn clear(&self) {
        self.entries.clear();
    }
}

/// The code and message for a refused late registration.
///
/// A bridge returns them when [`StreamRegistry::insert`] refuses a stream or
/// streaming saga that the Supervisor had already opened. The code is
/// `SCP-CTX-2139`, because the refused operation had started. `saga_id` names
/// a streaming saga; `None` means an outlet stream.
#[must_use]
pub fn late_registration_refusal(saga_id: Option<&str>) -> (&'static str, String) {
    let message = saga_id.map_or_else(
        || {
            "outlet stream opened, then dropped unregistered: bridge shutdown began \
             before the bridge registered it"
                .to_owned()
        },
        |id| {
            format!(
                "streaming saga {id} started, then its receiver was dropped unregistered: \
                 bridge shutdown began before the bridge registered it"
            )
        },
    );
    (crate::error_codes::CTX_2139, message)
}

/// Registry backing [`CoreFields::register_borrower`] and
/// [`CoreFields::stop_borrowers`].
///
/// `closed` turns a register-versus-shutdown race into a decided outcome
/// instead of a lost registration: once [`CoreFields::stop_borrowers`] sets it,
/// a later [`CoreFields::register_borrower`] stops its argument immediately
/// rather than filing a `Weak` nothing will ever read.
/// The record of which node an instance's `Supervisor` transport is bound to,
/// and what that binding displaced.
///
/// `scp_ffi_common::server::wire_supervisor_to_node` writes it, and
/// `scp_ffi_common::server::stop_node` clears it, each while holding
/// [`CoreFields::node_binding`]. Those two functions are the only code that
/// calls [`TransportSlot::replace`] on a bridge `Supervisor`, so the slot's
/// provider and this record change together (construction.md §"Node start —
/// `NodeStartConfig`").
pub struct NodeBinding {
    /// The node the transport is bound to. `Weak`, so the record keeps no node
    /// alive past its handle.
    pub node: Weak<dyn InstanceBorrower>,
    /// The `Supervisor` transport slot the binding wrote.
    pub slot: Arc<TransportSlot>,
    /// The relay transport provider the binding put into `slot`.
    pub provider: Arc<dyn ContextTransportProvider>,
    /// The transport manager the binding installed on the instance.
    pub manager: Arc<scp_transport::TransportManager>,
    /// The provider `slot` held before the first binding in an unbroken run
    /// of bindings; [`TransportSlot::replace`] puts it back on stop.
    pub displaced_provider: Arc<dyn ContextTransportProvider>,
    /// The transport manager the instance held before that same binding.
    pub displaced_manager: Option<Arc<scp_transport::TransportManager>>,
}

impl NodeBinding {
    /// Returns whether the bound node is alive and has not stopped. A binding
    /// whose node was dropped, or stopped without the bridge clearing the
    /// record, is stale, and the next node start reclaims it.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.node.upgrade().is_some_and(|node| !node.stopped())
    }

    /// Returns whether this binding names `node`, compared by allocation
    /// address.
    #[must_use]
    pub fn is_for<B: InstanceBorrower + 'static>(&self, node: &Arc<B>) -> bool {
        self.node.as_ptr().cast::<()>() == Arc::as_ptr(node).cast::<()>()
    }
}

/// The set of relay URLs `manager` holds an adapter for.
fn relay_url_set(manager: &scp_transport::TransportManager) -> HashSet<String> {
    manager.relay_urls().into_iter().collect()
}

/// Returns whether `current` is the node transport `installed` names: both
/// hold adapters for the same set of relay URLs.
///
/// A resume rebuilds the instance's transport manager over the relay URLs
/// it held, so the rebuilt manager is a new `Arc` for the same node
/// transport, and an `Arc::ptr_eq` comparison would read it as a manager
/// another call installed. [`CoreFields::restore_transport`] and the stale
/// binding reclaim in `scp_ffi_common::server::wire_supervisor_to_node`
/// both decide through this function, so the two cannot disagree.
#[must_use]
pub fn same_node_transport(
    current: &scp_transport::TransportManager,
    installed: &scp_transport::TransportManager,
) -> bool {
    relay_url_set(current) == relay_url_set(installed)
}

#[derive(Default)]
struct BorrowerRegistry {
    /// Set by [`CoreFields::stop_borrowers`]. Never cleared: shutdown is a
    /// terminal transition.
    closed: bool,
    /// Live borrowers, pruned on every registration so an instance that starts
    /// many nodes over its lifetime does not grow this vector without bound.
    entries: Vec<Weak<dyn InstanceBorrower>>,
}

/// Maximum number of known contexts that can be registered in the discovery
/// registry. When this limit is reached, the oldest entry (by `last_seen`)
/// is evicted to make room for the new one. 10,000 is well beyond any
/// realistic per-device usage while preventing unbounded memory growth from
/// a misbehaving caller.
const MAX_KNOWN_CONTEXTS: usize = 10_000;

/// Maximum number of rate limit trackers. When this limit is reached, the
/// least-recently-inserted tracker is evicted to make room for the new one.
/// 1,000 concurrent identity DIDs per bridge instance is generous for any
/// single-process deployment.
const MAX_RATE_LIMITERS: usize = 1_000;

/// Maximum number of economy budget tracker entries. Budget trackers are
/// 1:1 with contexts and are bounded by context membership, so growth is
/// inherently limited in practice. This constant provides a hard ceiling
/// against any pathological caller. When at capacity and a new context ID
/// is requested, an ephemeral (non-persisted) tracker is used and a warning
/// is logged.
const MAX_ECONOMY_CONTEXTS: usize = 10_000;

/// Default sliding window duration for antispam velocity tracking (seconds).
/// Matches the spec section 19.7 example.
const ANTISPAM_DEFAULT_WINDOW_SECS: u64 = 60;

/// Metadata about a known context's relay presence.
///
/// Stored in the per-bridge [`CoreFields`]'s known-contexts registry so that context
/// discovery can probe relays for context activity. The relay is a dumb blob
/// store with no identity-to-context mapping, so the client must track which
/// routing IDs correspond to which contexts.
///
/// See SCP-213 and ADR-015 in `.docs/adrs/phase-3.md`.
#[derive(Debug, Clone)]
pub struct KnownContext {
    /// The context's routing ID (32-byte pseudonym for relay routing).
    pub routing_id: [u8; 32],
    /// The relay URL where this context's blobs are stored. `None` if no relay
    /// was connected at registration time.
    pub relay_url: Option<String>,
    /// The DID of the member who registered this known context.
    pub member_did: String,
    /// Unix timestamp (seconds) when this context was last seen active.
    pub last_seen: u64,
}

/// Bridge-agnostic core state shared by every FFI bridge.
///
/// Per-bridge concrete structs (`PyBridgeInstance`, `NapiBridgeInstance`,
/// `UniffiBridgeInstance`) embed one `CoreFields` and expose their own
/// bridge-specific fields (identity registry, UCAN registry, MCP registries,
/// custody registries, etc.). They implement the [`BridgeInstanceCore`]
/// trait so shared helpers can operate on `&dyn BridgeInstanceCore`.
///
/// The transitional `pub type BridgeInstance = CoreFields;` alias has been
/// deleted; per-bridge code references `CoreFields` directly via the
/// embedded `core` field on the concrete struct.
///
/// # No local DID on the container
///
/// `CoreFields` is infrastructure, not a protocol entity.
/// The authoritative local DID lives inside the `ContextManager`'s
/// `NodeMlsFactory`. `CoreFields` carries no DID of its own — it may
/// exist before any identity is created (to service DID resolution or
/// attestation verification for remote DIDs).
///
/// # Lifecycle
///
/// - Construction via [`CoreFields::new`] or [`CoreFields::with_persistence`]
///   allocates a fresh [`CoreFields::instance_id`], a fresh
///   [`CancellationToken`], and an empty [`JoinSet`].
/// - [`CoreFields::suspend`] disconnects transport and flushes snapshots but
///   leaves the instance alive for [`CoreFields::resume`].
/// - [`CoreFields::shutdown`] is a sync, infallible terminal operation
///   preserved for existing bridge call sites. For tasks that need a
///   bounded graceful shutdown, use
///   [`CoreFields::shutdown_core_async`]; it fires the cancellation token,
///   drains the `JoinSet` within the caller's deadline, aborts the rest,
///   and reports the outcome via [`ShutdownOutcome`].
///
/// # Invariants
///
/// - Once shut down, [`CoreFields::is_shutdown`] returns `true` permanently.
///   All bridge operations should check this flag and fail fast.
/// - The `Supervisor` reference is shared (`Arc`) and may outlive this
///   instance if cloned elsewhere. Shutdown does NOT drop or invalidate
///   the `Supervisor` — it is a signal to the bridge layer only.
pub struct CoreFields {
    /// Shared per-instance `Supervisor` — actor registry, saga
    /// coordinator, and query dispatcher.
    ///
    /// Stored in a `OnceLock` so that the per-bridge [`CoreFields`] (and
    /// thus the DID resolver slot it owns) can exist BEFORE the
    /// supervisor is constructed. The supervisor's underlying
    /// `ContextManager` (during the ADR-049 transition window) needs
    /// the real DID at construction time, but the DID is only known
    /// after `DidDht::create()` runs inside `identity_create`. Deferring
    /// the supervisor resolves this ordering.
    ///
    /// Accessors that expect a ready supervisor call
    /// [`supervisor`](Self::supervisor) / [`try_supervisor`](Self::try_supervisor)
    /// which return `None` when the supervisor hasn't been set yet.
    /// During steady-state operation, callers go through bridge
    /// functions that ensure `init_supervisor(real_did)` has been called
    /// first.
    ///
    /// ADR-049 commit 12c.9g.3 — replaces the previous twin
    /// `(context_manager: OnceLock<Arc<ContextManager>>, supervisor:
    /// Arc<Supervisor>)` slot pair with a single OnceLock-managed
    /// supervisor. The `ContextManager` (when constructed by the FFI
    /// layer) is attached internally by the supervisor builder before
    /// the supervisor reaches this slot; bridges no longer hold a
    /// distinct `Arc<ContextManager>`.
    supervisor: OnceLock<Arc<Supervisor>>,

    /// Whether this instance has been shut down permanently.
    ///
    /// Uses `SeqCst` ordering for cross-thread visibility. Once set to `true`,
    /// all subsequent bridge operations should return an error immediately.
    /// A shut-down instance cannot be resumed.
    shutdown: AtomicBool,

    /// Signalled by [`Self::restore_transport`] just before it takes the
    /// transport write lock, so a test can begin shutdown while the restore
    /// is past every check made before that lock.
    #[cfg(test)]
    restore_transport_lock_hook: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,

    /// Whether a shutdown closed the durable store, will never close it, or
    /// has not settled it yet, so a later shutdown call can report whether
    /// the store still holds its advisory lock without waiting on a close
    /// that cannot happen.
    durable_store_state: Arc<tokio::sync::watch::Sender<DurableStoreState>>,

    /// Whether this instance is currently suspended.
    ///
    /// Suspended instances have disconnected transport but retain their
    /// context state. `resume()` clears this flag — the caller must
    /// re-establish transport via `set_transport`. Suspension is intended
    /// for mobile app backgrounding.
    suspended: AtomicBool,

    /// Serializes the lifecycle transitions: [`Self::suspend`],
    /// [`Self::resume`] and [`Self::shutdown_core_async`] each hold it for
    /// their whole body. Each of them reads `suspended`, `shutdown` or the
    /// transport and acts on what it read across an `.await`, so two of them
    /// interleaving could leave the instance running without a transport, or
    /// report a flush failure after a shutdown succeeded.
    lifecycle: AsyncMutex<()>,

    /// Cancelled once, by the shutdown whose swap wins, before it waits for
    /// [`Self::lifecycle`]. A suspend or resume that holds or waits for the
    /// lock selects on it at every await, so it yields to the shutdown at
    /// once instead of running out its own deadline: the shutdown then never
    /// waits past its caller's deadline for a transition that the shutdown
    /// supersedes. Never rotated, because shutdown is terminal.
    transition_cancel: CancellationToken,

    /// How the shutdown's context-snapshot flush ended, set once the flush
    /// ends, so a shutdown the runtime interrupts after its flush still
    /// reports the flush ([`ShutdownError::Interrupted`]).
    shutdown_flush: OnceLock<ShutdownFlush>,

    // -----------------------------------------------------------------
    // Shared state — previously per-bridge OnceLock singletons
    // -----------------------------------------------------------------
    /// Transport manager for multi-relay support.
    ///
    /// Stores the real [`scp_transport::TransportManager`] with multi-relay
    /// fanout, per-context relay set assignment, suppression detection, and
    /// reliability scoring. Uses `RwLock` for infrequent writes (connect) and
    /// concurrent reads (probe/query). Wrapped in `Arc` so that NAPI bridge
    /// subscription tasks (which run in spawned async tasks) can hold a
    /// `Send`-compatible reference without keeping the `RwLock` guard alive
    /// across `.await` points. The manager records the relay URL of each
    /// adapter it holds ([`scp_transport::TransportManager::relay_urls`]), and
    /// [`Self::context_relay_urls`] reads that set under this lock, so the
    /// relay set a create records cannot name a relay the installed manager
    /// holds no adapter for.
    transport: RwLock<Option<Arc<scp_transport::TransportManager>>>,

    /// Instance-scoped transport selector (transparent QUIC↔WebSocket
    /// selection, spec §10.14.3 item 4; ADR-037).
    ///
    /// Owned per bridge instance (no globals) so its per-relay caches survive
    /// across connects: a QUIC-suppression set (a dead/blocked QUIC port is not
    /// re-probed every reconnect) and a `.well-known/scp` transports cache (the
    /// relay's advertised transports are fetched once per relay, not on every
    /// dial). Connect sites route through this selector's
    /// `select_and_connect_discovering*` methods so connect-time discovery
    /// feeds the QUIC-vs-WebSocket decision (spec §10.5.1) — closing the gap
    /// where a `None` advertised list always degraded to WebSocket.
    transport_selector: Arc<scp_transport::TransportSelector>,

    /// Where every relay connection this instance dials keeps the delete
    /// token of each PUBLISH it sends, until the blob's TTL ends (ADR-004
    /// operations 1 and 5). A bridge builds it over the storage under its
    /// protocol repository; an instance with no storage holds an
    /// [`UnavailableDeleteTokenStore`](scp_transport::delete_token::UnavailableDeleteTokenStore),
    /// which fails every PUBLISH and DELETE closed.
    delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>,

    /// Known context-to-relay mappings for discovery (SCP-213).
    ///
    /// Tracks contexts that have been created/joined locally, along with their
    /// routing IDs and relay URLs. This allows context discovery to probe
    /// relays for context activity even across process restarts (when combined
    /// with persistence, a future story). Uses `DashMap` for lock-free
    /// concurrent access.
    known_contexts: DashMap<String, KnownContext>,

    /// Rate limit tracker registry for invitation auto-accept, keyed by
    /// identity DID.
    ///
    /// Each identity has its own [`RateLimitTracker`] that persists across
    /// invitation evaluations. The tracker enforces the rate limit specified
    /// in the auto-accept policy. Uses `DashMap` for lock-free concurrent
    /// access.
    rate_limiters: DashMap<String, RateLimitTracker>,

    // -----------------------------------------------------------------
    // Economy state — previously per-bridge OnceLock singletons
    // -----------------------------------------------------------------
    /// Per-context member budget trackers for economic governance.
    ///
    /// Keyed by context ID. Created lazily on first access via
    /// [`Self::with_economy_budget`] / [`Self::with_economy_budget_mut`]. Budget trackers
    /// are NOT removed automatically when contexts are closed -- call
    /// [`Self::remove_economy_state`] for cleanup in long-running processes.
    economy_budgets: DashMap<String, MemberBudgetTracker>,

    /// Per-context antispam velocity trackers for economic governance.
    ///
    /// Keyed by context ID. Created lazily on first access with a default
    /// 60-second sliding window. The window duration matches the spec
    /// section 19.7 example.
    economy_antispam: DashMap<String, SenderVelocityTracker>,

    // -----------------------------------------------------------------
    // DID resolver — previously per-bridge OnceLock
    // -----------------------------------------------------------------
    /// Production DID resolver that delegates to
    /// `scp_identity::resolver::DidResolver` for full DID document validation
    /// (BEP44 signature verification, self-certification, sequence number
    /// tracking, caching).
    ///
    /// Initialized by [`Self::set_did_resolver`] when the identity layer is first
    /// set up. `None` until `identity_create` initializes it.
    ///
    /// See #311 for the unification design.
    did_resolver: OnceLock<Arc<IdentityBackedDidResolver>>,

    /// Shared DHT client backing the production DID resolver.
    ///
    /// Retained on the instance so that `identity_create` publishes freshly
    /// minted DID documents into the *same* [`FfiDhtClient`](crate::dht::FfiDhtClient) the resolver reads
    /// from. Without this, an identity's document is only registered in the local
    /// identity registry and is never resolvable via the resolver — so any code
    /// path that resolves the DID to verify a signature (UCAN validation,
    /// governance vote verification) fails with "unknown voter: cannot resolve
    /// public key for DID".
    ///
    /// Set by the same idempotent resolver-initialization path that calls
    /// [`Self::set_did_resolver`]; the resolver and this client are the same `Arc`.
    /// `None` until the identity layer is first set up.
    ///
    /// The shipped [`FfiDhtClient`](crate::dht::FfiDhtClient) is the real Mainline `PkarrDhtClient`; the
    /// in-memory arm exists only under `testing` (ADR-062 §Decision 1).
    dht_client: OnceLock<Arc<crate::dht::FfiDhtClient>>,

    /// The DID-resolution cache shared with the production DID resolver.
    ///
    /// Stored alongside [`Self::dht_client`] and the resolver itself (the SAME
    /// `Arc<DidCache>` the `DualLayerResolver` was built over). The resolver
    /// caches resolved documents with a multi-day TTL; when a locally held
    /// identity is mutated (key rotation, agent-key add/rotate/remove,
    /// migration) and its higher-sequence document is re-published into
    /// [`Self::dht_client`], the matching cache entry must be invalidated so the
    /// next resolution re-reads the fresh document instead of serving the
    /// stale, pre-mutation one. `None` until the identity layer is first set
    /// up.
    resolver_cache: OnceLock<Arc<scp_identity::cache::DidCache>>,

    /// Registered shutdown hooks for bridge-specific state cleanup.
    ///
    /// During the Phase 4 transition, each FFI bridge registers hooks that
    /// clear bridge-specific singletons (`PyO3` `FFI_BRIDGE_STATE`, MCP
    /// registries, etc.). Per-bridge concrete structs taking over in the
    /// follow-up commits replace most hooks with typed fields dropped in
    /// [`BridgeInstanceCore::bridge_specific_shutdown`].
    ///
    /// Hooks are called exactly once during `shutdown()` and then discarded.
    /// The `Mutex` is only locked during `shutdown()` and
    /// `register_shutdown_hook()` — no contention on the hot path.
    shutdown_hooks: Mutex<Vec<Box<dyn FnOnce() + Send>>>,

    // -----------------------------------------------------------------
    // Persistence — optional context state persistence provider
    // -----------------------------------------------------------------
    /// Optional persistence provider, forwarded from the `ContextManager`.
    ///
    /// When `Some`, `suspend()` and `shutdown_core_async()` await
    /// `Supervisor::flush_all_contexts` to persist context state before
    /// tearing down transport or destroying MLS groups. The provider
    /// reference is retained here so the bridge layer can pass it through
    /// `with_persistence()` at construction time and expose it via the
    /// [`persistence`](Self::persistence) accessor for bridge-specific
    /// restore logic.
    ///
    /// `Arc<dyn ...>` (rather than `Box<dyn ...>`) so the bridge layer can
    /// hand the same provider instance to both this mirror and the
    /// `ContextManager::with_persistence` constructor — SQLite-backed
    /// storage cannot open a second connection to the same database file
    /// at the same time, so we need to clone an `Arc`, not a `Box`.
    /// [`persistence_arc_clone`](Self::persistence_arc_clone) returns the
    /// clone.
    ///
    /// This is logically a mirror of the persistence configured on the
    /// `ContextManager` — the `ContextManager` owns the canonical reference;
    /// this field allows the bridge layer to use the same provider for
    /// bridge-level suspend/resume coordination without separate storage.
    persistence: Option<Arc<dyn ContextPersistence + Send + Sync>>,

    // -----------------------------------------------------------------
    // Relay URLs — for resume after suspend (multi-URL since #1678)
    // -----------------------------------------------------------------
    /// Every relay URL currently registered for reconnection after resume.
    /// This set is used only to reconnect; the relay set a create records is
    /// the installed manager's ([`Self::context_relay_urls`]).
    ///
    /// Bridges may connect to more than one relay simultaneously
    /// (`TransportManager` already supports multi-adapter routing). The
    /// `BridgeInstanceCore::resume` default body walks this set and reconnects
    /// each URL individually, so the set is the source of truth for "which
    /// relays does this bridge intend to be connected to".
    ///
    /// Populated via [`Self::add_relay_url`]. Entries removed via
    /// [`Self::remove_relay_url`] (explicit disconnect). Retrieved as a
    /// deduplicated snapshot via [`Self::pending_relay_urls`]. Preserved across
    /// `suspend()` / `resume()` cycles so callers can reconnect.
    /// Cleared in full by [`Self::shutdown_core_async`].
    relay_urls: Mutex<HashSet<String>>,

    // -----------------------------------------------------------------
    // Identity + async lifecycle
    // -----------------------------------------------------------------
    /// Monotonic per-instance identifier used for runtime handle-affinity
    /// checks. Allocated via [`next_instance_id`] at construction time.
    /// Never zero — [`UNSET_INSTANCE_ID`] marks "not attached to any
    /// instance" for handles constructed independently.
    instance_id: u64,

    /// Shutdown signal for async tasks owned by this instance.
    ///
    /// Fired by [`CoreFields::shutdown_core_async`] before draining the
    /// `JoinSet`. Tasks that want to exit cleanly `select!` on
    /// `cancel.cancelled()` alongside their usual work.
    cancel: CancellationToken,

    /// Cancellation signal scoped to the **current reconnect generation**
    /// — fired on [`Self::suspend`] and [`Self::shutdown_core_async`] so any in-flight
    /// [`Self::reconnect_transport_if_pending`] dial can drop its
    /// half-connected socket instead of completing against a torn-down
    /// instance (#1696).
    ///
    /// Rotated (old one cancelled, fresh one installed) on each
    /// `suspend()`. [`Self::reconnect_transport_if_pending`] clones the token
    /// once at entry and races each `NativeRelayAdapter::connect_sourced`
    /// against `token.cancelled()`. If suspend fires mid-dial, the
    /// `.await` resolves with the cancellation branch and the pending
    /// adapter future is dropped — the TCP/TLS socket teardown happens
    /// inside the adapter's own state machine rather than leaking out as
    /// an unowned `NativeRelayAdapter`.
    ///
    /// Wrapped in `Mutex` (not `RwLock`) because writes dominate the
    /// access pattern during `suspend()` and reads are cheap (a
    /// single `clone()` at the top of `reconnect_transport_if_pending`).
    reconnect_cancel: Mutex<CancellationToken>,

    /// In-flight async tasks owned by this instance. Accessed from async
    /// contexts, so wrapped in [`tokio::sync::Mutex`] rather than
    /// [`std::sync::Mutex`] (guards cross `.await` points during shutdown
    /// drain).
    tasks: AsyncMutex<JoinSet<()>>,

    // -----------------------------------------------------------------
    // Petname / handle / scope — #1549 Phase 4 PR 2 commit 2 (additive)
    // -----------------------------------------------------------------
    //
    // These three maps replace the global `OnceLock<Mutex<HashMap<...>>>`
    // singletons in `scp_ffi_common::petname_helpers`. The petname helpers
    // are migrated to use these fields in commit 7 (not this slice). Until
    // then the fields sit empty — adding them here (commit 1/2) establishes
    // the slot so downstream commits can migrate callers without re-touching
    // this struct.
    /// Per-identity petname maps. Keyed by owner DID (spec §3.7 — petnames
    /// are per-identity private state).
    petname_maps: Mutex<HashMap<String, PetnameMap>>,

    /// Per-context handle registries. Keyed by context ID (spec §22.3.1).
    handle_registries: Mutex<HashMap<String, HandleRegistry>>,

    /// Per-context scope registries. Keyed by context ID (spec §22.3.5,
    /// ADR-043). Separate from handle registries — scope entries and handle
    /// entries never share storage.
    scope_registries: Mutex<HashMap<String, ScopeRegistry>>,

    // -----------------------------------------------------------------
    // MCP stdio allowlist — per-instance
    // -----------------------------------------------------------------
    /// Per-instance MCP stdio command allowlist.
    ///
    /// Each `CoreFields` owns its own [`scp_mcp::allowlist::StdioAllowlist`]
    /// guarded by a `Mutex`. Migrated from a `OnceLock<Mutex<…>>` process
    /// singleton in `scp-mcp::allowlist` so that one bridge disabling
    /// enforcement (or extending the allow set) does not leak into another
    /// bridge's policy decisions (ADR-048 multi-instance neutrality).
    ///
    /// Lock-ordering rule: callers must NOT hold this guard while acquiring
    /// any other `CoreFields` lock. The allowlist guard is short-lived and
    /// only wraps the `validate_command` / `configure` / `disable_enforcement`
    /// / `reset` / `snapshot` calls — there is never a reason to nest.
    mcp_allowlist: Mutex<scp_mcp::allowlist::StdioAllowlist>,

    // -----------------------------------------------------------------
    // Storage borrowers — shutdown ordering (red-hat RED-1002)
    // -----------------------------------------------------------------
    /// Live components this instance started that borrow a resource this
    /// instance owns — today, every node a bridge's `node_start_*` path
    /// produced.
    ///
    /// [`BridgeInstanceCore::shutdown`] calls
    /// [`stop_borrowers`](Self::stop_borrowers) before
    /// [`BridgeInstanceCore::bridge_specific_shutdown`], so a node stops
    /// writing before a bridge closes its `SQLCipher` handle and drops an
    /// advisory `flock(2)`. See [`InstanceBorrower`] for why that order
    /// matters.
    borrowers: Mutex<BorrowerRegistry>,
    /// Which node this instance's `Supervisor` transport is bound to, if any.
    /// See [`NodeBinding`]. Lock order: this mutex before `transport` and
    /// `relay_urls`; no `.await` runs while it is held.
    node_binding: Mutex<Option<NodeBinding>>,
    /// Set once shutdown begins, by [`stop_borrowers`](Self::stop_borrowers)
    /// or by either shutdown transition, and never cleared. Every
    /// [`StreamRegistry`] built from this instance reads it on insert.
    stream_registration_closed: Arc<AtomicBool>,
    /// The push wake running on this instance, if any. Every
    /// [`handle_wake`](crate::push::handle_wake) on this instance runs
    /// through it, so overlapping wakes share one pull.
    wake_flight: crate::push::WakeFlight,
    /// The custody namespaces the live callback custody adapters of this
    /// instance hold (spec §17.3). Every adapter's records open through it,
    /// so a second load of one callback identity while the first adapter
    /// lives is refused.
    #[cfg(feature = "custody")]
    custody_namespaces: crate::custody_namespace::CustodyNamespaces,
    /// One update at a time per identity on this instance (spec §17.3):
    /// every operation that changes an identity's keys or document holds its
    /// DID's slot from its read through its install.
    identity_updates: crate::identity_update::IdentityUpdates,
}

impl CoreFields {
    /// The table of custody namespaces this instance's live callback custody
    /// adapters hold (spec §17.3).
    #[cfg(feature = "custody")]
    #[must_use]
    pub const fn custody_namespaces(&self) -> &crate::custody_namespace::CustodyNamespaces {
        &self.custody_namespaces
    }

    /// The per-DID update slots of this instance's identities (spec §17.3).
    #[must_use]
    pub const fn identity_updates(&self) -> &crate::identity_update::IdentityUpdates {
        &self.identity_updates
    }

    /// Creates a new `CoreFields` without a `Supervisor`.
    ///
    /// Initializes all shared state registries (transport, known contexts,
    /// rate limiters) as empty. Allocates a fresh [`CoreFields::instance_id`],
    /// a fresh [`CancellationToken`], and an empty [`JoinSet`]. The
    /// per-instance `Supervisor` is **unbound** — call
    /// [`set_supervisor`](Self::set_supervisor) once the identity has
    /// been created and the supervisor constructed with its providers
    /// (whose `NodeMlsFactory` carries the real local DID).
    ///
    /// Decoupling the supervisor from construction lets the FFI bridge
    /// initialize the DID resolver slot BEFORE any identity is known.
    /// That resolves the chicken-and-egg where the DID resolver lives
    /// inside `CoreFields` but the DID itself is generated by
    /// `DidDht::create()` which runs later. `CoreFields` itself never
    /// stores or tracks the DID — that is the `NodeMlsFactory`'s job.
    ///
    /// `delete_tokens` keeps the delete token of every PUBLISH this
    /// instance's relay connections send (ADR-004 operations 1 and 5).
    #[must_use]
    pub fn new(delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>) -> Self {
        Self {
            supervisor: OnceLock::new(),
            shutdown: AtomicBool::new(false),
            #[cfg(test)]
            restore_transport_lock_hook: Mutex::new(None),
            durable_store_state: Arc::new(tokio::sync::watch::Sender::new(
                DurableStoreState::Unsettled,
            )),
            suspended: AtomicBool::new(false),
            lifecycle: AsyncMutex::new(()),
            transition_cancel: CancellationToken::new(),
            shutdown_flush: OnceLock::new(),
            transport: RwLock::new(None),
            transport_selector: Arc::new(scp_transport::TransportSelector::new(Arc::clone(
                &delete_tokens,
            ))),
            delete_tokens,
            known_contexts: DashMap::new(),
            rate_limiters: DashMap::new(),
            economy_budgets: DashMap::new(),
            economy_antispam: DashMap::new(),
            did_resolver: OnceLock::new(),
            dht_client: OnceLock::new(),
            resolver_cache: OnceLock::new(),
            shutdown_hooks: Mutex::new(Vec::new()),
            persistence: None,
            relay_urls: Mutex::new(HashSet::new()),
            instance_id: next_instance_id(),
            cancel: CancellationToken::new(),
            reconnect_cancel: Mutex::new(CancellationToken::new()),
            tasks: AsyncMutex::new(JoinSet::new()),
            petname_maps: Mutex::new(HashMap::new()),
            handle_registries: Mutex::new(HashMap::new()),
            scope_registries: Mutex::new(HashMap::new()),
            mcp_allowlist: Mutex::new(scp_mcp::allowlist::StdioAllowlist::new_with_defaults()),
            borrowers: Mutex::new(BorrowerRegistry::default()),
            node_binding: Mutex::new(None),
            stream_registration_closed: Arc::new(AtomicBool::new(false)),
            wake_flight: crate::push::WakeFlight::default(),
            #[cfg(feature = "custody")]
            custody_namespaces: crate::custody_namespace::CustodyNamespaces::new(),
            identity_updates: crate::identity_update::IdentityUpdates::new(),
        }
    }

    /// Creates a new `CoreFields` pre-populated with a `Supervisor`.
    ///
    /// Convenience constructor for callers that already have a
    /// `Supervisor` (e.g., test fixtures, the NAPI/UniFFI
    /// `ensure_bridge_instance` helpers that lazily construct one with
    /// placeholder providers). Equivalent to [`new`](Self::new) followed
    /// by [`set_supervisor`](Self::set_supervisor).
    #[must_use]
    pub fn with_supervisor(
        supervisor: Arc<Supervisor>,
        delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>,
    ) -> Self {
        let instance = Self::new(delete_tokens);
        instance.set_supervisor(supervisor);
        instance
    }

    /// Creates a new `CoreFields` with a persistence provider but no
    /// `Supervisor`.
    ///
    /// Attaches a [`ContextPersistence`] provider. When provided,
    /// [`suspend`](Self::suspend) and
    /// [`shutdown_core_async`](Self::shutdown_core_async) will flush all
    /// context snapshots via
    /// [`Supervisor::flush_all_contexts`](scp_core::context::supervisor::Supervisor::flush_all_contexts)
    /// before tearing down transport or destroying MLS groups — but only
    /// after the supervisor itself has been set via
    /// [`set_supervisor`](Self::set_supervisor).
    ///
    /// The persistence provider should be the same one configured on the
    /// eventual `ContextManager` (typically constructed via
    /// `ContextManager::with_persistence` or the builder `.storage()` method).
    ///
    /// # Arguments
    ///
    /// - `persistence` — the persistence provider for bridge-level flush on
    ///   suspend/shutdown. Accepts `Box` for ergonomic call-site parity
    ///   with `ContextManager::with_persistence`; the box is upgraded to
    ///   `Arc` internally so
    ///   [`persistence_arc_clone`](Self::persistence_arc_clone) can hand
    ///   the same provider to downstream consumers.
    /// - `delete_tokens` — where this instance's relay connections keep
    ///   their PUBLISH delete tokens, over the same storage as `persistence`.
    #[must_use]
    pub fn with_persistence(
        persistence: Box<dyn ContextPersistence + Send + Sync>,
        delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>,
    ) -> Self {
        Self::with_persistence_arc(Arc::from(persistence), delete_tokens)
    }

    /// Creates a new `CoreFields` with a shared persistence provider.
    ///
    /// Variant of [`with_persistence`](Self::with_persistence) that accepts
    /// `Arc<dyn ContextPersistence + Send + Sync>` directly. Callers that
    /// need to hand the exact same provider to both this mirror and
    /// `ContextManager::with_persistence` must use this constructor to
    /// avoid opening two separate `SQLite` connections (one connection per
    /// `Box`) to the same database file.
    ///
    /// # Arguments
    ///
    /// - `persistence` — shared persistence provider.
    /// - `delete_tokens` — where this instance's relay connections keep
    ///   their PUBLISH delete tokens, over the same storage as `persistence`.
    #[must_use]
    pub fn with_persistence_arc(
        persistence: Arc<dyn ContextPersistence + Send + Sync>,
        delete_tokens: Arc<dyn scp_transport::delete_token::DeleteTokenStore>,
    ) -> Self {
        Self {
            supervisor: OnceLock::new(),
            shutdown: AtomicBool::new(false),
            #[cfg(test)]
            restore_transport_lock_hook: Mutex::new(None),
            durable_store_state: Arc::new(tokio::sync::watch::Sender::new(
                DurableStoreState::Unsettled,
            )),
            suspended: AtomicBool::new(false),
            lifecycle: AsyncMutex::new(()),
            transition_cancel: CancellationToken::new(),
            shutdown_flush: OnceLock::new(),
            transport: RwLock::new(None),
            transport_selector: Arc::new(scp_transport::TransportSelector::new(Arc::clone(
                &delete_tokens,
            ))),
            delete_tokens,
            known_contexts: DashMap::new(),
            rate_limiters: DashMap::new(),
            economy_budgets: DashMap::new(),
            economy_antispam: DashMap::new(),
            did_resolver: OnceLock::new(),
            dht_client: OnceLock::new(),
            resolver_cache: OnceLock::new(),
            shutdown_hooks: Mutex::new(Vec::new()),
            persistence: Some(persistence),
            relay_urls: Mutex::new(HashSet::new()),
            instance_id: next_instance_id(),
            cancel: CancellationToken::new(),
            reconnect_cancel: Mutex::new(CancellationToken::new()),
            tasks: AsyncMutex::new(JoinSet::new()),
            petname_maps: Mutex::new(HashMap::new()),
            handle_registries: Mutex::new(HashMap::new()),
            scope_registries: Mutex::new(HashMap::new()),
            mcp_allowlist: Mutex::new(scp_mcp::allowlist::StdioAllowlist::new_with_defaults()),
            borrowers: Mutex::new(BorrowerRegistry::default()),
            node_binding: Mutex::new(None),
            stream_registration_closed: Arc::new(AtomicBool::new(false)),
            wake_flight: crate::push::WakeFlight::default(),
            #[cfg(feature = "custody")]
            custody_namespaces: crate::custody_namespace::CustodyNamespaces::new(),
            identity_updates: crate::identity_update::IdentityUpdates::new(),
        }
    }

    /// The store of each context's last successful relay contact (ADR-029
    /// key `sync/{context_id}/last_relay_contact`): the installed
    /// supervisor's one store ([`Supervisor::relay_contact_store`]), which
    /// its durable providers derive from the instance's storage handle, so
    /// the bridge and the supervisor read and write one backend. `None`
    /// before a supervisor is installed; a caller that needs the key treats
    /// `None` as a failure and never substitutes a store.
    #[must_use]
    pub fn relay_contact_store(&self) -> Option<Arc<dyn scp_core::store::sync::RelayContactStore>> {
        self.supervisor
            .get()
            .map(|supervisor| supervisor.relay_contact_store())
    }

    /// Returns the monotonic identifier assigned to this instance at
    /// construction time.
    ///
    /// Handle types (`ContextHandle`, `Identity`, `TransportManager`, etc.)
    /// store this value and pass it to [`check_handle`](Self::check_handle)
    /// on entry so handles from a different instance are rejected with
    /// [`HandleAffinityError`].
    #[must_use]
    pub const fn instance_id(&self) -> u64 {
        self.instance_id
    }

    /// Returns a clone of the instance's [`CancellationToken`].
    ///
    /// Cheap: `CancellationToken` is an `Arc`-based cooperative signal.
    /// Long-running tasks spawned under this instance should select on
    /// the returned token alongside their normal work so
    /// [`shutdown_core_async`](Self::shutdown_core_async) can wake them
    /// before the deadline.
    #[must_use]
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Locks and returns the `JoinSet` owning this instance's async tasks.
    ///
    /// Callers should spawn new tasks with `set.spawn(...)`. The lock is
    /// async because shutdown holds it across a `.await` while draining.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let mut tasks = core.task_handle().await;
    /// tasks.spawn(async move { /* ... */ });
    /// ```
    pub async fn task_handle(&self) -> tokio::sync::MutexGuard<'_, JoinSet<()>> {
        self.tasks.lock().await
    }

    /// Emergency, non-blocking task cancellation for use from `Drop`.
    ///
    /// Drop must never block or `.await`, so the graceful
    /// [`Self::shutdown_core_async`] path is unavailable. This helper does the
    /// minimum safe cleanup:
    ///
    /// 1. Fires [`CancellationToken::cancel`] so any task `select!`ing on
    ///    `cancel_token()` exits cooperatively.
    /// 2. Attempts `JoinSet::abort_all` via a non-blocking `try_lock`. If
    ///    the lock is contended (some caller is mid-shutdown holding the
    ///    `JoinSet`), the abort is skipped — that caller will abort
    ///    anything outstanding itself, so there is nothing to do here.
    ///
    /// This is intentionally a best-effort emergency path. Callers that
    /// need deterministic, awaited shutdown MUST still call
    /// [`BridgeInstanceCore::shutdown`] with a timeout; `Drop` only catches
    /// the case where a caller dropped the bridge without ever awaiting
    /// `shutdown(timeout)` and would otherwise leak subscriptions, timers,
    /// and their captured `Arc<BridgeInstance>` references forever.
    ///
    /// # Cancellation propagation
    ///
    /// Tasks that hold a cloned `Arc<BridgeInstanceCore>` (or a concrete
    /// `Arc<NapiBridgeInstance>`, etc.) via capture will NOT be freed by
    /// token cancellation alone — the capture itself is what keeps the
    /// `Arc` live. They must honour the token by dropping their state
    /// once cancellation fires. `JoinSet::abort_all` is the hard guarantee:
    /// it cancels the task at the next `.await` point regardless of
    /// cooperation, which drops the captured `Arc` and permits the
    /// instance's final `Drop` to complete. Missing the lock here means
    /// we fall back to cooperative-only cancellation, which is strictly
    /// better than doing nothing.
    ///
    /// See ADR-048 (multi-instance SCP) for the full lifecycle contract.
    pub fn emergency_cancel_tasks(&self) {
        // Step 1: cooperative signal. Cheap, always safe.
        self.cancel.cancel();
        // Also cancel the reconnect-generation token so any in-flight
        // dial drops its half-open socket instead of completing against
        // a torn-down instance (mirrors `shutdown_core_async`).
        if let Ok(guard) = self.reconnect_cancel.lock() {
            guard.cancel();
        }
        // Step 2: hard signal. `try_lock` is non-blocking — if another
        // caller holds the JoinSet mid-shutdown, skip the abort rather
        // than risk deadlocking `Drop`. `abort_all` itself is a no-op
        // when the set is empty or every task has already finished.
        if let Ok(mut set) = self.tasks.try_lock() {
            set.abort_all();
        }
    }

    /// Checks that the supplied handle was issued by this instance.
    ///
    /// Handle types carry [`CoreFields::instance_id`] of the instance they
    /// belong to. At every FFI entry point that consumes a handle, the
    /// bridge layer calls `check_handle(handle.instance_id)` to reject
    /// cross-instance misuse (e.g., a handle created on `SCP` A being
    /// passed into `SCP` B).
    ///
    /// # Errors
    ///
    /// Returns [`HandleAffinityError`] if `handle_instance_id` does not
    /// equal [`CoreFields::instance_id`].
    pub const fn check_handle(&self, handle_instance_id: u64) -> Result<(), HandleAffinityError> {
        if handle_instance_id == self.instance_id {
            Ok(())
        } else {
            Err(HandleAffinityError::new(
                handle_instance_id,
                self.instance_id,
            ))
        }
    }

    /// Stores the shared `Supervisor` for this instance.
    ///
    /// Called by the FFI bridge's `init_supervisor*` family once the
    /// supervisor has been constructed (with the real DID passed
    /// directly into its `NodeMlsFactory` — the bridge
    /// [`CoreFields`] itself does not carry a DID). Subsequent calls
    /// are ignored with a warning (`OnceLock` guarantees single
    /// initialization).
    pub fn set_supervisor(&self, supervisor: Arc<Supervisor>) {
        if self.supervisor.set(supervisor).is_err() {
            tracing::warn!("set_supervisor called but Supervisor already set — ignoring");
        }
    }

    /// Returns the shared per-instance `Supervisor`, or `None` if not
    /// yet set.
    ///
    /// FFI query call sites route through
    /// [`Supervisor::dispatch_query`](scp_core::context::supervisor::Supervisor::dispatch_query)
    /// on the returned reference. Callers that need the supervisor must
    /// surface a typed error at the FFI boundary when this returns
    /// `None` (matches the `try_supervisor` lifecycle contract).
    #[must_use]
    pub fn supervisor(&self) -> Option<&Arc<Supervisor>> {
        self.supervisor.get()
    }

    /// Returns a reference to the persistence provider, if configured.
    ///
    /// `None` if this instance was created without persistence (via
    /// [`new`](Self::new)).
    #[must_use]
    pub fn persistence(&self) -> Option<&(dyn ContextPersistence + Send + Sync)> {
        // `Arc::as_ref` returns `&(dyn ContextPersistence + Send + Sync)`
        // directly — no intermediate Box/Deref.
        self.persistence.as_deref()
    }

    /// Returns a clone of the persistence `Arc`, if configured.
    ///
    /// Used by bridge constructors that want to hand the same provider
    /// instance to both this mirror and
    /// `ContextManager::with_persistence` — critical when the underlying
    /// backend (e.g. `SqliteStorage`) cannot tolerate multiple concurrent
    /// connections to the same database file.
    ///
    /// `None` if this instance was created without persistence.
    #[must_use]
    pub fn persistence_arc_clone(&self) -> Option<Arc<dyn ContextPersistence + Send + Sync>> {
        self.persistence.clone()
    }

    /// Returns a reference to the shared `Supervisor`, or `None` if
    /// not yet set.
    ///
    /// All callers must handle the `None` case explicitly — returning
    /// an appropriate lifecycle error at the FFI boundary (typically
    /// `CTX_2000` / "`Supervisor` not yet attached"). Callers that only
    /// touch [`CoreFields`]-owned state (transport, DID resolver, known
    /// contexts) can proceed without the supervisor.
    ///
    /// There is intentionally no panic-variant accessor: a missing
    /// `Supervisor` is a normal lifecycle state (bridge created for DID
    /// resolution before any identity exists; bridge after shutdown)
    /// and must not crash the host process.
    #[must_use]
    pub fn try_supervisor(&self) -> Option<&Arc<Supervisor>> {
        self.supervisor.get()
    }

    /// Returns whether a `Supervisor` has been set on this instance.
    #[must_use]
    pub fn has_supervisor(&self) -> bool {
        self.supervisor.get().is_some()
    }

    /// Returns a reference to the per-identity petname maps registry.
    ///
    /// Keyed by owner DID — each identity has its own [`PetnameMap`]
    /// (spec §3.7, petnames are per-identity private state). Used by the
    /// shared `petname_helpers` module to resolve address queries. Migrated
    /// from a process-global `OnceLock<Mutex<HashMap<...>>>` singleton in
    /// #1549 Phase 4 PR 2 commit 7.
    #[must_use]
    pub const fn petname_maps(&self) -> &Mutex<HashMap<String, PetnameMap>> {
        &self.petname_maps
    }

    /// Returns a reference to the per-context handle registries registry.
    ///
    /// Keyed by context ID (spec §22.3.1). Used by the shared
    /// `petname_helpers` module to resolve handle queries. Migrated from a
    /// process-global `OnceLock<Mutex<HashMap<...>>>` singleton in #1549
    /// Phase 4 PR 2 commit 7.
    #[must_use]
    pub const fn handle_registries(&self) -> &Mutex<HashMap<String, HandleRegistry>> {
        &self.handle_registries
    }

    /// Returns a reference to the per-context scope registries registry.
    ///
    /// Keyed by context ID (spec §22.3.5, ADR-043). Used by the shared
    /// `petname_helpers` module to resolve scope queries. Migrated from a
    /// process-global `OnceLock<Mutex<HashMap<...>>>` singleton in #1549
    /// Phase 4 PR 2 commit 7.
    #[must_use]
    pub const fn scope_registries(&self) -> &Mutex<HashMap<String, ScopeRegistry>> {
        &self.scope_registries
    }

    /// Returns a reference to the per-instance MCP stdio allowlist.
    ///
    /// Each `CoreFields` owns its own [`scp_mcp::allowlist::StdioAllowlist`]
    /// guarded by a `Mutex`. Bridge MCP transports must lock this mutex,
    /// call [`scp_mcp::allowlist::StdioAllowlist::validate_command`], and
    /// drop the guard before invoking `Command::new`. The bridge layer maps
    /// `PoisonError` to its own typed transport error.
    ///
    /// # Lock ordering
    ///
    /// Do NOT call any other `CoreFields` locking method (e.g.
    /// `petname_maps()`, `handle_registries()`, `with_transport`) while
    /// holding the allowlist guard — the guard is short-lived (one allowlist
    /// op only) and there is never a reason to nest.
    #[must_use]
    pub const fn mcp_allowlist(&self) -> &Mutex<scp_mcp::allowlist::StdioAllowlist> {
        &self.mcp_allowlist
    }

    /// Run a closure against the per-instance MCP stdio allowlist with the
    /// guard held for the duration of the call, then drop it.
    ///
    /// Bridges should prefer this helper to manual `mcp_allowlist().lock()`
    /// at every callsite — it centralizes the `PoisonError` handling and
    /// removes any chance of forgetting to drop the guard before doing
    /// non-allowlist work (FFI conversions, error mapping, etc.).
    ///
    /// Mirrors the typed-error shape of [`CoreFields::with_transport`]
    /// rather than the generic `Result<R, E>` form, so the helper composes
    /// uniformly across `CoreFields` and bridges map the typed error at the
    /// callsite via `?` and a small wrapper.
    ///
    /// Not on the [`BridgeInstanceCore`] trait because adding a generic
    /// method would break `dyn BridgeInstanceCore` — call as
    /// `self.core().with_mcp_allowlist(...)`.
    ///
    /// # Errors
    ///
    /// Returns [`AllowlistGuardError::Poisoned`] if the underlying mutex
    /// is poisoned. The closure is invoked exactly once when the lock
    /// acquires successfully.
    ///
    /// # Lock ordering
    ///
    /// Do NOT call any other `CoreFields` locking method while holding
    /// the allowlist guard — the guard is intended to be short-lived (one
    /// allowlist op only). See [`CoreFields::mcp_allowlist`].
    pub fn with_mcp_allowlist<T>(
        &self,
        f: impl FnOnce(&mut scp_mcp::allowlist::StdioAllowlist) -> T,
    ) -> Result<T, AllowlistGuardError> {
        let mut guard = self
            .mcp_allowlist
            .lock()
            .map_err(|_| AllowlistGuardError::Poisoned)?;
        Ok(f(&mut guard))
    }

    /// Whether this instance has been shut down permanently.
    ///
    /// Bridge operations should check this before proceeding and return
    /// an appropriate error if `true`.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// This instance's push wake flight (module doc of [`crate::push`]).
    pub(crate) const fn wake_flight(&self) -> &crate::push::WakeFlight {
        &self.wake_flight
    }

    /// Whether this instance is currently suspended (backgrounded).
    ///
    /// Suspended instances have disconnected transport but retain context
    /// state. Bridge operations that require transport should check this
    /// and return an appropriate error.
    #[must_use]
    pub fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::SeqCst)
    }

    /// Checks that the bridge instance is ready to service operations.
    ///
    /// Rejects both permanently shut-down and suspended instances. This is
    /// the single gatekeeper that all bridge `bridge_instance()` functions
    /// should call to enforce lifecycle state.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::AlreadyShutDown`] if the instance has been
    /// permanently shut down, or [`LifecycleError::Suspended`] if the
    /// instance is currently suspended.
    pub fn check_ready(&self) -> Result<(), LifecycleError> {
        if self.is_shutdown() {
            return Err(LifecycleError::AlreadyShutDown);
        }
        if self.is_suspended() {
            return Err(LifecycleError::Suspended);
        }
        Ok(())
    }

    /// Registers a shutdown hook for bridge-specific state cleanup.
    ///
    /// The hook is called exactly once during
    /// [`shutdown_core_async`](Self::shutdown_core_async)
    /// and then discarded. Hooks run in registration order after all
    /// `CoreFields`-owned state has been cleared.
    ///
    /// Intended for bridge-specific singletons that cannot be migrated into
    /// `CoreFields` due to crate dependency boundaries (e.g., `PyO3`
    /// `FFI_BRIDGE_STATE`, MCP server/client registries). Per-bridge
    /// concrete structs introduced in the follow-up commits of this PR
    /// should prefer owning those registries as typed fields and dropping
    /// them in [`BridgeInstanceCore::bridge_specific_shutdown`].
    ///
    /// If the internal `Mutex` is poisoned (a previous hook registration
    /// panicked while holding the lock), the hook is silently dropped and
    /// an error is logged.
    pub fn register_shutdown_hook(&self, hook: Box<dyn FnOnce() + Send>) {
        if self.is_shutdown() {
            // Already shut down — run the hook immediately since shutdown()
            // won't be called again. Wrap in catch_unwind for consistency
            // with shutdown()'s hook execution.
            tracing::warn!("hook registered after shutdown — running immediately");
            if let Err(_payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook)) {
                tracing::error!(
                    "post-shutdown hook panicked — bridge-specific cleanup may be incomplete"
                );
            }
            return;
        }
        // Re-check `is_shutdown` after acquiring the lock to close the
        // TOCTOU window between the check above and the push below. Without
        // this, a concurrent shutdown could drain and clear the hook vec
        // (inside `shutdown_core_async`) after we saw `is_shutdown() ==
        // false` but before our push, leaving the hook registered in a
        // vec that `shutdown()` has already finished with — so the hook
        // would never run. When that race happens, run the hook inline,
        // consistent with the fast-path above.
        match self.shutdown_hooks.lock() {
            Ok(mut hooks) => {
                if self.is_shutdown() {
                    drop(hooks);
                    tracing::warn!(
                        "shutdown raced with hook registration — running hook immediately"
                    );
                    if let Err(_payload) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook))
                    {
                        tracing::error!(
                            "post-shutdown hook panicked — bridge-specific cleanup \
                             may be incomplete"
                        );
                    }
                } else {
                    hooks.push(hook);
                }
            }
            Err(_) => {
                tracing::error!(
                    "shutdown_hooks mutex poisoned — hook not registered; \
                     bridge-specific cleanup may be incomplete on shutdown"
                );
            }
        }
    }

    /// Records `borrower` as a live user of a resource this instance owns.
    ///
    /// Every bridge node-start path registers whatever node it produced, so
    /// [`stop_borrowers`](Self::stop_borrowers) can stop that node before any
    /// bridge releases a `SQLCipher` handle. [`InstanceBorrower`] states why
    /// releasing first corrupts a database.
    ///
    /// Registration stores [`Weak`], so this call adds no ownership: a caller
    /// that drops its node handle leaves a dead entry, which a later
    /// registration prunes and which `stop_borrowers` skips.
    ///
    /// When [`stop_borrowers`](Self::stop_borrowers) already ran, this call
    /// stops `borrower` immediately instead of filing an entry nothing will
    /// read. That decides a race between a thread starting a node and a thread
    /// shutting an instance down: whichever order those two take, `borrower`
    /// ends up stopped.
    ///
    /// A poisoned registry `Mutex` is recovered via
    /// [`PoisonError::into_inner`], matching
    /// [`stop_borrowers`](Self::stop_borrowers): both critical sections only
    /// push to, prune, or take a `Vec`, so a poisoned guard still protects an
    /// intact registry, and skipping a registration would leave a node no
    /// shutdown can reach.
    pub fn register_borrower<B: InstanceBorrower + 'static>(&self, borrower: &Arc<B>) {
        let closed = {
            let mut registry = self
                .borrowers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if registry.closed {
                true
            } else {
                registry.entries.retain(|entry| entry.strong_count() > 0);
                registry
                    .entries
                    .push(Arc::downgrade(borrower) as Weak<dyn InstanceBorrower>);
                false
            }
        };
        if closed {
            borrower.stop();
        }
    }

    /// Removes `borrower` from this instance's borrower registry, matching by
    /// allocation address, and returns whether an entry was removed.
    ///
    /// A bridge's node start calls this after it stopped a node whose
    /// `Supervisor` wiring failed, so the instance no longer lists a node the
    /// caller never received (construction.md §"Node start —
    /// `NodeStartConfig`"). Recovers a poisoned `Mutex` for the reason
    /// [`register_borrower`](Self::register_borrower) gives.
    pub fn unregister_borrower<B: InstanceBorrower + 'static>(&self, borrower: &Arc<B>) -> bool {
        let target = Arc::as_ptr(borrower).cast::<()>();
        let mut registry = self
            .borrowers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let before = registry.entries.len();
        registry
            .entries
            .retain(|entry| entry.as_ptr().cast::<()>() != target);
        registry.entries.len() != before
    }

    /// Returns whether this instance's borrower registry lists `borrower`,
    /// matching by allocation address.
    #[must_use]
    pub fn has_borrower<B: InstanceBorrower + 'static>(&self, borrower: &Arc<B>) -> bool {
        let target = Arc::as_ptr(borrower).cast::<()>();
        self.borrowers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .any(|entry| entry.as_ptr().cast::<()>() == target)
    }

    /// Counts the live borrowers this instance's registry lists.
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub fn borrower_count(&self) -> usize {
        self.borrowers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .filter(|entry| entry.strong_count() > 0)
            .count()
    }

    /// Locks this instance's [`NodeBinding`] record.
    ///
    /// Recovers a poisoned `Mutex`: every critical section over the record
    /// replaces the whole `Option`, so a poisoned guard still holds a record
    /// that matches the `Supervisor` transport slot.
    pub fn node_binding(&self) -> std::sync::MutexGuard<'_, Option<NodeBinding>> {
        self.node_binding
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Stops every live borrower this instance recorded, and refuses later
    /// registrations by stopping them on arrival.
    ///
    /// [`BridgeInstanceCore::shutdown`] calls this first, so a node stops
    /// writing before the [`DurableStoreCloser`] closes a `SQLCipher` handle
    /// and drops an advisory `flock(2)`.
    ///
    /// Idempotent: a second call finds an empty entry list and stops nothing.
    /// Logs how many borrowers a caller had left running, which tells an
    /// operator whether `SCP.shutdown()` had nodes to stop or found them
    /// already stopped.
    /// Infallible: a poisoned `Mutex` is recovered via
    /// [`PoisonError::into_inner`], because a shutdown that skipped this step
    /// would leave a node writing to a closed database.
    pub fn stop_borrowers(&self) {
        let entries = {
            let mut registry = self
                .borrowers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            registry.closed = true;
            self.stream_registration_closed
                .store(true, Ordering::SeqCst);
            std::mem::take(&mut registry.entries)
        };
        let mut still_running = 0usize;
        for entry in entries {
            if let Some(borrower) = entry.upgrade() {
                if !borrower.stopped() {
                    still_running += 1;
                }
                borrower.stop();
            }
        }
        if still_running > 0 {
            tracing::info!(
                count = still_running,
                "shutdown stopped borrowers that a caller left running, before \
                 releasing what those borrowers write through"
            );
        }
    }

    /// Inserts `value` under `key` into `registry` through
    /// [`StreamRegistry::insert`], the registry's only insert, and returns
    /// whether the entry stayed registered. A call that discards the result
    /// does not compile under `deny(unused_must_use)`:
    ///
    /// ```compile_fail
    /// #![deny(unused_must_use)]
    /// use scp_ffi_common::bridge_instance::{CoreFields, StreamRegistry};
    /// let core = CoreFields::new(std::sync::Arc::new(
    ///     scp_transport::delete_token::UnavailableDeleteTokenStore,
    /// ));
    /// let registry: StreamRegistry<String, u8> = StreamRegistry::new(&core);
    /// core.insert_stream_entry(&registry, "key".to_owned(), 1);
    /// ```
    ///
    /// The same call compiles when it reads the result:
    ///
    /// ```
    /// #![deny(unused_must_use)]
    /// use scp_ffi_common::bridge_instance::{CoreFields, StreamRegistry};
    /// let core = CoreFields::new(std::sync::Arc::new(
    ///     scp_transport::delete_token::UnavailableDeleteTokenStore,
    /// ));
    /// let registry: StreamRegistry<String, u8> = StreamRegistry::new(&core);
    /// assert!(core.insert_stream_entry(&registry, "key".to_owned(), 1));
    /// ```
    #[must_use = "a refused insert drops a stream the caller must report refused"]
    pub fn insert_stream_entry<K, V>(
        &self,
        registry: &StreamRegistry<K, V>,
        key: K,
        value: V,
    ) -> bool
    where
        K: Eq + std::hash::Hash + Clone,
    {
        registry.insert(key, value)
    }

    /// Inserts `value` under `key` into `registry` through
    /// [`Self::insert_stream_entry`], and on refusal returns the code and
    /// message [`late_registration_refusal`] builds for `saga_id` (`None` for
    /// an outlet stream). Every bridge registers a started stream or streaming
    /// saga through this method.
    ///
    /// # Errors
    ///
    /// `(SCP-CTX-2139, message)` when shutdown began before the insert; the
    /// entry is dropped.
    pub fn register_or_refuse<K, V>(
        &self,
        registry: &StreamRegistry<K, V>,
        key: K,
        value: V,
        saga_id: Option<&str>,
    ) -> Result<(), (&'static str, String)>
    where
        K: Eq + std::hash::Hash + Clone,
    {
        if self.insert_stream_entry(registry, key, value) {
            Ok(())
        } else {
            Err(late_registration_refusal(saga_id))
        }
    }

    /// Suspends the bridge instance.
    ///
    /// - Flushes every context's snapshot to the configured persistence
    ///   provider (ADR-049 Decision 9)
    /// - Disconnects the relay (clears transport)
    /// - Keeps the instance alive but inactive (context state is preserved)
    /// - Intended for mobile app backgrounding
    ///
    /// After suspension, `is_suspended()` returns `true` and transport-dependent
    /// operations will fail. [`Self::resume`] clears the suspended flag and
    /// reconnects transport from the pending relay URLs.
    ///
    /// The flush runs on the caller's runtime: the `PyO3` bridge drives this
    /// method through its bridge wait, and napi-rs and `UniFFI` expose it as
    /// `async` (ADR-048, SCP as first-class multi-instance SDK object, the
    /// 2026-10-23 `suspend()` amendment).
    ///
    /// `deadline` bounds the whole call: the wait for a lifecycle transition
    /// already in progress, and the flush. The call holds the lifecycle lock
    /// for its whole body, so it never interleaves with [`Self::resume`],
    /// [`Self::shutdown_core_async`] or another `suspend`. A future dropped
    /// mid-flush leaves the instance running with its transport, as a failed
    /// flush does.
    ///
    /// Returns `Ok(())` without suspending once a shutdown has started: when
    /// the instance is already shut down, when a shutdown starts while this
    /// call waits for the lifecycle lock (including a wait that runs out its
    /// deadline after the shutdown started), and when a shutdown starts
    /// mid-flush, which cancels the flush. The shutdown supersedes the
    /// suspend and runs its own flush, so no storage failure is reported for
    /// the suspend.
    ///
    /// # Errors
    ///
    /// [`SuspendError::FlushFailed`] when a context's snapshot did not
    /// persist; [`SuspendError::DeadlineElapsed`] when the flush, or the wait
    /// for a transition in progress, did not finish within `deadline` and no
    /// shutdown had started;
    /// [`SuspendError::TransportLock`] when the transport lock is poisoned. On
    /// any error the instance stays running: `is_suspended()` returns
    /// `false`, and a failed flush leaves the transport connected. The
    /// unflushed actors stay dirty, so a retried `suspend` flushes them again.
    pub async fn suspend(&self, deadline: Duration) -> Result<(), SuspendError> {
        let start = tokio::time::Instant::now();
        let _transition = tokio::select! {
            biased;
            () = self.transition_cancel.cancelled() => return Ok(()),
            locked = tokio::time::timeout(deadline, self.lifecycle.lock()) => match locked {
                Ok(guard) => guard,
                // The shutdown swap precedes its cancel, so a wait that
                // expires between the two still reads the shutdown here.
                Err(_elapsed) if self.is_shutdown() => return Ok(()),
                Err(_elapsed) => return Err(SuspendError::DeadlineElapsed { deadline }),
            },
        };
        if self.is_shutdown() {
            return Ok(());
        }
        // Set flag FIRST to prevent new operations from starting between
        // flag check and transport teardown. The guard clears it again on
        // every exit that does not reach the end: an error return, or the
        // future dropped at an `.await`.
        self.suspended.store(true, Ordering::SeqCst);
        let revert = RevertSuspendOnDrop {
            suspended: &self.suspended,
            armed: true,
        };
        // #1696: cancel the current reconnect-generation token so any
        // in-flight `reconnect_transport_if_pending` dial wakes on the
        // cancellation branch and drops its half-connected adapter
        // instead of completing against a torn-down instance. Rotate to
        // a fresh token so a later `resume()` gets a clean cancellation
        // scope rather than inheriting the already-cancelled one.
        self.rotate_reconnect_cancel();
        // Flush every context snapshot before disconnecting transport. With
        // no Supervisor attached (suspend before any context operation ran),
        // no context exists, so nothing needs a flush.
        if let Some(supervisor) = self.supervisor.get() {
            let remaining = deadline.saturating_sub(start.elapsed());
            let flushed = tokio::select! {
                biased;
                () = self.transition_cancel.cancelled() => {
                    // A shutdown started mid-flush and waits for this lock.
                    // It flushes every context itself, so the suspend yields:
                    // the guard reverts the flag and the shutdown clears the
                    // transport.
                    tracing::debug!("suspend yielded to a shutdown mid-flush");
                    return Ok(());
                }
                flushed = tokio::time::timeout(remaining, supervisor.flush_all_contexts()) => flushed,
            };
            match flushed {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "suspend refused: a context snapshot did not persist");
                    return Err(SuspendError::FlushFailed(e));
                }
                Err(_elapsed) => {
                    tracing::warn!(
                        deadline_ms = deadline.as_millis(),
                        "suspend refused: the flush did not finish within the deadline"
                    );
                    return Err(SuspendError::DeadlineElapsed { deadline });
                }
            }
        }
        // The instance is not cleanly suspended if transport wasn't
        // cleared; the guard reverts the flag.
        self.clear_transport()
            .map_err(SuspendError::TransportLock)?;
        revert.disarm();
        tracing::debug!("bridge instance suspended");
        Ok(())
    }

    /// Cancels the current reconnect-generation token and installs a
    /// fresh one in its place (#1696).
    ///
    /// Lock is held only briefly — the cancellation itself is
    /// non-blocking (`CancellationToken::cancel()` is a relaxed
    /// `AtomicUsize` flip plus waker notification) and `take` +
    /// assignment are cheap.
    fn rotate_reconnect_cancel(&self) {
        let Ok(mut guard) = self.reconnect_cancel.lock() else {
            // Poisoned mutex — the previous holder panicked. Log and
            // move on; the stale token will still be cancelled (we can
            // still signal cancellation through a poisoned lock via
            // `PoisonError::into_inner`), but rotation is best-effort.
            tracing::warn!(
                "reconnect_cancel mutex poisoned — the stale token will remain; \
                 a subsequent resume() will fire against it"
            );
            return;
        };
        let old = std::mem::replace(&mut *guard, CancellationToken::new());
        old.cancel();
    }

    /// Returns a clone of the current reconnect-generation cancellation
    /// token (#1696). Callers select on this alongside their dial future
    /// so `suspend()` / `shutdown()` can drop half-connected sockets.
    #[must_use]
    pub fn reconnect_cancel_token(&self) -> CancellationToken {
        self.reconnect_cancel.lock().map_or_else(
            |poisoned| poisoned.into_inner().clone(),
            |guard| guard.clone(),
        )
    }

    /// Resumes a suspended bridge instance.
    ///
    /// Clears the suspended flag, reconnects transport from the pending relay
    /// URLs ([`Self::reconnect_transport_if_pending`]), then rehydrates the
    /// persisted contexts ([`Self::restore_all_persisted_contexts`]). The
    /// call holds the lifecycle lock for all three steps, so it never
    /// interleaves with [`Self::suspend`] or [`Self::shutdown_core_async`]:
    /// a resume that arrives during a suspend's flush runs after the suspend
    /// has cleared transport, and its reconnect installs the transport again.
    /// A shutdown that starts while the resume waits for the lock, reconnects
    /// or restores cancels it at that await, so the shutdown never waits on
    /// the resume past its own deadline.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::AlreadyShutDown`] if the instance has been
    /// permanently shut down, or a shutdown started before the resume
    /// finished; [`LifecycleError::ReconnectFailed`] when no
    /// pending relay reconnected. The suspended flag is already cleared when
    /// a reconnect fails.
    pub async fn resume(&self) -> Result<(), LifecycleError> {
        let _transition = tokio::select! {
            biased;
            () = self.transition_cancel.cancelled() => return Err(LifecycleError::AlreadyShutDown),
            guard = self.lifecycle.lock() => guard,
        };
        if self.is_shutdown() {
            return Err(LifecycleError::AlreadyShutDown);
        }
        self.suspended.store(false, Ordering::SeqCst);
        tracing::debug!("bridge instance resumed");
        tokio::select! {
            biased;
            () = self.transition_cancel.cancelled() => return Err(LifecycleError::AlreadyShutDown),
            reconnected = self.reconnect_transport_if_pending() => reconnected?,
        }
        tokio::select! {
            biased;
            () = self.transition_cancel.cancelled() => Err(LifecycleError::AlreadyShutDown),
            () = self.restore_all_persisted_contexts() => Ok(()),
        }
    }

    // -----------------------------------------------------------------
    // Transport accessors
    // -----------------------------------------------------------------

    /// Stores a pre-built `Arc<TransportManager>` (called after relay
    /// connect).
    ///
    /// The `Arc` allows async tasks (e.g., NAPI subscription) to clone the
    /// reference without keeping the `RwLock` guard alive across `.await`
    /// points.
    ///
    /// Replaces any previous transport manager.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the `RwLock` is poisoned, if the instance is
    /// suspended (lifecycle violation — call `resume()` first), or if the
    /// instance is shut down. The shutdown check runs under the transport
    /// write lock, and shutdown sets its flag before it clears the transport
    /// under that lock, so no manager stays installed on a shut-down
    /// instance.
    ///
    /// The reconnect set ([`Self::pending_relay_urls`]) is left as it is.
    pub fn set_transport(
        &self,
        manager: Arc<scp_transport::TransportManager>,
    ) -> Result<(), TransportLockError> {
        self.install_transport_inner(manager, false).map(drop)
    }

    /// Installs `manager`, replacing any previous transport manager, and
    /// makes the relays it holds an adapter for the bridge's whole reconnect
    /// set ([`Self::pending_relay_urls`]). The replaced manager's relays are
    /// no longer connected, so they leave the reconnect set in the same
    /// write-locked step that installs `manager`.
    ///
    /// # Errors
    ///
    /// As [`Self::set_transport`], plus [`TransportLockError::Poisoned`]
    /// when the reconnect-set mutex is poisoned.
    pub fn install_transport(
        &self,
        manager: Arc<scp_transport::TransportManager>,
    ) -> Result<(), TransportLockError> {
        self.install_transport_inner(manager, true).map(drop)
    }

    /// Installs `manager` as [`Self::install_transport`] does, and returns the
    /// manager it replaced, read under the same write lock.
    ///
    /// # Errors
    ///
    /// As [`Self::install_transport`].
    pub fn swap_transport(
        &self,
        manager: Arc<scp_transport::TransportManager>,
    ) -> Result<Option<Arc<scp_transport::TransportManager>>, TransportLockError> {
        self.install_transport_inner(manager, true)
    }

    /// Puts `previous` back in place of `installed`, the manager a node start
    /// put on this instance, and makes the relays `previous` holds the
    /// reconnect set.
    ///
    /// The instance still serves the node when its manager, or, while a
    /// suspend has cleared the manager, its reconnect set, names exactly the
    /// relays `installed` names; [`same_node_transport`] decides it, because
    /// a resume rebuilds the manager over the same URLs. Changes nothing when
    /// the instance is shut down or no longer
    /// serves the node. On a suspended instance it leaves the manager empty
    /// and sets the reconnect set, so a resume reconnects `previous`'s relays
    /// rather than the stopped node's relay. Recovers a poisoned lock,
    /// because each critical section here and in
    /// [`Self::install_transport`] replaces a whole value.
    #[allow(clippy::significant_drop_tightening)]
    pub fn restore_transport(
        &self,
        installed: &Arc<scp_transport::TransportManager>,
        previous: Option<Arc<scp_transport::TransportManager>>,
    ) {
        #[cfg(test)]
        {
            let hook = self
                .restore_transport_lock_hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            // A test that installed the hook waits on it; none that did not.
            if let Some(hook) = hook {
                hook.send(()).ok();
            }
        }
        let mut slot = self
            .transport
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        // Under the write lock, as in `install_transport_inner`.
        if self.is_shutdown() {
            return;
        }
        let mut pending = self
            .relay_urls
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let serves_node = slot.as_ref().map_or_else(
            || *pending == relay_url_set(installed),
            |current| same_node_transport(current, installed),
        );
        if !serves_node {
            return;
        }
        *pending = previous.as_deref().map(relay_url_set).unwrap_or_default();
        if slot.is_some() {
            *slot = previous;
        }
    }

    /// Installs `manager` as the installed transport. When `replace_pending`
    /// is set, the relays `manager` holds an adapter for also become the
    /// reconnect set; otherwise the reconnect set is left as it is, so a relay
    /// that failed to reconnect stays there for retry.
    #[allow(clippy::significant_drop_tightening)]
    fn install_transport_inner(
        &self,
        manager: Arc<scp_transport::TransportManager>,
        replace_pending: bool,
    ) -> Result<Option<Arc<scp_transport::TransportManager>>, TransportLockError> {
        if self.is_suspended() {
            return Err(TransportLockError::Rejected(
                "bridge instance is suspended — call resume() before setting transport".to_owned(),
            ));
        }
        let mut guard = self
            .transport
            .write()
            .map_err(|_| TransportLockError::Poisoned)?;
        // Checked under the write lock: shutdown sets its flag before it
        // clears the transport under this lock, so either this install sees
        // the flag or the shutdown's clear removes the manager it installed.
        if self.is_shutdown() {
            return Err(TransportLockError::Rejected(
                "bridge instance is shut down — a transport cannot be installed".to_owned(),
            ));
        }
        if replace_pending {
            let mut pending = self
                .relay_urls
                .lock()
                .map_err(|_| TransportLockError::Poisoned)?;
            *pending = manager.relay_urls().into_iter().collect();
        }
        Ok(guard.replace(manager))
    }

    /// Clears the transport manager (called on disconnect or suspend).
    ///
    /// Does **not** clear the stored relay URL — the URL is preserved so
    /// that callers can retrieve it after [`Self::resume`] and reconnect to the
    /// same relay. The relay URL is only cleared explicitly in
    /// [`Self::shutdown_core_async`] (after flush) or by the caller via an explicit
    /// disconnect flow.
    ///
    /// After this, relay-based operations will fail until a new transport
    /// manager is set.
    ///
    /// # Errors
    ///
    /// Returns `Err` if the `RwLock` is poisoned.
    #[allow(clippy::significant_drop_tightening)]
    pub fn clear_transport(&self) -> Result<(), TransportLockError> {
        let mut guard = self
            .transport
            .write()
            .map_err(|_| TransportLockError::Poisoned)?;
        *guard = None;
        Ok(())
    }

    /// Returns `true` if a transport manager has been set.
    #[must_use]
    pub fn has_transport(&self) -> bool {
        self.transport.read().is_ok_and(|guard| guard.is_some())
    }

    /// Returns this instance's transport selector for connect-time transparent
    /// QUIC↔WebSocket selection (spec §10.14.3 item 4; ADR-037).
    ///
    /// Connect sites route through the returned selector's
    /// `select_and_connect_discovering*` methods so the relay's advertised
    /// transports (`.well-known/scp`, spec §10.5.1) drive the QUIC-vs-WebSocket
    /// decision, and so the per-relay QUIC-suppression and well-known caches
    /// persist across connects/reconnects to the same relay.
    #[must_use]
    pub fn transport_selector(&self) -> Arc<scp_transport::TransportSelector> {
        Arc::clone(&self.transport_selector)
    }

    /// Registers `url` as a relay that this bridge intends to stay
    /// connected to, so that [`Self::pending_relay_urls`] returns the URL in
    /// subsequent reconnect attempts after [`Self::resume`]. Duplicate calls
    /// are idempotent because the underlying set deduplicates.
    ///
    /// This touches only the reconnect set. A relay joins the set a create
    /// records ([`Self::context_relay_urls`]) only when the installed manager
    /// holds an adapter for it, through [`Self::add_relay_adapter`] or an
    /// install.
    ///
    /// No-op after [`Self::shutdown_core_async`] — [`Self::pending_relay_urls`] is cleared on
    /// shutdown and we must not resurrect it by admitting a late writer.
    /// Without this guard, a concurrent `add_relay_url` racing with a
    /// shutdown-triggered `relay_urls.clear()` could leave a stale URL in
    /// the set that a subsequent `resume` would try to dial. The
    /// `is_shutdown()` check is performed twice — once fast-path before
    /// acquiring the lock, and once after — to close the TOCTOU window
    /// between the first check and the insert (symmetric with
    /// [`Self::register_shutdown_hook`]).
    ///
    /// If the `relay_urls` mutex is poisoned (a previous caller panicked
    /// while holding it), the URL is silently dropped and a warning is
    /// logged — a lost relay URL on resume is recoverable by the caller.
    pub fn add_relay_url(&self, url: String) {
        if self.is_shutdown() {
            return;
        }
        match self.relay_urls.lock() {
            Ok(mut guard) => {
                // Re-check `is_shutdown` after acquiring the lock to close
                // the TOCTOU window between the check above and the insert
                // below. Without this, a concurrent `shutdown()` could drain
                // and clear the `relay_urls` set (inside
                // `shutdown_core_async`) after we saw `is_shutdown() ==
                // false` but before our insert, leaving a stale URL in a
                // set that a subsequent `resume()` would try to dial.
                // Matches the symmetric re-check pattern in
                // [`register_shutdown_hook`].
                if self.is_shutdown() {
                    drop(guard);
                    return;
                }
                guard.insert(url);
            }
            Err(_) => {
                tracing::warn!("relay_urls mutex poisoned — relay URL not stored");
            }
        }
    }

    /// Adds `adapter`, connected to `relay_url`, to the installed transport
    /// manager, and registers `relay_url` for reconnection after resume.
    /// Returns the manager's adapter count after the add.
    ///
    /// When the add exceeds the manager's connection budget, the manager
    /// evicts its least recently used adapter, and that adapter's relay URL
    /// leaves [`Self::context_relay_urls`] with it
    /// ([`scp_transport::TransportManager::add_adapter`]). The evicted URL
    /// also leaves the reconnect set unless another adapter the manager still
    /// holds connects to the same relay, so a resume does not redial a relay
    /// the budget dropped. Both steps run under the transport write lock.
    ///
    /// After [`Self::shutdown_core_async`] the adapter is still added, and the reconnect
    /// set stays empty, as [`Self::add_relay_url`] keeps it.
    ///
    /// # Errors
    ///
    /// [`TransportLockError::NotInitialized`] when no manager is installed,
    /// [`TransportLockError::InUse`] when a subscription task holds the
    /// manager, and [`TransportLockError::Poisoned`] when the transport lock
    /// or the reconnect-set mutex is poisoned.
    #[allow(clippy::significant_drop_tightening)]
    pub fn add_relay_adapter(
        &self,
        relay_url: String,
        adapter: Box<dyn scp_transport::TransportAdapter>,
    ) -> Result<usize, TransportLockError> {
        let mut guard = self.transport.write().map_err(|_| {
            tracing::debug!("transport RwLock poisoned (a writer panicked)");
            TransportLockError::Poisoned
        })?;
        let arc = guard.as_mut().ok_or_else(|| {
            tracing::debug!("transport slot is empty — no transport_connect call");
            TransportLockError::NotInitialized
        })?;
        let strong_count = Arc::strong_count(arc);
        let manager = Arc::get_mut(arc).ok_or_else(|| {
            tracing::debug!(
                strong_count,
                "transport Arc has multiple holders — subscription task(s) holding references",
            );
            TransportLockError::InUse
        })?;
        let mut pending = self
            .relay_urls
            .lock()
            .map_err(|_| TransportLockError::Poisoned)?;
        let eviction = manager.add_adapter(relay_url.clone(), adapter);
        if let Some(outcome) = eviction.as_ref() {
            tracing::info!(
                evicted_relay_url = %outcome.evicted_relay_url,
                "connection budget evicted a relay from the installed transport"
            );
        }
        if !self.is_shutdown() {
            pending.insert(relay_url);
            if let Some(outcome) = eviction
                && !manager.relay_urls().contains(&outcome.evicted_relay_url)
            {
                pending.remove(&outcome.evicted_relay_url);
            }
        }
        Ok(manager.adapter_count())
    }

    /// Removes a single relay URL from the pending-reconnect set.
    ///
    /// Called by explicit transport disconnect paths (`transport_disconnect`)
    /// so that a subsequent `resume()` does not re-open a URL the caller
    /// intentionally walked away from.
    ///
    /// Silently no-ops if the URL is not registered or if the mutex is
    /// poisoned.
    pub fn remove_relay_url(&self, url: &str) {
        match self.relay_urls.lock() {
            Ok(mut guard) => {
                guard.remove(url);
            }
            Err(_) => {
                tracing::warn!("relay_urls mutex poisoned — relay URL not removed");
            }
        }
    }

    /// Returns a snapshot of every relay URL registered via
    /// [`Self::add_relay_url`] and not yet removed.
    ///
    /// After [`Self::suspend`] the set is preserved so the
    /// `BridgeInstanceCore::resume` default body can reconnect each relay. After
    /// [`Self::shutdown_core_async`] the set is empty.
    ///
    /// Returns an empty set if no URLs have been stored, if the instance
    /// has been shut down, or if the internal mutex is poisoned.
    #[must_use]
    pub fn pending_relay_urls(&self) -> HashSet<String> {
        self.relay_urls
            .lock()
            .ok()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Returns the bridge's relay set, sorted, as the relay set of a context
    /// the bridge creates: the creator's relays host the context (§5.12.3.1
    /// `relay_urls`, PUSH-025). The set is the installed transport manager's
    /// [`scp_transport::TransportManager::relay_urls`], read under the
    /// transport lock, and is empty when no manager is installed. A relay the
    /// manager evicted, or one left in [`Self::pending_relay_urls`] after a
    /// failed reconnect, is not in it.
    ///
    /// # Errors
    ///
    /// [`TransportLockError::Poisoned`] when the transport lock is poisoned,
    /// so a create fails instead of recording a relay set it cannot vouch
    /// for.
    pub fn context_relay_urls(&self) -> Result<Vec<String>, TransportLockError> {
        Ok(self
            .transport
            .read()
            .map_err(|_| TransportLockError::Poisoned)?
            .as_ref()
            .map(|manager| manager.relay_urls())
            .unwrap_or_default())
    }

    /// Returns `true` if any relay URL is currently registered.
    #[must_use]
    pub fn has_pending_relay_urls(&self) -> bool {
        self.relay_urls.lock().is_ok_and(|guard| !guard.is_empty())
    }

    /// Dials every URL in `urls` on its own [`scp_transport::TransportManager`]
    /// and returns it without installing it, with the first dial failure.
    ///
    /// Each URL is dialed in parallel with source `Explicit`, the
    /// platform-default transport profile, and a 5-second per-URL bound
    /// (`RECONNECT_PER_URL_TIMEOUT`, red-hat RED-1003), so one slow or
    /// attacker-controlled relay cannot stall the others. `cover` selects
    /// whether each adapter starts cover traffic: the resume reconnect passes
    /// [`CoverTraffic::FromProfile`](scp_transport::native::adapter::CoverTraffic::FromProfile),
    /// and the push-wake pull passes
    /// [`CoverTraffic::Off`](scp_transport::native::adapter::CoverTraffic::Off)
    /// because it publishes nothing (ADR-025 criterion 4). `budget` sizes the
    /// manager: [`DialBudget::DialSet`] holds every URL, and
    /// [`DialBudget::Profile`] may evict; an evicted URL is listed in
    /// [`DialedRelays::failed`].
    ///
    /// Every dial races the current reconnect-generation cancellation token,
    /// which `suspend()` rotates and `shutdown()` cancels. A cancel
    /// mid-dial aborts every in-flight connect, so no half-open socket
    /// outlives the call; a cancel after the last dial drops the connected
    /// adapters. Adapters are registered sorted by URL, so the manager's
    /// adapter order does not depend on network timing.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::ReconnectFailed`] with an empty `url` when the
    /// cancellation token fires during or after the dials. Per-URL failures
    /// and dial-task panics do not fail the call: the first one is returned
    /// in [`DialedRelays::first_failure`], and each URL in
    /// [`DialedRelays::failed`].
    pub async fn dial_relays(
        &self,
        urls: Vec<String>,
        cover: scp_transport::native::adapter::CoverTraffic,
        budget: DialBudget,
    ) -> Result<DialedRelays, LifecycleError> {
        let manager = match budget {
            DialBudget::Profile => scp_transport::TransportManager::builder(),
            DialBudget::DialSet => {
                scp_transport::TransportManager::with_connection_budget(urls.len())
            }
        };
        // A panicked dial task loses its URL; every URL with no result is
        // listed as failed after the join.
        let mut unanswered: std::collections::BTreeSet<String> = urls.iter().cloned().collect();
        let cancel = self.reconnect_cancel_token();
        let mut join_set = spawn_dials(urls, cover, &self.delete_tokens);
        let mut results: Vec<(String, Result<_, _>)> = Vec::new();
        // The first panic seeds `first_failure`, so a set whose every dial
        // task panicked (empty `results`) is not read as a silent success.
        let mut first_failure: Option<LifecycleError> = None;
        let mut any_task_panicked = false;
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => {
                    tracing::debug!(
                        "dial_relays: cancelled mid-dial — aborting in-flight connects"
                    );
                    join_set.abort_all();
                    while join_set.join_next().await.is_some() {}
                    return Err(LifecycleError::ReconnectFailed {
                        url: String::new(),
                        reason:
                            "reconnect suspended during reconnect — caller invoked suspend()/shutdown() while dials were in flight"
                                .to_owned(),
                    });
                }
                next = join_set.join_next() => {
                    match next {
                        None => break,
                        Some(Ok(pair)) => results.push(pair),
                        Some(Err(join_err)) => {
                            any_task_panicked = true;
                            tracing::warn!(
                                error = %join_err,
                                "dial_relays: spawned task panicked — \
                                 ignoring this URL for this dial"
                            );
                            if first_failure.is_none() {
                                first_failure = Some(LifecycleError::ReconnectFailed {
                                    url: String::new(),
                                    reason: format!(
                                        "spawned reconnect task panicked: {join_err}"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
        for (url, _) in &results {
            unanswered.remove(url);
        }
        let mut failed = std::collections::BTreeMap::new();
        for url in unanswered {
            failed.insert(url, "the dial task panicked".to_owned());
        }
        let manager = register_dialed(manager, results, &mut first_failure, &mut failed);
        // A cancel after the last dial means these adapters belong to
        // a cancelled generation. Dropping `manager` drops each adapter, whose
        // `Drop` cancels its cover-traffic and heartbeat tasks and closes the
        // socket.
        if cancel.is_cancelled() {
            tracing::debug!(
                "dial_relays: cancelled after dialing — dropping {} connected adapter(s)",
                manager.adapter_count()
            );
            drop(manager);
            return Err(LifecycleError::ReconnectFailed {
                url: String::new(),
                reason:
                    "reconnect suspended during reconnect — caller invoked suspend()/shutdown() before install"
                        .to_owned(),
            });
        }
        Ok(DialedRelays {
            manager,
            first_failure,
            any_task_panicked,
            failed,
        })
    }

    /// Reconnects every pending relay URL registered via [`Self::add_relay_url`].
    ///
    /// Dials the deduplicated snapshot from [`Self::pending_relay_urls`]
    /// through [`Self::dial_relays`] with cover traffic from the profile, and
    /// installs the resulting manager, leaving the reconnect set as it was.
    /// Called from the `BridgeInstanceCore::resume` default body after the
    /// core flag flip.
    ///
    /// Collects every failure and returns the first as
    /// [`LifecycleError::ReconnectFailed`] so the caller sees a real error.
    /// Successfully-reconnected URLs remain in the pending set — the caller
    /// is free to retry a failing URL directly via `transport_connect`.
    ///
    /// No-ops when the pending set is empty (e.g. a bridge that never
    /// connected a relay in the first place, or a test-only resume cycle).
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::ReconnectFailed`] carrying the first URL
    /// that failed plus a redacted reason. Shutdown state short-circuits
    /// with [`LifecycleError::AlreadyShutDown`] rather than attempting
    /// reconnects against a torn-down instance.
    ///
    /// When reconnect was cancelled by a concurrent `suspend()` /
    /// `shutdown()`, the `reason` field explicitly states "suspended
    /// during reconnect" (empty `url`) so callers can distinguish a
    /// suspend race from a dial / TLS / handshake failure. Non-cancel
    /// failures carry the underlying connect error verbatim.
    pub async fn reconnect_transport_if_pending(&self) -> Result<(), LifecycleError> {
        if self.is_shutdown() {
            return Err(LifecycleError::AlreadyShutDown);
        }
        let urls = self.pending_relay_urls();
        if urls.is_empty() {
            return Ok(());
        }
        let DialedRelays {
            manager,
            mut first_failure,
            any_task_panicked,
            failed: _,
        } = self
            .dial_relays(
                urls.into_iter().collect(),
                scp_transport::native::adapter::CoverTraffic::FromProfile,
                DialBudget::Profile,
            )
            .await?;
        let connected_count = manager.adapter_count();
        // Only install the manager if at least one adapter is registered —
        // installing an empty manager would make later relay operations fail
        // with a confusing "no adapters" error instead of the clearer
        // "reconnect failed" we surface below.
        let install_failed = if connected_count > 0 {
            // The installed manager holds only the relays that reconnected;
            // a failed relay stays in the reconnect set for retry.
            if let Err(e) = self.set_transport(Arc::new(manager)) {
                tracing::warn!(
                    error = %e,
                    "reconnect_transport_if_pending: transport install failed after successful reconnects"
                );
                if first_failure.is_none() {
                    first_failure = Some(LifecycleError::ReconnectFailed {
                        url: String::new(),
                        reason: e.to_string(),
                    });
                }
                true
            } else {
                false
            }
        } else {
            // No adapters connected — nothing installed, no install failure
            // to distinguish from dial/panic failures.
            false
        };
        // If at least one adapter actually landed in the transport manager,
        // report success: the caller would otherwise see `Err` but observe
        // a working transport, and a retry would duplicate the already-open
        // sockets. A panic inside a spawned reconnect task is a real defect
        // (uncaught `unwrap`, assertion failure, OOM) and is promoted to
        // `tracing::error!` with a structured `panicked` field so log-based
        // alerting can page on it. Plain per-URL dial failures (network
        // refused, timeout) stay at `tracing::warn!` — those are routine
        // and recoverable on the next reconnect cycle. If the install
        // itself failed, we keep the error so the caller can distinguish
        // "nothing landed" from "transport live with some losses".
        if connected_count > 0 && !install_failed {
            if let Some(err) = first_failure.as_ref() {
                if any_task_panicked {
                    tracing::error!(
                        error = %err,
                        connected_count,
                        panicked = true,
                        "reconnect_transport_if_pending: partial success — transport installed \
                         with {connected_count} adapter(s); at least one reconnect task \
                         PANICKED — investigate the backtrace, the bridge is usable but a \
                         reconnect path is throwing"
                    );
                } else {
                    tracing::warn!(
                        error = %err,
                        connected_count,
                        panicked = false,
                        "reconnect_transport_if_pending: partial success — transport installed \
                         with {connected_count} adapter(s); some dials failed but the bridge \
                         is usable"
                    );
                }
            }
            return Ok(());
        }
        first_failure.map_or(Ok(()), Err)
    }

    /// Rehydrates every context that was persisted before the most recent
    /// `suspend()`/`shutdown()` cycle — see
    /// `Supervisor::restore_all_contexts`.
    ///
    /// Called from the `BridgeInstanceCore::resume` default body after
    /// [`Self::reconnect_transport_if_pending`] (concrete bridges MUST NOT
    /// override `resume`). No-ops silently when:
    /// - No `ContextManager` is attached yet (the bridge hasn't seen its
    ///   first `identity_create` / `context_create`).
    ///
    /// Routes through `Supervisor::restore_on_startup` (ADR-049),
    /// which restores contexts BEFORE the durable saga-journal replay in the
    /// §17.16.4-required restore-then-replay order — so a process restart
    /// rehydrates contexts and then reconciles any crash-orphaned saga journal
    /// entries on the same startup pass, with each recovery arm driving a
    /// now-resident participant (the cross-context caller reversal is delivered
    /// and the journal reaches terminal-`Aborted` with the refund applied).
    ///
    /// Errors from the manager itself are logged but not propagated —
    /// restore is a best-effort rehydration. A caller that needs failure
    /// visibility calls `Supervisor::restore_on_startup` directly.
    pub async fn restore_all_persisted_contexts(&self) {
        // Supervisor restores contexts and then replays the saga journal when a
        // manager is attached, and returns `Err(ContextError::NotInitialized)`
        // otherwise. Both the no-supervisor path (instance has no supervisor
        // wired yet) and the "no persistence provider configured" path are
        // expected for ephemeral bridges and log at debug; a genuine
        // saga-journal load failure after a successful restore is a real fault
        // and logs at warn.
        let Some(supervisor) = self.supervisor.get() else {
            tracing::debug!("restore_all_persisted_contexts: skipped (no Supervisor attached yet)");
            return;
        };
        match supervisor.restore_on_startup().await {
            Ok(restored) => {
                tracing::debug!(
                    count = restored.len(),
                    "restore_all_persisted_contexts: rehydrated contexts after resume"
                );
            }
            Err(
                e @ (scp_core::context::ContextError::NotInitialized(_)
                | scp_core::context::ContextError::PersistenceFailed(_)),
            ) => {
                // `no persistence provider configured` (`PersistenceFailed`) is
                // the expected path for ephemeral bridges; `NotInitialized` (no
                // ContextManager attached to the supervisor) is likewise an
                // expected no-op — the bridge hasn't seen its first
                // identity_create / context_create. Log at debug.
                tracing::debug!(
                    error = %e,
                    "restore_all_persisted_contexts: skipped (no-op is expected when persistence is not configured or no supervisor is attached)"
                );
            }
            Err(e) => {
                // A genuine recovery failure (e.g. a saga-journal load error
                // surfaced by the replay leg after a successful restore) is a
                // real fault, not an expected ephemeral no-op — surface it at
                // warn so operators see it.
                tracing::warn!(
                    error = %e,
                    "restore_all_persisted_contexts: startup recovery failed (saga-journal replay or context restore error)"
                );
            }
        }
    }

    /// Returns an `Arc` clone of the current transport manager, if one exists.
    ///
    /// Used by NAPI `context_subscribe` which needs to move the manager
    /// reference into an async task that outlives any lock guard.
    ///
    /// # Errors
    ///
    /// Returns `TransportLockError::Poisoned` if the lock is poisoned.
    pub fn get_transport_arc(
        &self,
    ) -> Result<Option<Arc<scp_transport::TransportManager>>, TransportLockError> {
        let guard = self
            .transport
            .read()
            .map_err(|_| TransportLockError::Poisoned)?;
        Ok(guard.as_ref().map(Arc::clone))
    }

    /// Executes a closure with a read reference to the `TransportManager`.
    ///
    /// # Errors
    ///
    /// Returns `TransportLockError::Poisoned` if the lock is poisoned,
    /// or `TransportLockError::NotInitialized` if no transport manager has
    /// been set.
    #[allow(clippy::significant_drop_tightening)]
    pub fn with_transport<T>(
        &self,
        f: impl FnOnce(&scp_transport::TransportManager) -> T,
    ) -> Result<T, TransportLockError> {
        let guard = self.transport.read().map_err(|_| {
            tracing::debug!("transport RwLock poisoned (a writer panicked)");
            TransportLockError::Poisoned
        })?;
        let manager = guard.as_deref().ok_or_else(|| {
            tracing::debug!("transport slot is empty — no transport_connect call");
            TransportLockError::NotInitialized
        })?;
        Ok(f(manager))
    }

    // -----------------------------------------------------------------
    // Known contexts accessors
    // -----------------------------------------------------------------

    /// Returns a reference to the known-contexts `DashMap`.
    ///
    /// **Prefer the typed accessors** ([`Self::register_known_context`],
    /// [`Self::remove_known_context`], [`Self::all_known_contexts`],
    /// [`Self::known_contexts_for_member`], [`Self::known_context_count`],
    /// [`Self::has_known_context`]) which enforce capacity limits. Direct
    /// mutation via this reference bypasses capacity enforcement.
    #[must_use]
    pub const fn known_contexts(&self) -> &DashMap<String, KnownContext> {
        &self.known_contexts
    }

    /// Returns the number of known contexts in the discovery registry.
    #[must_use]
    pub fn known_context_count(&self) -> usize {
        self.known_contexts.len()
    }

    /// Returns whether the given context ID is in the discovery registry.
    #[must_use]
    pub fn has_known_context(&self, context_id: &str) -> bool {
        self.known_contexts.contains_key(context_id)
    }

    /// Registers a known context in the discovery registry.
    ///
    /// Overwrites any existing entry for the same context ID (idempotent).
    /// When the registry is at capacity ([`MAX_KNOWN_CONTEXTS`]), evicts the
    /// oldest entry (by `last_seen` timestamp) before inserting.
    ///
    /// Note: Under concurrent registration, the cap may be temporarily exceeded
    /// by up to `num_threads - 1` entries. This is bounded and benign.
    pub fn register_known_context(&self, context_id: &str, known: KnownContext) {
        // If this context_id already exists, it's an overwrite — no eviction needed.
        if !self.known_contexts.contains_key(context_id)
            && self.known_contexts.len() >= MAX_KNOWN_CONTEXTS
        {
            // Find the entry with the smallest (oldest) last_seen timestamp.
            if let Some(oldest) = self
                .known_contexts
                .iter()
                .min_by_key(|entry| entry.value().last_seen)
            {
                let oldest_key = oldest.key().clone();
                drop(oldest);
                self.known_contexts.remove(&oldest_key);
                tracing::debug!(
                    evicted_context_id = %oldest_key,
                    capacity = MAX_KNOWN_CONTEXTS,
                    "evicted oldest known context to make room for new registration"
                );
            }
        }
        self.known_contexts.insert(context_id.to_owned(), known);
    }

    /// Registers a known context whose `relay_url` is the first entry of the
    /// runtime's stored relay set for `context_id` (§5.12.3.1 `relay_urls`,
    /// PUSH-025), read through
    /// [`Supervisor::context_relay_urls`](scp_core::context::supervisor::Supervisor::context_relay_urls).
    ///
    /// `relay_url` is `None` when no supervisor is bound, the context's actor
    /// does not answer, or the stored set is empty.
    pub async fn register_known_context_from_runtime(
        &self,
        context_id: &str,
        routing_id: [u8; 32],
        member_did: String,
        last_seen: u64,
    ) {
        let relay_url = match self.supervisor() {
            Some(sup) => sup
                .context_relay_urls(context_id)
                .await
                .and_then(|urls| urls.into_iter().next()),
            None => None,
        };
        self.register_known_context(
            context_id,
            KnownContext {
                routing_id,
                relay_url,
                member_did,
                last_seen,
            },
        );
    }

    /// Removes a known context from the discovery registry.
    pub fn remove_known_context(&self, context_id: &str) {
        self.known_contexts.remove(context_id);
    }

    /// Returns all known contexts from the discovery registry.
    #[must_use]
    pub fn all_known_contexts(&self) -> Vec<(String, KnownContext)> {
        self.known_contexts
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect()
    }

    /// Returns known contexts where the given DID is the registered member.
    #[must_use]
    pub fn known_contexts_for_member(&self, member_did: &str) -> Vec<(String, KnownContext)> {
        self.known_contexts
            .iter()
            .filter(|entry| entry.value().member_did == member_did)
            .map(|entry| (entry.key().clone(), entry.value().clone()))
            .collect()
    }

    // -----------------------------------------------------------------
    // Rate limiter accessors
    // -----------------------------------------------------------------

    /// Returns a reference to the rate-limiters `DashMap`.
    ///
    /// **Prefer [`Self::with_rate_limit_tracker`]** which enforces capacity limits.
    /// Direct mutation via this reference bypasses capacity enforcement.
    #[must_use]
    pub const fn rate_limiters(&self) -> &DashMap<String, RateLimitTracker> {
        &self.rate_limiters
    }

    /// Returns the number of rate limit trackers in the registry.
    #[must_use]
    pub fn rate_limiter_count(&self) -> usize {
        self.rate_limiters.len()
    }

    /// Executes a closure with a mutable reference to the rate limit tracker
    /// for the given identity DID, creating a default tracker if none exists.
    ///
    /// When the registry is at capacity ([`MAX_RATE_LIMITERS`]) and the
    /// requested DID does not already have a tracker, the oldest (first)
    /// entry is evicted to make room. This ensures rate limiting always has
    /// persistent history — an evicted tracker loses its window state, but
    /// rate limit bypass requires evicting and re-creating the same DID
    /// repeatedly, which is itself a detectable attack pattern.
    ///
    /// Note: Under concurrent creation, the cap may be temporarily exceeded
    /// by up to `num_threads - 1` entries. This is bounded and benign.
    pub fn with_rate_limit_tracker<F, T>(&self, identity_did: &str, f: F) -> T
    where
        F: FnOnce(&mut RateLimitTracker) -> T,
    {
        // If the entry already exists, serve it regardless of capacity.
        if let Some(mut entry) = self.rate_limiters.get_mut(identity_did) {
            return f(entry.value_mut());
        }
        // New entry: evict oldest if at capacity.
        if self.rate_limiters.len() >= MAX_RATE_LIMITERS {
            // Move the iterator result out before entering the remove call to
            // avoid holding the DashMap shard lock across the remove (which
            // would deadlock on the same shard).
            let oldest_key = self
                .rate_limiters
                .iter()
                .next()
                .map(|entry| entry.key().clone());
            if let Some(oldest_key) = oldest_key {
                self.rate_limiters.remove(&oldest_key);
                tracing::debug!(
                    evicted_did = %oldest_key,
                    capacity = MAX_RATE_LIMITERS,
                    "evicted oldest rate limiter entry to make room for new DID"
                );
            }
        }
        let mut entry = self
            .rate_limiters
            .entry(identity_did.to_owned())
            .or_default();
        f(entry.value_mut())
    }

    // -----------------------------------------------------------------
    // Economy accessors
    // -----------------------------------------------------------------

    /// Reads the budget tracker for a context, creating one if it doesn't exist.
    ///
    /// The closure receives an immutable reference to the tracker.
    ///
    /// When the registry is at capacity ([`MAX_ECONOMY_CONTEXTS`]) and the
    /// requested context ID does not already have a tracker, an ephemeral
    /// (non-persisted) default tracker is used and a warning is logged.
    /// Budget trackers are 1:1 with contexts, so the cap should never be
    /// reached unless [`Self::remove_economy_state`] is not called on context cleanup.
    ///
    /// After shutdown, returns an ephemeral tracker to avoid re-populating
    /// the cleared `DashMap`.
    pub fn with_economy_budget<T, F>(&self, context_id: &str, f: F) -> T
    where
        F: FnOnce(&MemberBudgetTracker) -> T,
    {
        if self.is_shutdown() {
            // Post-shutdown: use ephemeral tracker, don't re-populate cleared map
            let ephemeral = MemberBudgetTracker::default();
            return f(&ephemeral);
        }
        if let Some(entry) = self.economy_budgets.get(context_id) {
            return f(entry.value());
        }
        if self.economy_budgets.len() >= MAX_ECONOMY_CONTEXTS {
            tracing::warn!(
                context_id = %context_id,
                capacity = MAX_ECONOMY_CONTEXTS,
                "economy budget registry at capacity — using ephemeral tracker; \
                 call remove_economy_state during context cleanup"
            );
            let ephemeral = MemberBudgetTracker::default();
            return f(&ephemeral);
        }
        let entry = self
            .economy_budgets
            .entry(context_id.to_owned())
            .or_default();
        f(entry.value())
    }

    /// Mutably accesses the budget tracker for a context, creating one if needed.
    ///
    /// The closure receives a mutable reference to the tracker.
    ///
    /// When the registry is at capacity ([`MAX_ECONOMY_CONTEXTS`]) and the
    /// requested context ID does not already have a tracker, an ephemeral
    /// (non-persisted) default tracker is used and a warning is logged.
    ///
    /// After shutdown, returns an ephemeral tracker to avoid re-populating
    /// the cleared `DashMap`.
    pub fn with_economy_budget_mut<T, F>(&self, context_id: &str, f: F) -> T
    where
        F: FnOnce(&mut MemberBudgetTracker) -> T,
    {
        if self.is_shutdown() {
            // Post-shutdown: use ephemeral tracker, don't re-populate cleared map
            let mut ephemeral = MemberBudgetTracker::default();
            return f(&mut ephemeral);
        }
        if let Some(mut entry) = self.economy_budgets.get_mut(context_id) {
            return f(entry.value_mut());
        }
        if self.economy_budgets.len() >= MAX_ECONOMY_CONTEXTS {
            tracing::warn!(
                context_id = %context_id,
                capacity = MAX_ECONOMY_CONTEXTS,
                "economy budget registry at capacity — using ephemeral tracker; \
                 call remove_economy_state during context cleanup"
            );
            let mut ephemeral = MemberBudgetTracker::default();
            return f(&mut ephemeral);
        }
        let mut entry = self
            .economy_budgets
            .entry(context_id.to_owned())
            .or_default();
        f(entry.value_mut())
    }

    /// Accesses the antispam velocity tracker for a context, creating one if
    /// needed.
    ///
    /// The closure receives a reference to the tracker (which is internally
    /// `Mutex`-protected, so `&self` methods like `record_message` and
    /// `get_velocity` work without `&mut`).
    ///
    /// When the registry is at capacity ([`MAX_ECONOMY_CONTEXTS`]) and the
    /// requested context ID does not already have a tracker, an ephemeral
    /// (non-persisted) tracker is used and a warning is logged.
    ///
    /// After shutdown, returns an ephemeral tracker to avoid re-populating
    /// the cleared `DashMap`.
    pub fn with_economy_antispam<T, F>(&self, context_id: &str, f: F) -> T
    where
        F: FnOnce(&SenderVelocityTracker) -> T,
    {
        if self.is_shutdown() {
            // Post-shutdown: use ephemeral tracker, don't re-populate cleared map
            let ephemeral = SenderVelocityTracker::new(ANTISPAM_DEFAULT_WINDOW_SECS);
            return f(&ephemeral);
        }
        if let Some(entry) = self.economy_antispam.get(context_id) {
            return f(entry.value());
        }
        if self.economy_antispam.len() >= MAX_ECONOMY_CONTEXTS {
            tracing::warn!(
                context_id = %context_id,
                capacity = MAX_ECONOMY_CONTEXTS,
                "economy antispam registry at capacity — using ephemeral tracker; \
                 call remove_economy_state during context cleanup"
            );
            let ephemeral = SenderVelocityTracker::new(ANTISPAM_DEFAULT_WINDOW_SECS);
            return f(&ephemeral);
        }
        let entry = self
            .economy_antispam
            .entry(context_id.to_owned())
            .or_insert_with(|| SenderVelocityTracker::new(ANTISPAM_DEFAULT_WINDOW_SECS));
        f(entry.value())
    }

    /// Removes economy state (budget tracker and antispam tracker) for a context.
    ///
    /// Should be called during context cleanup for long-running processes.
    pub fn remove_economy_state(&self, context_id: &str) {
        self.economy_budgets.remove(context_id);
        self.economy_antispam.remove(context_id);
    }

    // -----------------------------------------------------------------
    // DID resolver accessors
    // -----------------------------------------------------------------

    /// Returns the production DID resolver, if initialized.
    #[must_use]
    pub fn did_resolver(&self) -> Option<&Arc<IdentityBackedDidResolver>> {
        self.did_resolver.get()
    }

    /// Stores the production DID resolver.
    ///
    /// Called once during identity system setup. Subsequent calls are no-ops
    /// (`OnceLock` guarantees single initialization).
    pub fn set_did_resolver(&self, resolver: Arc<IdentityBackedDidResolver>) {
        if self.did_resolver.set(resolver).is_err() {
            tracing::warn!("set_did_resolver called but resolver already initialized — ignoring");
        }
    }

    /// Returns the shared DHT client backing the DID resolver, if initialized.
    ///
    /// Used by `identity_create` to publish freshly minted DID documents into
    /// the same [`FfiDhtClient`](crate::dht::FfiDhtClient) the resolver reads from, so the DID is
    /// resolvable for signature verification.
    #[must_use]
    pub fn dht_client(&self) -> Option<&Arc<crate::dht::FfiDhtClient>> {
        self.dht_client.get()
    }

    /// Stores the shared DHT client backing the DID resolver.
    ///
    /// Called once during identity system setup, alongside [`Self::set_did_resolver`],
    /// with the SAME [`FfiDhtClient`](crate::dht::FfiDhtClient) `Arc` the resolver was built over.
    /// Subsequent calls are no-ops (`OnceLock` guarantees single
    /// initialization); [`Self::try_set_dht_client`] reports whether this one
    /// took effect.
    pub fn set_dht_client(&self, client: Arc<crate::dht::FfiDhtClient>) {
        if self.try_set_dht_client(client).is_err() {
            tracing::warn!("set_dht_client called but client already initialized — ignoring");
        }
    }

    /// Stores the shared DHT client backing the DID resolver, as
    /// [`Self::set_dht_client`] does, and reports the outcome.
    ///
    /// # Errors
    ///
    /// Returns `client` unchanged when a client is already stored; the stored
    /// one stays.
    pub fn try_set_dht_client(
        &self,
        client: Arc<crate::dht::FfiDhtClient>,
    ) -> Result<(), Arc<crate::dht::FfiDhtClient>> {
        self.dht_client.set(client)
    }

    /// Returns the DID-resolution cache shared with the production resolver, if
    /// initialized.
    ///
    /// Used to invalidate a DID's cached document after a higher-sequence
    /// re-publish (key rotation / agent-key / migration) so the resolver does
    /// not keep serving the stale, pre-mutation document for the cache's
    /// multi-day TTL.
    #[must_use]
    pub fn resolver_cache(&self) -> Option<&Arc<scp_identity::cache::DidCache>> {
        self.resolver_cache.get()
    }

    /// Stores the DID-resolution cache backing the DID resolver.
    ///
    /// Called once during identity system setup, alongside [`Self::set_did_resolver`]
    /// and [`Self::set_dht_client`], with the SAME `Arc<DidCache>` the resolver was
    /// built over. Subsequent calls are no-ops (`OnceLock` guarantees single
    /// initialization).
    pub fn set_resolver_cache(&self, cache: Arc<scp_identity::cache::DidCache>) {
        if self.resolver_cache.set(cache).is_err() {
            tracing::warn!("set_resolver_cache called but cache already initialized — ignoring");
        }
    }

    /// Drops the DID resolver's cached document for `did` after a higher-sequence
    /// re-publish (key rotation, agent-key add/rotate/remove, migration).
    ///
    /// The per-instance `DualLayerResolver` caches resolved documents with a
    /// multi-day TTL and short-circuits on a cached hit without re-querying the
    /// DHT. Without this invalidation a freshly rotated identity keeps resolving
    /// to its pre-rotation document — and pre-rotation `#active` key — until the
    /// TTL expires, defeating rotation's revocation purpose. The rotation
    /// re-publish (higher BEP44 `seq`) has already landed in the shared DHT
    /// client; this drops the resolver's stale copy so the next resolve reads the
    /// fresh document. Best-effort: a no-op when no resolver cache is wired on
    /// this instance.
    ///
    /// Shared by all three FFI bridges (`PyO3` wraps it in `block_on`; napi-rs
    /// and `UniFFI` `.await` it) — the single implementation of the body.
    pub async fn invalidate_resolver_cache(&self, did: &str) {
        if let Some(cache) = self.resolver_cache() {
            cache.remove(did).await;
        }
    }

    // -----------------------------------------------------------------
    // Async shutdown with deadline
    // -----------------------------------------------------------------

    /// Shuts down the instance with a graceful deadline for in-flight tasks.
    ///
    /// Behaves as follows:
    ///
    /// 0. Cancels any in-flight reconnect dial.
    /// 1. Idempotency: if `shutdown` has already been called,
    ///    returns [`ShutdownError::AlreadyShutDown`] without side effects.
    ///    Otherwise cancels any [`Self::suspend`] or [`Self::resume`] in
    ///    progress, which then yields at its next await, and takes the
    ///    lifecycle lock for the rest of the call, so the shutdown never
    ///    interleaves with either. The deadline counts from the call, so time
    ///    spent waiting for the lock comes out of the drain's budget, and the
    ///    wait itself is bounded by `timeout`: when it expires, the cleanup
    ///    still runs, without the lock and with no budget left, and the
    ///    outcome is [`ShutdownOutcome::TimedOut`] with
    ///    [`ShutdownFlush::TimedOut`].
    /// 2. Fires [`CancellationToken::cancel`] so cooperating tasks can exit.
    /// 3. Drains the task `JoinSet` inside `tokio::time::timeout(remaining, …)`.
    ///    Tasks that finish within the deadline report
    ///    [`ShutdownOutcome::GracefulWithin`] with the elapsed time.
    /// 4. On timeout, calls `JoinSet::abort_all` and returns
    ///    [`ShutdownOutcome::TimedOut`] with the number of the bridge's own
    ///    tasks aborted and the number that panicked.
    /// 5. Runs the bridge-agnostic cleanup (flush persistence, drain the
    ///    Supervisor, clear registries, run shutdown hooks, clear transport)
    ///    regardless of graceful/timeout outcome — these side effects must
    ///    happen on *every* shutdown. The flush and the Supervisor drain run
    ///    inside the remaining budget, so the caller's deadline is honored
    ///    end-to-end. The outcome's `flush` field reports how the flush
    ///    ended ([`ShutdownFlush`]).
    /// 6. Closes the durable store through `store_closer` only after the
    ///    Supervisor's tracked tasks have all exited (ADR-048 §5 as amended,
    ///    ADR-049 Decision 16). When the drain finishes inside the deadline,
    ///    the store closes before this returns. When it does not, the result
    ///    is [`ShutdownOutcome::TimedOut`], no tracked task is aborted, and the
    ///    drain keeps running detached: the store keeps its advisory lock
    ///    until the last tracked writer exits and the drain closes it, so a
    ///    reopen of the same directory meanwhile fails with the lock-still-held
    ///    error.
    ///
    /// # Errors
    ///
    /// - [`ShutdownError::AlreadyShutDown`] — the instance has already been
    ///   shut down, and this call runs no cleanup. When `store_closer` is
    ///   given, the call waits up to `timeout` for an earlier shutdown to
    ///   close the durable store, and `durable_store_open` reports whether
    ///   the store still holds its advisory lock when the call returns.
    /// - [`ShutdownError::DurableStoreClose`] — the drain finished in time but
    ///   the store refused to close; it keeps its connection and lock.
    pub async fn shutdown_core_async(
        &self,
        timeout: Duration,
        store_closer: Option<DurableStoreCloser>,
    ) -> Result<ShutdownOutcome, ShutdownError> {
        // One clock for the whole deadline: the runtime clock, which every
        // `timeout` below reads. A wall-clock `elapsed` here would disagree
        // with those timeouts whenever the runtime clock is paused.
        let start = tokio::time::Instant::now();
        self.stream_registration_closed
            .store(true, Ordering::SeqCst);
        // #1696: cancel any in-flight reconnect dial before taking the
        // lifecycle lock, so a resume that holds the lock while it dials
        // gives it up promptly instead of running out its dial budget.
        if let Ok(guard) = self.reconnect_cancel.lock() {
            guard.cancel();
        }
        // Idempotent terminal transition: of concurrent calls, the one
        // whose swap wins runs cleanup. The swap comes before the lifecycle
        // lock, so a losing call never queues behind the winner, which holds
        // the lock until its store has closed: the loser waits only on the
        // store state, within its own `timeout`. A suspend or resume that
        // takes the lock after the swap reads the instance as shut down.
        if self.shutdown.swap(true, Ordering::SeqCst) {
            let durable_store_open = if store_closer.is_some() {
                let mut state = self.durable_store_state.subscribe();
                !matches!(
                    tokio::time::timeout(
                        timeout.saturating_sub(start.elapsed()),
                        state.wait_for(|s| *s != DurableStoreState::Unsettled),
                    )
                    .await,
                    Ok(Ok(s)) if *s == DurableStoreState::Closed
                )
            } else {
                false
            };
            return Err(ShutdownError::AlreadyShutDown { durable_store_open });
        }
        // A suspend or resume that holds the lock selects on this token at
        // every await, so it gives the lock up at once. The wait is still
        // bounded by the caller's deadline: a holder that does not yield in
        // time does not hold the shutdown past it. Its cleanup then runs
        // without the lock and with no budget left, so the flush reports
        // TimedOut and the drain, if it has tracked tasks, keeps running
        // detached and closes the store when they exit.
        self.transition_cancel.cancel();
        let transition = tokio::time::timeout(
            timeout.saturating_sub(start.elapsed()),
            self.lifecycle.lock(),
        )
        .await
        .ok();
        if transition.is_none() {
            tracing::warn!(
                timeout_ms = timeout.as_millis(),
                "shutdown: a suspend or resume did not yield the lifecycle lock within the \
                 deadline; cleaning up without it"
            );
        }
        let store_closer = store_closer.map_or_else(
            || {
                self.durable_store_state
                    .send_replace(DurableStoreState::NotClosing);
                None
            },
            |close| Some(settling_closer(&self.durable_store_state, close)),
        );

        // Signal cooperating tasks to exit. Cheap and idempotent.
        self.cancel.cancel();

        let outcome =
            drain_under_deadline(&self.tasks, timeout.saturating_sub(start.elapsed())).await;
        // A lock wait that ran out the deadline is a missed deadline even
        // when every task then finished.
        let outcome = match (transition.is_some(), outcome) {
            (false, BridgeTasksDrain::Finished { panicked }) => BridgeTasksDrain::TimedOut {
                aborted: 0,
                panicked,
            },
            (_, outcome) => outcome,
        };

        // Run the cleanup side effects inside the remaining budget so
        // callers get a true end-to-end deadline on shutdown, flush
        // included. The swap above already set `shutdown`, which the
        // economy accessors' guard inside `run_shutdown_side_effects`
        // reads.
        let elapsed = start.elapsed();
        let remaining = timeout.saturating_sub(elapsed);
        let has_durable_store = store_closer.is_some();
        let (flush, drain) = self
            .run_shutdown_side_effects(remaining, store_closer)
            .await;
        let result =
            combine_shutdown_outcome(outcome, flush, drain, has_durable_store, start.elapsed());
        // The lifecycle lock, when the wait above won it, is held until the
        // store's close has settled, so a suspend or resume queued behind it
        // reads the instance as shut down.
        drop(transition);
        result
    }

    /// Cleanup body of [`shutdown_core_async`](Self::shutdown_core_async).
    ///
    /// Must only be called after `self.shutdown` has been swapped to `true`.
    /// Clears transport, flushes persistence, drains the Supervisor, closes
    /// the durable store after the drain, clears bridge-owned registries, and
    /// runs any registered shutdown hooks. `budget` bounds the flush and the
    /// drain together. Returns how the flush ended with how the drain ended.
    ///
    /// The drain runs through `Supervisor::drain_with_deadline`, followed by
    /// `store_closer` in the same task. The task is awaited until the deadline
    /// and never aborted: aborting would cut a tracked writer mid-write, and
    /// closing the store before that writer exits would release the advisory
    /// lock while the writer still holds the connection's work in flight
    /// (ADR-049 Decision 16).
    async fn run_shutdown_side_effects(
        &self,
        budget: Duration,
        store_closer: Option<DurableStoreCloser>,
    ) -> (ShutdownFlush, SupervisorDrain) {
        let deadline = crate::deadline::deadline_after(budget);
        if let Err(e) = self.clear_transport() {
            tracing::error!("failed to clear transport during shutdown: {e} — continuing cleanup");
        }
        if let Ok(mut urls) = self.relay_urls.lock() {
            urls.clear();
        }

        let supervisor = self.supervisor.get();
        // The flush honors the caller's deadline: a wedged context cannot
        // push shutdown past it. The flush is natively async (per-context
        // bounded lock with a degraded-snapshot fallback). Its result
        // reaches the caller through `ShutdownOutcome::flush`. With no
        // Supervisor attached, no context exists to flush.
        let flush = match supervisor {
            None => ShutdownFlush::Skipped,
            Some(_) if budget.is_zero() => {
                tracing::warn!(
                    "shutdown flush budget exhausted before flush_all_contexts — \
                     context state may not be persisted"
                );
                ShutdownFlush::TimedOut
            }
            Some(supervisor) => {
                match tokio::time::timeout_at(deadline, supervisor.flush_all_contexts()).await {
                    Ok(Ok(())) => ShutdownFlush::Flushed,
                    Ok(Err(e)) => {
                        tracing::warn!(
                            error = %e,
                            "flush_all_contexts returned an error during shutdown — \
                             context state may not be persisted"
                        );
                        ShutdownFlush::Failed {
                            message: e.to_string(),
                        }
                    }
                    Err(_elapsed) => {
                        tracing::warn!(
                            budget_ms = budget.as_millis(),
                            "flush_all_contexts exceeded shutdown budget — \
                             context state may not be persisted"
                        );
                        ShutdownFlush::TimedOut
                    }
                }
            }
        };
        // Recorded before the drain, on every path, so a shutdown that is
        // interrupted during the drain reports how its flush ended.
        if self.shutdown_flush.set(flush.clone()).is_err() {
            // Only the shutdown whose swap won reaches this point.
            tracing::error!("a second shutdown flush ran on one instance");
        }

        let drain = if let Some(supervisor) = supervisor {
            let has_durable_store = store_closer.is_some();
            // The store closes inside the drain task, after the drain: never
            // before a tracked writer exits (ADR-049 Decision 16). A drain
            // that misses the deadline keeps running and closes the store
            // itself; no caller remains to receive a close failure, so the
            // late callback logs it.
            let on_late = move |late: Result<
                Result<(), scp_platform::PlatformError>,
                JoinFailure,
            >| match late {
                Ok(Ok(())) => {
                    tracing::info!("{}", late_drain_finished_message(has_durable_store));
                }
                Ok(Err(e)) => tracing::error!(
                    error = %e,
                    "late Supervisor drain finished but the durable store refused \
                     to close; it keeps its connection and advisory lock"
                ),
                Err(failure) => {
                    tracing::error!("late {}", drain_failed_message(failure, has_durable_store));
                }
            };
            match supervisor
                .drain_with_deadline(deadline, move || close_durable_store(store_closer), on_late)
                .await
            {
                DrainWithDeadline::Finished(closed) => SupervisorDrain::Finished(closed),
                DrainWithDeadline::Failed(failure) => {
                    tracing::error!("{}", drain_failed_message(failure, has_durable_store));
                    SupervisorDrain::Failed(failure)
                }
                DrainWithDeadline::TimedOut => {
                    tracing::warn!(
                        budget_ms = budget.as_millis(),
                        "{}",
                        drain_timed_out_message(has_durable_store)
                    );
                    SupervisorDrain::Pending
                }
            }
        } else {
            // No Supervisor was ever attached, so no tracked task can write
            // through the store.
            SupervisorDrain::Finished(close_durable_store(store_closer))
        };

        self.finish_shutdown_cleanup();
        (flush, drain)
    }

    /// Tail of [`Self::run_shutdown_side_effects`]: registry clears, hook
    /// run, suspension reset.
    fn finish_shutdown_cleanup(&self) {
        self.known_contexts.clear();
        self.rate_limiters.clear();
        self.economy_budgets.clear();
        self.economy_antispam.clear();

        if let Ok(mut hooks) = self.shutdown_hooks.lock() {
            for hook in hooks.drain(..) {
                if let Err(_payload) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(hook))
                {
                    tracing::error!(
                        "shutdown hook panicked — bridge-specific cleanup may be incomplete"
                    );
                }
            }
        } else {
            tracing::error!("shutdown_hooks mutex poisoned — bridge-specific cleanup skipped");
        }

        // Shutdown supersedes suspension.
        self.suspended.store(false, Ordering::SeqCst);

        tracing::debug!("bridge instance shut down");
    }
}

/// Closes an instance's durable store and releases its advisory lock.
///
/// Returned by [`BridgeInstanceCore::durable_store_closer`] and run by
/// [`CoreFields::shutdown_core_async`] only after the Supervisor's tracked
/// tasks have all exited (ADR-049 Decision 16). Owns its own clone of the
/// storage handle, so it can run from the detached drain task after the
/// shutdown call has returned.
pub type DurableStoreCloser =
    Box<dyn FnOnce() -> Result<(), scp_platform::PlatformError> + Send + 'static>;

/// Where an instance's durable store stands once shutdown has begun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurableStoreState {
    /// No shutdown has settled the store yet: a closer may still run.
    Unsettled,
    /// A shutdown's closer closed the store and released its advisory lock.
    Closed,
    /// No shutdown will close the store: the winning shutdown had no closer
    /// (the sync path, or an async call given none), its closer failed, or
    /// its closer was dropped unrun.
    NotClosing,
}

/// Records how a [`DurableStoreCloser`] ended when it is dropped:
/// [`DurableStoreState::Closed`] after a successful close,
/// [`DurableStoreState::NotClosing`] otherwise.
struct SettleOnDrop {
    state: Arc<tokio::sync::watch::Sender<DurableStoreState>>,
    closed: bool,
}

impl Drop for SettleOnDrop {
    fn drop(&mut self) {
        self.state.send_replace(if self.closed {
            DurableStoreState::Closed
        } else {
            DurableStoreState::NotClosing
        });
    }
}

/// Wraps `close` so that `state` settles however the closer ends: closed,
/// failed, or dropped unrun, as when the drain task that owns it panics.
fn settling_closer(
    state: &Arc<tokio::sync::watch::Sender<DurableStoreState>>,
    close: DurableStoreCloser,
) -> DurableStoreCloser {
    let settle = SettleOnDrop {
        state: Arc::clone(state),
        closed: false,
    };
    Box::new(move || {
        // Bind the whole guard: a closure that names only `settle.closed`
        // would capture a copy of that `bool` and drop the guard at once.
        let mut settle = settle;
        close()?;
        settle.closed = true;
        Ok(())
    })
}

/// How the Supervisor drain ended inside the shutdown deadline.
enum SupervisorDrain {
    /// Every tracked task exited in time; the store close ran and returned
    /// this result.
    Finished(Result<(), scp_platform::PlatformError>),
    /// The deadline passed first. The drain keeps running detached and
    /// closes the store when it finishes.
    Pending,
    /// The drain task panicked or was cancelled. The store was not closed.
    Failed(JoinFailure),
}

/// Log line for a Supervisor drain task that ended without returning. A
/// panic is named as a panic and a cancellation as a cancellation, and a
/// durable store is named only when the instance has one.
const fn drain_failed_message(failure: JoinFailure, has_durable_store: bool) -> &'static str {
    match (failure, has_durable_store) {
        (JoinFailure::Panicked, true) => {
            "Supervisor drain panicked during shutdown — the durable store was not closed and \
             keeps its advisory lock"
        }
        (JoinFailure::Panicked, false) => "Supervisor drain panicked during shutdown",
        (JoinFailure::Cancelled, true) => {
            "Supervisor drain was cancelled during shutdown — the durable store was not closed \
             and keeps its advisory lock"
        }
        (JoinFailure::Cancelled, false) => "Supervisor drain was cancelled during shutdown",
    }
}

/// Log line for a Supervisor drain that missed the shutdown deadline. A
/// durable store is named only when the instance has one.
const fn drain_timed_out_message(has_durable_store: bool) -> &'static str {
    if has_durable_store {
        "Supervisor drain exceeded the shutdown deadline — tracked tasks keep running, and the \
         durable store keeps its advisory lock until the last one exits"
    } else {
        "Supervisor drain exceeded the shutdown deadline — tracked tasks keep running"
    }
}

/// Log line for a detached Supervisor drain that finished after the
/// deadline. A durable store is named only when the instance has one.
const fn late_drain_finished_message(has_durable_store: bool) -> &'static str {
    if has_durable_store {
        "late Supervisor drain finished; durable store closed"
    } else {
        "late Supervisor drain finished"
    }
}

/// Runs `store_closer` when one exists.
fn close_durable_store(
    store_closer: Option<DurableStoreCloser>,
) -> Result<(), scp_platform::PlatformError> {
    store_closer.map_or(Ok(()), |close| close())
}

/// Folds the Supervisor drain into the bridge-task outcome.
///
/// [`ShutdownOutcome::GracefulWithin`] requires both the bridge's own tasks
/// and the Supervisor's tracked tasks to have finished in time. A drain that
/// did not finish turns the outcome into [`ShutdownOutcome::TimedOut`]; its
/// `aborted_tasks` and `panicked_tasks` count only bridge tasks, because no
/// tracked task is ever aborted and a drain panic is reported in `drain`.
/// `durable_store_open` is true only when the drain did not finish and the
/// instance has a durable store, which then stayed open. `flush` is carried
/// into either variant unchanged: a failed flush does not change whether the
/// tasks finished in time.
fn combine_shutdown_outcome(
    bridge: BridgeTasksDrain,
    flush: ShutdownFlush,
    drain: SupervisorDrain,
    has_durable_store: bool,
    elapsed: Duration,
) -> Result<ShutdownOutcome, ShutdownError> {
    let (aborted_tasks, panicked_tasks) = match bridge {
        BridgeTasksDrain::Finished { panicked } => (None, panicked),
        BridgeTasksDrain::TimedOut { aborted, panicked } => (Some(aborted), panicked),
    };
    let (drain, durable_store_open) = match drain {
        SupervisorDrain::Finished(Err(error)) => {
            return Err(ShutdownError::DurableStoreClose { error, flush });
        }
        SupervisorDrain::Finished(Ok(())) => (DrainState::Finished, false),
        SupervisorDrain::Pending => (DrainState::Running, has_durable_store),
        SupervisorDrain::Failed(JoinFailure::Panicked) => (DrainState::Panicked, has_durable_store),
        SupervisorDrain::Failed(JoinFailure::Cancelled) => {
            (DrainState::Cancelled, has_durable_store)
        }
    };
    Ok(match (aborted_tasks, drain) {
        (None, DrainState::Finished) => ShutdownOutcome::GracefulWithin {
            elapsed,
            panicked_tasks,
            flush,
        },
        (aborted_tasks, drain) => ShutdownOutcome::TimedOut {
            aborted_tasks: aborted_tasks.unwrap_or(0),
            panicked_tasks,
            drain,
            durable_store_open,
            flush,
        },
    })
}

/// What an SDK `shutdown` raises: a storage code and its message.
///
/// [`sdk_shutdown_result`] builds it; each bridge raises it as its storage
/// error with `code` (`UniFFI` `ScpError::Storage`, `PyO3` and napi-rs
/// `ValidationError` carrying the code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkShutdownFailure {
    /// [`crate::error_codes::STORAGE_8005`] when the durable store still
    /// holds its advisory lock, otherwise
    /// [`crate::error_codes::STORAGE_8015`] when the context-snapshot flush
    /// failed or timed out.
    pub code: &'static str,
    /// What went wrong, for the SDK error's message.
    pub message: String,
}

/// Reduces a [`BridgeInstanceCore::shutdown`] result to what an SDK
/// `shutdown` reports. An SDK `shutdown` returns no [`ShutdownOutcome`], so
/// this decides whether the caller sees success or an error.
///
/// Returns `Ok(())` when no durable store is left holding its advisory lock
/// and the flush did not fail: a [`ShutdownOutcome`] whose
/// `durable_store_open` is false (always so for `GracefulWithin`) and whose
/// [`ShutdownFlush`] is `Flushed` or `Skipped`, and an
/// [`ShutdownError::AlreadyShutDown`] whose `durable_store_open` is false.
///
/// # Errors
///
/// - [`crate::error_codes::STORAGE_8005`] when the durable store still holds
///   its advisory lock: a `TimedOut` or `AlreadyShutDown` with
///   `durable_store_open` set, [`ShutdownError::DurableStoreClose`], or
///   [`ShutdownError::Interrupted`], after which the lock may be held. This
///   code wins over a failed flush, because a reopen of the directory fails
///   until the lock is released; the message names the flush failure too.
/// - [`crate::error_codes::STORAGE_8015`] when the store was released but the
///   flush ended [`ShutdownFlush::Failed`] or [`ShutdownFlush::TimedOut`]: the
///   shutdown completed, and the unflushed contexts restore from their last
///   persisted snapshot.
pub fn sdk_shutdown_result(
    result: Result<ShutdownOutcome, ShutdownError>,
) -> Result<(), SdkShutdownFailure> {
    const STORE_OPEN: &str = "shutdown left the durable store open: it keeps its advisory lock, \
                              so a reopen of the same directory fails until the store is released";
    let lock_held = |message: String| SdkShutdownFailure {
        code: crate::error_codes::STORAGE_8005,
        message,
    };
    match result {
        Ok(outcome) => {
            let flush_failure = match outcome.flush() {
                ShutdownFlush::Flushed | ShutdownFlush::Skipped => None,
                ShutdownFlush::Failed { message } => Some(format!(
                    "shutdown could not persist every context snapshot ({message}); those \
                     contexts restore from their last persisted snapshot"
                )),
                ShutdownFlush::TimedOut => Some(
                    "shutdown's context-snapshot flush did not finish within the deadline; the \
                     unflushed contexts restore from their last persisted snapshot"
                        .to_owned(),
                ),
            };
            let store_open = matches!(
                outcome,
                ShutdownOutcome::TimedOut {
                    durable_store_open: true,
                    ..
                }
            );
            match (store_open, flush_failure) {
                (false, None) => Ok(()),
                (true, None) => Err(lock_held(STORE_OPEN.to_owned())),
                (true, Some(flush)) => Err(lock_held(format!("{STORE_OPEN}; {flush}"))),
                (false, Some(flush)) => Err(SdkShutdownFailure {
                    code: crate::error_codes::STORAGE_8015,
                    message: flush,
                }),
            }
        }
        Err(ShutdownError::AlreadyShutDown {
            durable_store_open: false,
        }) => Ok(()),
        Err(ShutdownError::AlreadyShutDown {
            durable_store_open: true,
        }) => Err(lock_held(STORE_OPEN.to_owned())),
        Err(e @ ShutdownError::DurableStoreClose { .. }) => Err(lock_held(format!(
            "{e} — the durable store keeps its advisory lock, so a reopen of the same \
             directory fails until the process releases it"
        ))),
        Err(e @ ShutdownError::Interrupted { .. }) => Err(lock_held(format!(
            "{e} — the durable store may still hold its advisory lock, so a reopen of the \
             same directory may fail until the process releases it"
        ))),
    }
}

/// How the bridge's own `JoinSet` drain ended.
#[derive(Debug, Clone, Copy)]
enum BridgeTasksDrain {
    /// Every task finished before the deadline; `panicked` of them panicked.
    Finished { panicked: usize },
    /// The deadline passed: `aborted` tasks were aborted and `panicked`
    /// panicked, on the drain or on the abort path.
    TimedOut { aborted: usize, panicked: usize },
}

/// Locks the `JoinSet` long enough to drain outstanding tasks with a
/// deadline. On graceful drain, returns [`BridgeTasksDrain::Finished`] with
/// the count of tasks that panicked. On timeout, aborts the remaining tasks,
/// counts both aborted and panicked tasks, and returns
/// [`BridgeTasksDrain::TimedOut`].
///
/// The helper exists so the lock guard's scope is obvious and clippy's
/// `significant_drop_tightening` check is satisfied (the guard cannot be
/// released earlier without pulling the `JoinSet` out from under the
/// abort path).
#[allow(clippy::significant_drop_tightening)]
async fn drain_under_deadline(
    tasks: &AsyncMutex<JoinSet<()>>,
    timeout: Duration,
) -> BridgeTasksDrain {
    // The `JoinSet` lock is held for the full drain — `abort_all` +
    // `join_next` below all need exclusive access to the same set.
    // Clippy's `significant_drop_tightening` flags the wide scope, but
    // there is no earlier release point that keeps the invariant of
    // draining the exact set we aborted.
    let mut guard = tasks.lock().await;
    let mut panicked: usize = 0;
    if tokio::time::timeout(timeout, drain_tasks(&mut guard, &mut panicked))
        .await
        .is_ok()
    {
        return BridgeTasksDrain::Finished { panicked };
    }
    // Deadline expired: abort remaining tasks and count how many we cut
    // versus how many panicked on the abort path. `abort_all` is a no-op
    // for finished tasks.
    guard.abort_all();
    let (aborted, abort_panicked) = count_and_drain_aborted(&mut guard).await;
    BridgeTasksDrain::TimedOut {
        aborted,
        panicked: panicked + abort_panicked,
    }
}

/// Drains `set` until every task has completed. Panics inside tasks are
/// logged AND counted via `panicked_out`; non-panic join errors (cancellation)
/// are ignored — abort is the caller's signal.
async fn drain_tasks(set: &mut JoinSet<()>, panicked_out: &mut usize) {
    while let Some(joined) = set.join_next().await {
        if let Err(e) = joined
            && e.is_panic()
        {
            *panicked_out += 1;
            tracing::error!("task panicked during shutdown drain: {e}");
        }
    }
}

/// After `abort_all`, drains the set to completion and returns the pair
/// `(aborted, panicked)`: the count of tasks cancelled on the abort path
/// versus tasks that panicked while being aborted.
async fn count_and_drain_aborted(set: &mut JoinSet<()>) -> (usize, usize) {
    let mut aborted = 0usize;
    let mut panicked = 0usize;
    while let Some(joined) = set.join_next().await {
        if let Err(e) = joined {
            if e.is_cancelled() {
                aborted += 1;
            } else if e.is_panic() {
                panicked += 1;
                tracing::error!("task panicked during abort drain: {e}");
            }
        }
    }
    (aborted, panicked)
}

/// Bridge-agnostic trait implemented by every per-bridge concrete struct.
///
/// Each `PyBridgeInstance` / `NapiBridgeInstance` / `UniffiBridgeInstance`
/// embeds a [`CoreFields`] and returns it from [`BridgeInstanceCore::core`].
/// Default implementations delegate common lifecycle accessors to the
/// embedded core, so per-bridge impls only need to override
/// [`BridgeInstanceCore::shutdown`] (to also clean up their bridge-specific
/// typed fields) and optionally [`BridgeInstanceCore::bridge_specific_shutdown`].
///
/// The trait is `Send + Sync`: shared helpers may take `&dyn BridgeInstanceCore`
/// and pass it across threads or `.await` points.
#[async_trait::async_trait]
pub trait BridgeInstanceCore: Send + Sync + 'static {
    /// Returns a reference to the embedded bridge-agnostic core state.
    fn core(&self) -> &CoreFields;

    /// Returns the monotonic identifier assigned to this instance.
    fn instance_id(&self) -> u64 {
        self.core().instance_id()
    }

    /// Runtime handle-affinity check.
    ///
    /// # Errors
    ///
    /// Returns [`HandleAffinityError`] if the handle was issued by a
    /// different bridge instance.
    fn check_handle(&self, handle_instance_id: u64) -> Result<(), HandleAffinityError> {
        self.core().check_handle(handle_instance_id)
    }

    /// Suspends the instance — see [`CoreFields::suspend`].
    ///
    /// The suspend runs as its own task on the bridge's runtime, so it
    /// finishes, or reverts to running, even when the caller drops this
    /// future. `deadline` bounds it.
    ///
    /// # Errors
    ///
    /// [`SuspendError::FlushFailed`] when a context's snapshot did not
    /// persist, [`SuspendError::DeadlineElapsed`] when the flush missed
    /// `deadline`, [`SuspendError::Interrupted`] when the runtime cancelled
    /// the task, and [`SuspendError::TransportLock`] when the transport lock
    /// is poisoned; the instance stays running on each.
    async fn suspend(self: Arc<Self>, deadline: Duration) -> Result<(), SuspendError> {
        run_to_completion(async move { self.core().suspend(deadline).await })
            .await
            .unwrap_or(Err(SuspendError::Interrupted))
    }

    /// Resumes the instance — see [`CoreFields::resume`], which clears the
    /// suspended flag, reconnects transport from the retained relay URLs
    /// (before rehydration, so restored subscriptions attach to a live relay
    /// connection), and rehydrates the persisted contexts, all under the
    /// lifecycle lock.
    ///
    /// The resume runs as its own task on the bridge's runtime, so it
    /// finishes even when the caller drops this future.
    ///
    /// Per-bridge concrete structs (`PyBridgeInstance`,
    /// `NapiBridgeInstance`, `UniffiBridgeInstance`) MUST NOT override
    /// this default. The CI gate
    /// `scripts/check-bridge-instance-lifecycle.py` enforces the ban.
    ///
    /// # Errors
    ///
    /// Returns [`LifecycleError::AlreadyShutDown`] if the instance has
    /// been permanently shut down, or [`LifecycleError::ReconnectFailed`]
    /// if transport reconnect failed, including when the runtime cancelled
    /// the resume task (empty `url`).
    async fn resume(self: Arc<Self>) -> Result<(), LifecycleError> {
        run_to_completion(async move { self.core().resume().await })
            .await
            .unwrap_or_else(|TransitionCancelled| {
                Err(LifecycleError::ReconnectFailed {
                    url: String::new(),
                    reason: "the runtime stopped the resume before it finished".to_owned(),
                })
            })
    }

    /// Async shutdown with a graceful deadline.
    ///
    /// Default implementation (landed in commit 6 of the actor-per-context
    /// refactor, ADR-049 §11) stops every registered borrower, drains the
    /// core's async tasks under the supplied timeout, then delegates to
    /// [`BridgeInstanceCore::bridge_specific_shutdown`] so per-bridge
    /// concrete structs can drop their typed registries (MCP registries,
    /// identity custody, etc.).
    ///
    /// # Borrower-stop runs first
    ///
    /// [`CoreFields::stop_borrowers`] runs before anything else, and this
    /// ordering lives here rather than in each bridge so no bridge can drift
    /// out of it. A node that `node_start` or the dev `start_node_local`
    /// started writes through a clone of this instance's storage `Arc`, while the
    /// [`DurableStoreCloser`] closes that same `SQLCipher` handle and drops
    /// an advisory `flock(2)` on `{dir}/scp.db.lock`. Releasing that
    /// lock while a node still writes invites split-brain writes and WAL
    /// corruption (red-hat RED-1002), so every borrower stops first. See
    /// [`InstanceBorrower`].
    ///
    /// The durable store closes inside `shutdown_core_async`, after the
    /// Supervisor drain, never in `bridge_specific_shutdown`.
    ///
    /// `bridge_specific_shutdown` runs UNCONDITIONALLY — even when
    /// [`CoreFields::shutdown_core_async`] returns
    /// [`ShutdownError::AlreadyShutDown`]. That variant signals a race
    /// between this call and a prior shutdown call;
    /// without invoking the bridge-specific cleanup, typed registries
    /// would leak key material past shutdown.
    ///
    /// Per-bridge concrete structs (`PyBridgeInstance`,
    /// `NapiBridgeInstance`, `UniffiBridgeInstance`) MUST NOT override
    /// this default. Override `bridge_specific_shutdown` (and the
    /// `pre_*_hook` / `post_*_hook` extension points) instead. The CI
    /// gate `scripts/check-bridge-instance-lifecycle.py` enforces this.
    ///
    /// The shutdown runs as its own task on the bridge's runtime, so it
    /// finishes even when the caller drops this future.
    ///
    /// # Errors
    ///
    /// Returns [`ShutdownError::AlreadyShutDown`] on a second call,
    /// [`ShutdownError::DurableStoreClose`] when the store refuses to close,
    /// and [`ShutdownError::Interrupted`] when the runtime cancelled the
    /// shutdown task.
    async fn shutdown(
        self: Arc<Self>,
        timeout: Duration,
    ) -> Result<ShutdownOutcome, ShutdownError> {
        let interrupted = Arc::clone(&self);
        run_to_completion(async move {
            // Stop every borrower BEFORE any release: the durable store
            // closer closes this instance's `SQLCipher` handle, and a node
            // started on that handle must not still be writing when it does.
            self.core().stop_borrowers();
            self.release_streams();
            let result = self
                .core()
                .shutdown_core_async(timeout, self.durable_store_closer())
                .await;
            self.bridge_specific_shutdown();
            result
        })
        .await
        .unwrap_or_else(|TransitionCancelled| {
            Err(ShutdownError::Interrupted {
                flush: interrupted.core().shutdown_flush.get().cloned(),
            })
        })
    }

    /// Returns the closer for this instance's durable store, or `None` when
    /// the instance holds no store with an advisory lock (an in-memory
    /// backend).
    ///
    /// [`Self::shutdown`] hands it to [`CoreFields::shutdown_core_async`],
    /// which runs it only after the Supervisor's tracked tasks have exited.
    /// Every bridge implements this rather than closing storage in
    /// [`Self::bridge_specific_shutdown`], which runs whether or not the
    /// drain finished.
    fn durable_store_closer(&self) -> Option<DurableStoreCloser>;

    /// Override hook for per-bridge concrete structs to drop their outlet-
    /// stream and streaming-saga registries. [`Self::shutdown`] calls it
    /// before the Supervisor drain. The default implementation is a no-op.
    fn release_streams(&self) {}

    /// Override hook for per-bridge concrete structs to drop their
    /// bridge-specific typed fields (MCP registries, custody store, etc.).
    /// The default implementation is a no-op.
    ///
    /// Called by [`BridgeInstanceCore::shutdown`] implementations after
    /// the bridge-agnostic cleanup finishes, so bridge-specific state is
    /// dropped last (after hooks run and transport is gone).
    fn bridge_specific_shutdown(&self) {}

    // The MCP stdio allowlist is reached via `self.core().mcp_allowlist()` and
    // `self.core().with_mcp_allowlist(...)` directly. A trait-level forwarder
    // would break `dyn BridgeInstanceCore` (the helper is generic) and offers
    // no value because every bridge already touches `core` directly.
}

/// Error from [`CoreFields::with_mcp_allowlist`].
///
/// Mirrors [`TransportLockError`]'s typed-error pattern so bridges map
/// poisoning to their own transport-error variant via a small `From`
/// or `match` at the callsite. The single-variant enum keeps the door
/// open for additional reasons (e.g. acquisition timeout) without
/// breaking match arms.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AllowlistGuardError {
    /// The allowlist `Mutex` was poisoned (a holder panicked).
    Poisoned,
}

impl std::fmt::Display for AllowlistGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Sanitized: do not leak internal lock-state to callers. Detailed
            // diagnostics belong in `tracing` events at the poisoning site.
            Self::Poisoned => write!(f, "stdio allowlist lock poisoned"),
        }
    }
}

// `std::error::Error` impl mirrors `TransportLockError` so downstream code
// that builds `From<E: std::error::Error>` adapters (or composes via
// `Box<dyn std::error::Error>`) can carry this error uniformly.
impl std::error::Error for AllowlistGuardError {}

/// Error type for transport lock operations.
///
/// Used by [`CoreFields`] transport accessor methods. Bridge layers map
/// this to their own error types (`ScpPyError`, napi `Error`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportLockError {
    /// The transport `RwLock` was poisoned (a writer panicked while holding it).
    Poisoned,
    /// No transport manager has been set (call `set_transport` first).
    NotInitialized,
    /// The transport manager `Arc` is in use by an active subscription task.
    /// Mutable access requires exclusive ownership (refcount == 1).
    InUse,
    /// The operation was rejected due to a lifecycle violation — the bridge
    /// instance is shut down or suspended and cannot accept transport changes.
    Rejected(String),
}

impl std::fmt::Display for TransportLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Sanitized messages: no internal architecture details (lock types,
        // Arc refcounts, etc.) leak to callers. Debug-level logging at the
        // creation site provides the detailed reason for operators.
        match self {
            Self::Poisoned => write!(f, "transport operation failed — internal error"),
            Self::NotInitialized => {
                write!(
                    f,
                    "transport not initialized — call transport_connect first"
                )
            }
            Self::InUse => write!(f, "transport is busy — try again later"),
            Self::Rejected(msg) => write!(f, "transport operation rejected: {msg}"),
        }
    }
}

impl std::error::Error for TransportLockError {}

/// Error type for lifecycle operations (`resume`, `check_ready`).
///
/// Used by [`CoreFields::resume`] and related lifecycle accessors.
/// Bridge layers map this to their own error types (`ScpPyError`, napi `Error`,
/// etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleError {
    /// The instance has been permanently shut down and cannot be resumed.
    AlreadyShutDown,
    /// The instance is currently suspended (backgrounded). Transport-dependent
    /// operations are unavailable. Call `resume()` to re-activate.
    Suspended,
    /// Transport reconnect failed during `resume()`.
    ///
    /// Carries the URL that failed to reconnect and a redacted reason
    /// suitable for logging / surfacing to SDK callers. The suspended flag
    /// has already been cleared by the time this error is produced — the
    /// caller can retry the connect (e.g. via `transport_connect`) without
    /// having to call `suspend()` + `resume()` again.
    ReconnectFailed {
        /// The relay URL that failed to reconnect.
        url: String,
        /// Redacted failure reason (no internal architecture leaks).
        reason: String,
    },
}

/// Error produced by [`CoreFields::suspend`] and
/// [`BridgeInstanceCore::suspend`].
///
/// On every variant the instance stays running: `is_suspended()` returns
/// `false`. [`classify_suspend_failure`] names the class and code each bridge
/// reports.
#[derive(Debug)]
pub enum SuspendError {
    /// A context's snapshot did not persist (ADR-049 Decision 9). The
    /// transport stays connected, and a retried `suspend()` flushes the
    /// still-dirty actors again.
    FlushFailed(scp_core::context::ContextError),
    /// The flush, or the wait for a lifecycle transition already in
    /// progress, did not finish within the caller's deadline. The transport
    /// stays connected.
    DeadlineElapsed {
        /// The deadline the caller gave.
        deadline: Duration,
    },
    /// The runtime cancelled the suspend task before it finished, as when
    /// the runtime shuts down. The transport stays connected.
    Interrupted,
    /// The transport could not be cleared because its lock is poisoned.
    TransportLock(TransportLockError),
}

/// The error class a bridge reports for a failed `suspend`. Each bridge
/// turns the class into its own error type, so the three bridges cannot
/// disagree on which error family a suspend failure belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspendFailureClass {
    /// The flush did not land:
    /// [`STORAGE_8014`](crate::error_codes::STORAGE_8014).
    Storage,
    /// The transport lock is poisoned:
    /// [`TRANS_5001`](crate::error_codes::TRANS_5001).
    Transport,
}

/// The class and code a bridge reports for a `suspend` that returned `e`.
///
/// Every flush failure is storage, whether the flush failed, missed its
/// deadline or was interrupted; [`SuspendError::TransportLock`] is transport.
#[must_use]
pub const fn classify_suspend_failure(e: &SuspendError) -> (SuspendFailureClass, &'static str) {
    match e {
        SuspendError::FlushFailed(_)
        | SuspendError::DeadlineElapsed { .. }
        | SuspendError::Interrupted => (
            SuspendFailureClass::Storage,
            crate::error_codes::STORAGE_8014,
        ),
        SuspendError::TransportLock(_) => (
            SuspendFailureClass::Transport,
            crate::error_codes::TRANS_5001,
        ),
    }
}

impl std::fmt::Display for SuspendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FlushFailed(e) => write!(
                f,
                "suspend refused: a context snapshot did not persist, so the instance \
                 stays running; retry suspend: {e}"
            ),
            Self::DeadlineElapsed { deadline } => write!(
                f,
                "suspend refused: the flush did not finish within {}ms, so the instance \
                 stays running; retry suspend",
                deadline.as_millis()
            ),
            Self::Interrupted => write!(
                f,
                "suspend refused: the runtime stopped the suspend before its flush finished, \
                 so the instance stays running"
            ),
            Self::TransportLock(e) => write!(f, "suspend could not clear transport: {e}"),
        }
    }
}

impl std::error::Error for SuspendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::FlushFailed(e) => Some(e),
            Self::TransportLock(e) => Some(e),
            Self::DeadlineElapsed { .. } | Self::Interrupted => None,
        }
    }
}

/// Clears `suspended` when dropped while armed. [`CoreFields::suspend`] arms
/// it as it sets the flag and disarms it only once the transport is cleared,
/// so an error return or a future dropped mid-flush leaves the instance
/// running with its transport.
struct RevertSuspendOnDrop<'a> {
    suspended: &'a AtomicBool,
    armed: bool,
}

impl RevertSuspendOnDrop<'_> {
    /// Keeps the flag set: the suspend finished.
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for RevertSuspendOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.suspended.store(false, Ordering::SeqCst);
        }
    }
}

/// A lifecycle transition task that ended without returning, because the
/// runtime cancelled it.
struct TransitionCancelled;

/// Runs a lifecycle transition as its own task on the current runtime and
/// awaits it, so the transition runs to completion even when the caller
/// drops the returned future (a cancelled Swift `Task`, a cancelled Kotlin
/// coroutine, a dropped JavaScript promise chain). A panic inside the
/// transition resumes on the caller, as it would have without the task.
async fn run_to_completion<T, F>(transition: F) -> Result<T, TransitionCancelled>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    match tokio::spawn(transition).await {
        Ok(value) => Ok(value),
        Err(e) => match e.try_into_panic() {
            Ok(payload) => std::panic::resume_unwind(payload),
            Err(_cancelled) => Err(TransitionCancelled),
        },
    }
}

impl std::fmt::Display for LifecycleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyShutDown => {
                write!(f, "bridge instance has been permanently shut down")
            }
            Self::Suspended => write!(
                f,
                "bridge is suspended — call resume() before performing operations"
            ),
            Self::ReconnectFailed { url, reason } => {
                write!(f, "resume transport reconnect failed for {url}: {reason}")
            }
        }
    }
}

impl std::error::Error for LifecycleError {}

/// Error produced when a handle is used on the wrong bridge instance.
///
/// Every handle type (`ContextHandle`, `Identity`, `TransportManager`, etc.)
/// stores the [`CoreFields::instance_id`] of the bridge instance that
/// issued it. FFI entry points call [`CoreFields::check_handle`] before
/// doing any work; a mismatch produces this error, which maps to error
/// code [`crate::error_codes::PERM_3030`] at the bridge layer.
///
/// The error carries both ids (redacted in `Display` but preserved in
/// `Debug`) so operators can correlate logs without exposing internals to
/// attackers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleAffinityError {
    /// The instance id carried by the offending handle.
    handle_instance_id: u64,
    /// The instance id of the bridge instance the handle was passed to.
    expected_instance_id: u64,
}

impl HandleAffinityError {
    /// Constructs a new affinity error from the observed / expected pair.
    #[must_use]
    pub const fn new(handle_instance_id: u64, expected_instance_id: u64) -> Self {
        Self {
            handle_instance_id,
            expected_instance_id,
        }
    }

    /// The instance id carried by the offending handle.
    #[must_use]
    pub const fn handle_instance_id(self) -> u64 {
        self.handle_instance_id
    }

    /// The instance id of the bridge that rejected the handle.
    #[must_use]
    pub const fn expected_instance_id(self) -> u64 {
        self.expected_instance_id
    }
}

impl std::fmt::Display for HandleAffinityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Sanitized message: internal ids stay out of the user-visible
        // string (they are preserved in `Debug` for operator correlation).
        // The recovery hint points the caller at the mechanical fix —
        // use the SCP instance that minted the handle, or mint a fresh
        // handle from the SCP instance the caller intends to operate on.
        // See PR #1690 retro api-design MAJOR.
        write!(
            f,
            "handle belongs to a different SCP instance — use the SCP \
             instance that created this handle (check \
             scp.instance_id matches handle.instance_id)"
        )
    }
}

impl std::error::Error for HandleAffinityError {}

/// Outcome of an async bridge shutdown — see
/// [`CoreFields::shutdown_core_async`].
///
/// Both variants surface `panicked_tasks` so callers can detect task-level
/// panics that previously drowned in tracing errors. A nonzero count means
/// at least one spawned task unwound during the drain — the bridge cleaned
/// up, but there is a real bug upstream worth investigating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownOutcome {
    /// All outstanding tasks completed before the deadline.
    GracefulWithin {
        /// Time on the runtime clock from the start of the drain until the
        /// shutdown's cleanup, including the Supervisor drain and the
        /// durable store close, finished.
        elapsed: Duration,
        /// Number of tasks that panicked during the graceful drain.
        /// Panics are logged at `tracing::error!` level; shutdown continues
        /// regardless.
        panicked_tasks: usize,
        /// How the context-snapshot flush ended.
        flush: ShutdownFlush,
    },
    /// The deadline expired before the bridge's own tasks or the
    /// Supervisor's tracked tasks finished, or before a suspend or resume
    /// gave up the lifecycle lock, or the Supervisor drain task panicked or
    /// was cancelled; `drain` says which part of the drain did not finish.
    TimedOut {
        /// Number of the bridge's own `JoinSet` tasks that were aborted
        /// because the shutdown deadline was reached (tasks that had already
        /// completed before the deadline are not counted). Supervisor tracked
        /// tasks are never aborted, so they never count here.
        aborted_tasks: usize,
        /// Number of the bridge's own `JoinSet` tasks that panicked during
        /// the drain. A Supervisor drain panic is reported in `drain`, not
        /// here.
        panicked_tasks: usize,
        /// How the Supervisor drain stood when the shutdown returned.
        drain: DrainState,
        /// True when the Supervisor drain did not finish and the instance has
        /// a durable store: the store was not closed and keeps its advisory
        /// lock.
        durable_store_open: bool,
        /// How the context-snapshot flush ended.
        flush: ShutdownFlush,
    },
}

impl ShutdownOutcome {
    /// How the shutdown's context-snapshot flush ended.
    #[must_use]
    pub const fn flush(&self) -> &ShutdownFlush {
        match self {
            Self::GracefulWithin { flush, .. } | Self::TimedOut { flush, .. } => flush,
        }
    }
}

/// How the context-snapshot flush of a shutdown ended (ADR-049 Decision 9).
///
/// [`CoreFields::shutdown_core_async`] flushes every context before the
/// Supervisor drain, inside the caller's deadline. Each SDK `shutdown` reports
/// [`Self::Failed`] and [`Self::TimedOut`] as `SCP-STORAGE-8015`
/// ([`sdk_shutdown_result`]): the shutdown still completes, but the contexts
/// restore from their last persisted snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShutdownFlush {
    /// Every context's snapshot persisted, or no persistence provider is
    /// configured.
    Flushed,
    /// A context's snapshot did not persist.
    Failed {
        /// The first failing context's error, as the flush reported it.
        message: String,
    },
    /// The flush did not finish inside the shutdown deadline, or the bridge's
    /// own task drain spent the whole deadline before the flush started.
    TimedOut,
    /// No Supervisor was attached, so no context existed to flush.
    Skipped,
}

/// How the Supervisor drain stood when a [`ShutdownOutcome::TimedOut`]
/// shutdown returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrainState {
    /// Every tracked task exited before the deadline and the durable store
    /// close ran; the deadline was missed elsewhere: by the bridge's own
    /// `JoinSet`, or by the wait for a suspend or resume to give up the
    /// lifecycle lock.
    Finished,
    /// The deadline passed first. The drain keeps running detached and
    /// closes the durable store when the last tracked task exits.
    Running,
    /// The drain task panicked. No task closes the durable store.
    Panicked,
    /// The drain task was cancelled. No task closes the durable store.
    Cancelled,
}

/// Error produced by [`CoreFields::shutdown_core_async`].
#[derive(Debug, thiserror::Error)]
pub enum ShutdownError {
    /// The instance has already been shut down; surfaced so the caller can
    /// distinguish "I did the work" from "someone else already did."
    #[error("bridge instance has already been shut down")]
    AlreadyShutDown {
        /// True when the call was given a [`DurableStoreCloser`] and no
        /// shutdown had closed the durable store by the time the call
        /// returned: the store still holds its advisory lock.
        durable_store_open: bool,
    },
    /// The Supervisor drained in time, but the durable store refused to
    /// close. The store keeps its connection and advisory lock, so a reopen
    /// of the same directory fails until the process releases it.
    #[error("durable store failed to close after shutdown: {error}{}", flush_note(Some(.flush)))]
    DurableStoreClose {
        /// Why the store refused to close.
        error: scp_platform::PlatformError,
        /// How the context-snapshot flush, which ran before the close,
        /// ended.
        flush: ShutdownFlush,
    },
    /// The runtime cancelled the shutdown task before it finished, as when
    /// the runtime itself shuts down. The durable store may still hold its
    /// advisory lock.
    #[error("the runtime stopped the shutdown before it finished{}", flush_note(.flush.as_ref()))]
    Interrupted {
        /// How the context-snapshot flush ended, or `None` when the runtime
        /// stopped the shutdown before its flush ended.
        flush: Option<ShutdownFlush>,
    },
}

/// The clause a [`ShutdownError`] message appends for its flush: nothing for
/// a flush that persisted every snapshot or had none to persist, and what
/// went wrong otherwise.
fn flush_note(flush: Option<&ShutdownFlush>) -> String {
    match flush {
        Some(ShutdownFlush::Flushed | ShutdownFlush::Skipped) => String::new(),
        Some(ShutdownFlush::Failed { message }) => format!(
            "; the context-snapshot flush also failed ({message}), so those contexts restore \
             from their last persisted snapshot"
        ),
        Some(ShutdownFlush::TimedOut) => "; the context-snapshot flush did not finish within \
                                          the deadline, so the unflushed contexts restore from \
                                          their last persisted snapshot"
            .to_owned(),
        None => "; the context-snapshot flush had not finished, so the unflushed contexts \
                 restore from their last persisted snapshot"
            .to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub(crate) mod tests {
    use super::*;
    use scp_core::context::LocalTransportProvider;
    use scp_core::context::builder::{ContextCreationError, ContextEventLogProvider};
    use scp_core::crypto::mls::provider::NodeMlsFactory;
    use scp_core::crypto::mls::storage_adapter::{
        OpenMlsStorageAdapter, SpawnBlockingStorageAdapter,
    };
    use std::pin::Pin;

    /// A delete token store in process memory for one test instance.
    pub fn test_delete_tokens() -> Arc<dyn scp_transport::delete_token::DeleteTokenStore> {
        scp_testing::delete_tokens::MemoryDeleteTokenStore::shared()
    }

    /// Test-only in-memory `OpenMLS` storage adapter for the required
    /// `mls_storage` arg of `Supervisor::with_providers`. The runtime never
    /// defaults storage; tests supply this explicit dev affordance.
    fn test_mls_storage() -> Arc<dyn OpenMlsStorageAdapter> {
        Arc::new(SpawnBlockingStorageAdapter::new(Arc::new(
            scp_platform::in_memory::InMemoryStorage::new(),
        )))
    }

    /// The deadline a test passes to `suspend` when the deadline is not what
    /// the test exercises.
    const TEST_DEADLINE: Duration = Duration::from_secs(10);

    /// Outer bound on a lifecycle test, so a regression that hangs a
    /// transition fails the test instead of hanging the run.
    const HANG_LIMIT: Duration = Duration::from_secs(60);

    use scp_core::envelope::outer::OuterEnvelope;
    use scp_transport::{BlobId, RoutingId, SubscriptionStream, TransportAdapter, TransportError};

    // Minimal no-op event-log provider for constructing a ContextManager in
    // tests. Crypto now uses the real `NodeMlsFactory` directly —
    // `ContextCryptoProvider` was deleted in commit 12c.9e of ADR-049.

    struct NoOpEventLog;
    // The async methods carry no `.await`: this test double just returns `Ok`.
    // `ContextEventLogProvider` is an `#[async_trait]` (ADR-049 Decision 7),
    // so the signatures must stay `async fn` to satisfy the trait; the
    // `unused_async` lint is expected and allowed here.
    #[async_trait::async_trait]
    impl ContextEventLogProvider for NoOpEventLog {
        fn event_log_entries(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError>
        {
            Ok(None)
        }

        fn event_log_numbering(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
            // This log is never pruned, so no prune renumbered it.
            Ok(scp_event_log::LogNumbering::Original)
        }

        #[allow(
            clippy::unused_async,
            reason = "async fn required by the ContextEventLogProvider async_trait; body has no await"
        )]
        async fn init_event_log(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
        #[allow(
            clippy::unused_async,
            reason = "async fn required by the ContextEventLogProvider async_trait; body has no await"
        )]
        async fn append_event(
            &self,
            _: &[u8; 32],
            _: scp_event_log::EventType,
            _: &str,
            _: scp_event_log::EventPayload,
            _timestamp_secs: u64,
        ) -> Result<(), ContextCreationError> {
            Ok(())
        }
        #[allow(
            clippy::unused_async,
            reason = "async fn required by the ContextEventLogProvider async_trait; body has no await"
        )]
        async fn destroy_event_log(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
    }

    /// Shuts `instance` down through `shutdown_core_async`, the one shutdown
    /// path, and accepts a repeat call's `AlreadyShutDown`.
    pub async fn shut_down(instance: &CoreFields) {
        let result = instance
            .shutdown_core_async(Duration::from_secs(5), None)
            .await;
        assert!(
            matches!(result, Ok(_) | Err(ShutdownError::AlreadyShutDown { .. })),
            "shutdown failed: {result:?}"
        );
    }

    /// Builds a per-instance Supervisor with test-friendly providers.
    /// Mirrors the FFI bridges' `init_supervisor*` path:
    /// `Supervisor::with_providers` constructs the supervisor and
    /// populates the lifted-provider slots expected by every
    /// `Supervisor::*` passthrough method (ADR-049 commit 12c.9g.3.6 —
    /// the FFI layer no longer touches `ContextManager` directly).
    pub fn test_supervisor() -> Arc<Supervisor> {
        // Use LocalTransportProvider (silently succeeds) for tests.
        // Key resolver returns None — no signature verification in tests.
        let key_resolver: scp_core::context::governance::KeyResolver =
            Arc::new(|_: &scp_did::DID, _: scp_did::SigningKeyId| None);
        let test_did = "did:test:bridge-instance-test".to_owned();
        Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                test_did,
                std::sync::Arc::new(scp_clock::SystemClock),
            )),
            Box::new(LocalTransportProvider),
            Box::new(NoOpEventLog),
            key_resolver,
            None,
            None,
            None,
            None,
            test_mls_storage(),
            scp_core::context::domain_handlers(),
        )
    }

    /// Minimal no-op transport adapter for lifecycle tests.
    struct NoOpAdapter;

    type BoxFut<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

    impl TransportAdapter for NoOpAdapter {
        fn send(&self, _: &OuterEnvelope) -> BoxFut<'_, Result<BlobId, TransportError>> {
            Box::pin(async { Err(TransportError::NotConnected) })
        }
        fn subscribe(
            &self,
            _: &RoutingId,
            _: Option<u64>,
        ) -> BoxFut<'_, Result<SubscriptionStream, TransportError>> {
            Box::pin(async { Err(TransportError::NotConnected) })
        }
        fn unsubscribe(&self, _: &RoutingId) -> BoxFut<'_, Result<(), TransportError>> {
            Box::pin(async { Ok(()) })
        }
        fn query(
            &self,
            _: &RoutingId,
            _: Option<u64>,
        ) -> BoxFut<'_, Result<Vec<OuterEnvelope>, TransportError>> {
            Box::pin(async { Err(TransportError::NotConnected) })
        }
        fn delete(&self, _: &BlobId) -> BoxFut<'_, Result<(), TransportError>> {
            Box::pin(async { Ok(()) })
        }
    }

    fn test_transport_manager() -> scp_transport::TransportManager {
        manager_on("wss://test.example")
    }

    /// A manager holding one no-op adapter connected to `url`.
    pub fn manager_on(url: &str) -> scp_transport::TransportManager {
        scp_transport::TransportManager::new(url.to_owned(), Box::new(NoOpAdapter))
    }

    /// A manager under `profile` holding one no-op adapter per URL in `urls`.
    fn manager_with(
        profile: scp_transport::profile::TransportProfile,
        urls: &[&str],
    ) -> scp_transport::TransportManager {
        let mut manager =
            scp_transport::TransportManager::with_config(&scp_transport::config::TransportConfig {
                profile,
                ..scp_transport::config::TransportConfig::default()
            });
        for url in urls {
            assert!(
                manager
                    .add_adapter((*url).to_owned(), Box::new(NoOpAdapter))
                    .is_none()
            );
        }
        manager
    }

    #[test]
    fn new_creates_instance_with_expected_state() {
        let sup = test_supervisor();
        let instance = CoreFields::with_supervisor(Arc::clone(&sup), test_delete_tokens());

        assert!(!instance.is_shutdown());
        // Verify the Supervisor pointer is the same Arc
        assert!(Arc::ptr_eq(instance.try_supervisor().unwrap(), &sup));
        // Shared state starts empty
        assert!(!instance.has_transport());
        assert!(instance.known_contexts().is_empty());
        assert!(instance.rate_limiters().is_empty());
    }

    #[test]
    fn new_creates_instance_without_supervisor() {
        // BridgeInstance is infrastructure and has no DID
        // requirement — it can exist before any identity is created.
        let instance = CoreFields::new(test_delete_tokens());

        assert!(!instance.has_supervisor());
        assert!(instance.try_supervisor().is_none());
        assert!(!instance.is_shutdown());
    }

    /// `unregister_borrower` removes only the borrower it names, while the
    /// caller still holds that borrower, and reports whether it removed one.
    #[test]
    fn unregister_borrower_removes_only_the_named_borrower() {
        struct Borrower(std::sync::atomic::AtomicBool);
        impl InstanceBorrower for Borrower {
            fn stop(&self) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn stopped(&self) -> bool {
                self.0.load(Ordering::SeqCst)
            }
        }
        let instance = CoreFields::new(test_delete_tokens());
        let a = Arc::new(Borrower(std::sync::atomic::AtomicBool::new(false)));
        let b = Arc::new(Borrower(std::sync::atomic::AtomicBool::new(false)));
        instance.register_borrower(&a);
        instance.register_borrower(&b);
        assert!(instance.has_borrower(&a) && instance.has_borrower(&b));

        assert!(instance.unregister_borrower(&a));
        assert!(!instance.has_borrower(&a));
        assert!(instance.has_borrower(&b));
        assert!(
            !instance.unregister_borrower(&a),
            "a second removal finds nothing"
        );

        instance.stop_borrowers();
        assert!(
            !a.stopped(),
            "shutdown no longer reaches an unregistered borrower"
        );
        assert!(b.stopped());
    }

    /// A stream entry inserted before shutdown begins stays registered; one
    /// inserted after `stop_borrowers`, or after either shutdown transition,
    /// is removed and reported refused, whether it arrives through
    /// `StreamRegistry::insert` or `CoreFields::insert_stream_entry`.
    #[tokio::test]
    async fn stream_registry_insert_refuses_once_shutdown_begins() {
        let instance = CoreFields::new(test_delete_tokens());
        let registry: StreamRegistry<String, u8> = StreamRegistry::new(&instance);
        assert!(registry.insert("live".to_owned(), 1));
        assert!(instance.insert_stream_entry(&registry, "live-2".to_owned(), 1));
        assert!(registry.contains_key("live") && registry.contains_key("live-2"));

        instance.stop_borrowers();
        assert!(!registry.insert("late".to_owned(), 2));
        assert!(!instance.insert_stream_entry(&registry, "late-2".to_owned(), 2));
        assert!(!registry.contains_key("late") && !registry.contains_key("late-2"));
        assert!(
            registry.contains_key("live"),
            "only the late entries are removed"
        );

        let shut = CoreFields::new(test_delete_tokens());
        let shut_registry: StreamRegistry<String, u8> = StreamRegistry::new(&shut);
        shut_down(&shut).await;
        assert!(!shut_registry.insert("after".to_owned(), 3));
        assert!(shut_registry.is_empty());

        let drained = CoreFields::new(test_delete_tokens());
        let drained_registry: StreamRegistry<String, u8> = StreamRegistry::new(&drained);
        let _ = drained
            .shutdown_core_async(Duration::from_millis(50), None)
            .await;
        assert!(!drained_registry.insert("after-drain".to_owned(), 4));
        assert!(drained_registry.is_empty());
    }

    /// `register_or_refuse` accepts an entry before shutdown begins and, once
    /// `stop_borrowers` has run, refuses it with `SCP-CTX-2139`, names the
    /// saga when given one, and leaves no entry.
    #[test]
    fn register_or_refuse_accepts_then_refuses_with_the_late_code() {
        let instance = CoreFields::new(test_delete_tokens());
        let registry: StreamRegistry<String, u8> = StreamRegistry::new(&instance);
        assert_eq!(
            instance.register_or_refuse(&registry, "live".to_owned(), 1, None),
            Ok(())
        );
        assert!(registry.contains_key("live"));

        instance.stop_borrowers();
        assert_eq!(
            instance.register_or_refuse(&registry, "late".to_owned(), 2, None),
            Err(late_registration_refusal(None))
        );
        let (code, message) = instance
            .register_or_refuse(&registry, "late-saga".to_owned(), 3, Some("saga-late-1"))
            .expect_err("a registration after stop_borrowers must be refused");
        assert_eq!(code, crate::error_codes::CTX_2139);
        assert!(message.contains("saga-late-1"), "{message}");
        assert!(!registry.contains_key("late") && !registry.contains_key("late-saga"));
    }

    /// The late-registration refusal carries `SCP-CTX-2139`, not the
    /// `SCP-CTX-2138` of an operation refused before it started, and a saga's
    /// refusal names the saga.
    #[test]
    fn late_registration_refusal_names_code_and_saga() {
        let (code, _) = late_registration_refusal(None);
        assert_eq!(code, crate::error_codes::CTX_2139);
        assert_ne!(code, crate::error_codes::CTX_2138);
        let (code, message) = late_registration_refusal(Some("saga-late-1"));
        assert_eq!(code, crate::error_codes::CTX_2139);
        assert!(message.contains("saga-late-1"), "{message}");
    }

    #[test]
    fn set_supervisor_is_idempotent_once_set() {
        let instance = CoreFields::new(test_delete_tokens());
        let sup1 = test_supervisor();
        instance.set_supervisor(Arc::clone(&sup1));
        assert!(Arc::ptr_eq(instance.try_supervisor().unwrap(), &sup1));

        // Second set is a silent no-op (OnceLock).
        let sup2 = test_supervisor();
        instance.set_supervisor(Arc::clone(&sup2));
        assert!(
            Arc::ptr_eq(instance.try_supervisor().unwrap(), &sup1),
            "set_supervisor must not replace the existing Supervisor"
        );
    }

    #[tokio::test]
    async fn shutdown_without_supervisor_is_safe() {
        // Simulates the case where the bridge was partially initialized
        // (BridgeInstance exists but identity_create / init_supervisor
        // never ran) and then shutdown is called.
        let instance = CoreFields::new(test_delete_tokens());
        assert!(!instance.has_supervisor());
        shut_down(&instance).await;
        assert!(instance.is_shutdown());
    }

    #[tokio::test]
    async fn shutdown_transitions_flag_permanently() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        assert!(!instance.is_shutdown());
        shut_down(&instance).await;
        assert!(instance.is_shutdown());

        // Calling shutdown again is a no-op — still true
        shut_down(&instance).await;
        assert!(instance.is_shutdown());
    }

    #[test]
    fn supervisor_returns_shared_reference() {
        let sup = test_supervisor();
        let instance = CoreFields::with_supervisor(Arc::clone(&sup), test_delete_tokens());

        // Both should point to the same Supervisor allocation
        assert!(Arc::ptr_eq(instance.try_supervisor().unwrap(), &sup));
    }

    #[test]
    fn is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CoreFields>();
    }

    // -----------------------------------------------------------------
    // Transport tests
    // -----------------------------------------------------------------

    #[test]
    fn transport_starts_empty() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(!instance.has_transport());
        assert_eq!(
            instance.with_transport(|_| ()).unwrap_err(),
            TransportLockError::NotInitialized
        );
    }

    #[test]
    fn clear_transport_when_empty_is_ok() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(instance.clear_transport().is_ok());
        assert!(!instance.has_transport());
    }

    // -----------------------------------------------------------------
    // Known context tests
    // -----------------------------------------------------------------

    #[test]
    fn register_and_retrieve_known_context() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let known = KnownContext {
            routing_id: [42u8; 32],
            relay_url: Some("wss://relay.example.com".to_owned()),
            member_did: "did:dht:zalice".to_owned(),
            last_seen: 1_700_000_000,
        };
        instance.register_known_context("ctx-1", known);
        assert_eq!(instance.known_contexts().len(), 1);

        let all = instance.all_known_contexts();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, "ctx-1");
        assert_eq!(all[0].1.routing_id, [42u8; 32]);
        assert_eq!(all[0].1.member_did, "did:dht:zalice");
    }

    #[test]
    fn known_contexts_for_member_filters() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.register_known_context(
            "ctx-alice",
            KnownContext {
                routing_id: [1u8; 32],
                relay_url: None,
                member_did: "did:dht:zalice".to_owned(),
                last_seen: 100,
            },
        );
        instance.register_known_context(
            "ctx-bob",
            KnownContext {
                routing_id: [2u8; 32],
                relay_url: None,
                member_did: "did:dht:zbob".to_owned(),
                last_seen: 200,
            },
        );

        let alice_contexts = instance.known_contexts_for_member("did:dht:zalice");
        assert_eq!(alice_contexts.len(), 1);
        assert_eq!(alice_contexts[0].0, "ctx-alice");

        let bob_contexts = instance.known_contexts_for_member("did:dht:zbob");
        assert_eq!(bob_contexts.len(), 1);
        assert_eq!(bob_contexts[0].0, "ctx-bob");

        let nobody_contexts = instance.known_contexts_for_member("did:dht:znobody");
        assert!(nobody_contexts.is_empty());
    }

    #[test]
    fn remove_known_context_works() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.register_known_context(
            "ctx-1",
            KnownContext {
                routing_id: [0u8; 32],
                relay_url: None,
                member_did: "did:dht:ztest".to_owned(),
                last_seen: 0,
            },
        );
        assert_eq!(instance.known_contexts().len(), 1);
        instance.remove_known_context("ctx-1");
        assert!(instance.known_contexts().is_empty());
    }

    // -----------------------------------------------------------------
    // Rate limiter tests
    // -----------------------------------------------------------------

    #[test]
    fn rate_limiter_creates_default_on_first_access() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(instance.rate_limiters().is_empty());

        // Accessing a non-existent tracker creates a default one
        instance.with_rate_limit_tracker("did:dht:zalice", |_tracker| {});
        assert_eq!(instance.rate_limiters().len(), 1);
    }

    // -----------------------------------------------------------------
    // TransportLockError tests
    // -----------------------------------------------------------------

    #[test]
    fn transport_lock_error_display() {
        assert_eq!(
            TransportLockError::Poisoned.to_string(),
            "transport operation failed \u{2014} internal error"
        );
        assert_eq!(
            TransportLockError::NotInitialized.to_string(),
            "transport not initialized \u{2014} call transport_connect first"
        );
        assert_eq!(
            TransportLockError::InUse.to_string(),
            "transport is busy \u{2014} try again later"
        );
        assert_eq!(
            TransportLockError::Rejected("bridge is shut down".to_owned()).to_string(),
            "transport operation rejected: bridge is shut down"
        );
    }

    // -----------------------------------------------------------------
    // Lifecycle tests (suspend / resume / shutdown)
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn suspend_clears_transport() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .set_transport(Arc::new(test_transport_manager()))
            .unwrap();
        assert!(instance.has_transport());

        instance.suspend(TEST_DEADLINE).await.unwrap();

        assert!(!instance.has_transport());
        assert!(instance.is_suspended());
    }

    #[tokio::test]
    async fn suspend_is_noop_when_shutdown() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        shut_down(&instance).await;

        // Suspending an already-shutdown instance is a no-op (not an error)
        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert!(instance.is_shutdown());
        assert!(!instance.is_suspended());
    }

    #[tokio::test]
    async fn resume_clears_suspended_flag() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert!(instance.is_suspended());

        instance.resume().await.unwrap();
        assert!(!instance.is_suspended());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_fails_after_shutdown() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        shut_down(&instance).await;

        let err = instance.resume().await.unwrap_err();
        assert_eq!(err, LifecycleError::AlreadyShutDown);
        assert_eq!(
            err.to_string(),
            "bridge instance has been permanently shut down"
        );
    }

    #[tokio::test]
    async fn shutdown_is_idempotent() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        // Register some state
        instance.register_known_context(
            "ctx-1",
            KnownContext {
                routing_id: [0u8; 32],
                relay_url: None,
                member_did: "did:dht:ztest".to_owned(),
                last_seen: 0,
            },
        );
        instance.with_rate_limit_tracker("did:dht:ztest", |_| {});

        shut_down(&instance).await;
        assert!(instance.is_shutdown());
        assert!(instance.known_contexts().is_empty());
        assert!(instance.rate_limiters().is_empty());

        // Second call is a no-op
        shut_down(&instance).await;
        assert!(instance.is_shutdown());
    }

    #[tokio::test]
    async fn shutdown_clears_registries() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        // Populate registries
        instance.register_known_context(
            "ctx-a",
            KnownContext {
                routing_id: [1u8; 32],
                relay_url: Some("wss://r.example.com".to_owned()),
                member_did: "did:dht:zalice".to_owned(),
                last_seen: 100,
            },
        );
        instance.register_known_context(
            "ctx-b",
            KnownContext {
                routing_id: [2u8; 32],
                relay_url: None,
                member_did: "did:dht:zbob".to_owned(),
                last_seen: 200,
            },
        );
        instance.with_rate_limit_tracker("did:dht:zalice", |_| {});
        instance.with_rate_limit_tracker("did:dht:zbob", |_| {});

        assert_eq!(instance.known_contexts().len(), 2);
        assert_eq!(instance.rate_limiters().len(), 2);

        shut_down(&instance).await;

        assert!(instance.known_contexts().is_empty());
        assert!(instance.rate_limiters().is_empty());
    }

    #[tokio::test]
    async fn shutdown_clears_suspended_flag() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert!(instance.is_suspended());

        shut_down(&instance).await;
        assert!(instance.is_shutdown());
        // Shutdown supersedes suspension
        assert!(!instance.is_suspended());
    }

    #[test]
    fn new_instance_is_not_suspended() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(!instance.is_suspended());
    }

    #[test]
    fn lifecycle_error_display() {
        assert_eq!(
            LifecycleError::AlreadyShutDown.to_string(),
            "bridge instance has been permanently shut down"
        );
        assert_eq!(
            LifecycleError::Suspended.to_string(),
            "bridge is suspended \u{2014} call resume() before performing operations"
        );
    }

    #[test]
    fn check_ready_passes_when_active() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(instance.check_ready().is_ok());
    }

    #[tokio::test]
    async fn check_ready_fails_when_shutdown() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        shut_down(&instance).await;
        let err = instance.check_ready().unwrap_err();
        assert_eq!(err, LifecycleError::AlreadyShutDown);
    }

    #[tokio::test]
    async fn check_ready_fails_when_suspended() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.suspend(TEST_DEADLINE).await.unwrap();
        let err = instance.check_ready().unwrap_err();
        assert_eq!(err, LifecycleError::Suspended);
    }

    #[tokio::test]
    async fn check_ready_passes_after_resume() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert!(instance.check_ready().is_err());
        instance.resume().await.unwrap();
        assert!(instance.check_ready().is_ok());
    }

    #[test]
    fn known_contexts_cap_evicts_oldest() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        // Register MAX_KNOWN_CONTEXTS entries.
        for i in 0..MAX_KNOWN_CONTEXTS {
            instance.register_known_context(
                &format!("ctx-{i}"),
                KnownContext {
                    routing_id: [0u8; 32],
                    relay_url: None,
                    member_did: "did:dht:ztest".to_owned(),
                    last_seen: i as u64,
                },
            );
        }
        assert_eq!(instance.known_contexts().len(), MAX_KNOWN_CONTEXTS);

        // Register one more — should evict ctx-0 (smallest last_seen = 0).
        instance.register_known_context(
            "ctx-new",
            KnownContext {
                routing_id: [0u8; 32],
                relay_url: None,
                member_did: "did:dht:ztest".to_owned(),
                last_seen: MAX_KNOWN_CONTEXTS as u64,
            },
        );
        assert_eq!(instance.known_contexts().len(), MAX_KNOWN_CONTEXTS);
        assert!(instance.known_contexts().get("ctx-new").is_some());
        assert!(instance.known_contexts().get("ctx-0").is_none());
    }

    #[test]
    fn rate_limiter_cap_evicts_oldest() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        // Fill up to capacity.
        for i in 0..MAX_RATE_LIMITERS {
            instance.with_rate_limit_tracker(&format!("did:dht:z{i}"), |_| {});
        }
        assert_eq!(instance.rate_limiters().len(), MAX_RATE_LIMITERS);

        // Next new DID evicts an oldest entry and persists the new one.
        let result = instance.with_rate_limit_tracker("did:dht:znew", |_| 42);
        assert_eq!(result, 42);
        // Registry remains at capacity (one evicted, one added).
        assert_eq!(instance.rate_limiters().len(), MAX_RATE_LIMITERS);
        // The new DID is now persisted.
        assert!(
            instance.rate_limiters().contains_key("did:dht:znew"),
            "new DID should be persisted after eviction"
        );
    }

    // -----------------------------------------------------------------
    // Shutdown hook tests
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_hooks_are_called_on_shutdown() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        let counter = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&counter);
        let c2 = Arc::clone(&counter);

        instance.register_shutdown_hook(Box::new(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        }));
        instance.register_shutdown_hook(Box::new(move || {
            c2.fetch_add(10, Ordering::SeqCst);
        }));

        // Before shutdown: hooks haven't run
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        shut_down(&instance).await;

        // Both hooks ran
        assert_eq!(counter.load(Ordering::SeqCst), 11);
    }

    #[tokio::test]
    async fn shutdown_hooks_run_only_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        let counter = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&counter);

        instance.register_shutdown_hook(Box::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
        }));

        shut_down(&instance).await;
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        // Second shutdown is idempotent — hooks don't run again
        shut_down(&instance).await;
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn register_hook_after_shutdown_runs_immediately() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        shut_down(&instance).await;

        let ran = Arc::new(AtomicBool::new(false));
        let r = Arc::clone(&ran);

        // Registering after shutdown runs the hook immediately — shutdown()
        // already drained the hook Vec, so a late registration must fire
        // eagerly to guarantee cleanup.
        instance.register_shutdown_hook(Box::new(move || {
            r.store(true, Ordering::SeqCst);
        }));

        assert!(
            ran.load(Ordering::SeqCst),
            "hook registered after shutdown must run immediately"
        );
    }

    // -----------------------------------------------------------------
    // set_transport lifecycle guard tests
    // -----------------------------------------------------------------

    /// Every install path refuses a shut-down instance and leaves it with no
    /// transport, so a resume that races a shutdown cannot leave a live
    /// transport behind.
    #[tokio::test]
    async fn every_transport_install_rejects_after_shutdown() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        shut_down(&instance).await;

        let installs: [(&str, Result<(), TransportLockError>); 3] = [
            (
                "set_transport",
                instance.set_transport(Arc::new(test_transport_manager())),
            ),
            (
                "install_transport",
                instance.install_transport(Arc::new(test_transport_manager())),
            ),
            (
                "swap_transport",
                instance
                    .swap_transport(Arc::new(test_transport_manager()))
                    .map(drop),
            ),
        ];
        for (install, result) in installs {
            assert!(
                matches!(&result, Err(TransportLockError::Rejected(msg)) if msg.contains("shut down")),
                "{install} after shutdown: {result:?}"
            );
        }
        assert!(!instance.has_transport());
        assert!(instance.pending_relay_urls().is_empty());
    }

    /// A shutdown of an instance with no Supervisor records its flush as
    /// `Skipped` before the store closes, so a shutdown interrupted after
    /// that point reports no unflushed context.
    #[tokio::test]
    async fn a_shutdown_without_a_supervisor_records_a_skipped_flush() {
        let instance = CoreFields::new(test_delete_tokens());
        let outcome = instance
            .shutdown_core_async(TEST_DEADLINE, None)
            .await
            .unwrap();
        assert_eq!(outcome.flush(), &ShutdownFlush::Skipped);
        assert_eq!(
            instance.shutdown_flush.get(),
            Some(&ShutdownFlush::Skipped),
            "the Skipped flush is kept for a shutdown the runtime interrupts later"
        );
    }

    #[tokio::test]
    async fn set_transport_rejects_when_suspended() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.suspend(TEST_DEADLINE).await.unwrap();

        let err = instance
            .set_transport(Arc::new(test_transport_manager()))
            .unwrap_err();
        assert!(
            matches!(err, TransportLockError::Rejected(_)),
            "expected Rejected, got {err:?}"
        );
        assert!(err.to_string().contains("suspended"));
    }

    #[tokio::test]
    async fn set_transport_accepts_after_resume() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.suspend(TEST_DEADLINE).await.unwrap();
        instance.resume().await.unwrap();

        assert!(
            instance
                .set_transport(Arc::new(test_transport_manager()))
                .is_ok()
        );
        assert!(instance.has_transport());
    }

    // -----------------------------------------------------------------
    // Post-shutdown hook panic safety
    // -----------------------------------------------------------------

    #[tokio::test]
    #[allow(clippy::panic)]
    async fn register_hook_after_shutdown_catches_panic() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        shut_down(&instance).await;

        // A panicking hook registered after shutdown must not propagate.
        instance.register_shutdown_hook(Box::new(|| {
            panic!("deliberate panic in post-shutdown hook test");
        }));

        // If we got here, the panic was caught.
        assert!(instance.is_shutdown());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn register_hook_race_with_shutdown_never_drops_hook() {
        // Stress test for the TOCTOU race between `is_shutdown()` and the
        // `shutdown_hooks.lock()` acquisition in `register_shutdown_hook`.
        //
        // Before the double-check fix, a hook registered on thread B
        // between the first `is_shutdown()` check (false) and the push
        // after lock acquisition could land in a hook vec that
        // `shutdown()` had already drained on thread A — silently losing
        // the hook. The fix rechecks `is_shutdown()` under the lock and
        // runs the hook inline when shutdown raced us.
        //
        // This test verifies the contract: every hook registered must
        // either run (inline or during shutdown()) or not be registered
        // at all. It cannot be forgotten.
        use std::sync::atomic::{AtomicUsize, Ordering};

        for _ in 0..50 {
            let instance = Arc::new(CoreFields::with_supervisor(
                test_supervisor(),
                test_delete_tokens(),
            ));
            let fired = Arc::new(AtomicUsize::new(0));

            // Thread B: register several hooks concurrently with shutdown.
            let inst_b = Arc::clone(&instance);
            let fired_b = Arc::clone(&fired);
            let b = std::thread::spawn(move || {
                for _ in 0..100 {
                    let f = Arc::clone(&fired_b);
                    inst_b.register_shutdown_hook(Box::new(move || {
                        f.fetch_add(1, Ordering::SeqCst);
                    }));
                }
            });

            // Task A: trigger shutdown while B is still registering.
            let inst_a = Arc::clone(&instance);
            let a = tokio::spawn(async move {
                shut_down(&inst_a).await;
            });

            a.await.unwrap();
            b.join().unwrap();

            // Every one of the 100 hooks must have fired — none may be
            // silently dropped. They either ran during shutdown() or ran
            // immediately on the late-registration path.
            assert_eq!(
                fired.load(Ordering::SeqCst),
                100,
                "every registered hook must run; race must not drop any"
            );
        }
    }

    // -----------------------------------------------------------------
    // Shutdown hook: hooks run exactly once, modify external state
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_hook_modifies_external_state() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let state = Arc::new(AtomicBool::new(false));
        let state2 = Arc::clone(&state);

        instance.register_shutdown_hook(Box::new(move || {
            state2.store(true, Ordering::SeqCst);
        }));

        // Hook has not run yet.
        assert!(
            !state.load(Ordering::SeqCst),
            "hook must not run before shutdown"
        );

        shut_down(&instance).await;

        assert!(
            state.load(Ordering::SeqCst),
            "hook must have modified external state during shutdown"
        );
    }

    #[tokio::test]
    #[allow(clippy::panic)]
    async fn multiple_hooks_all_run_even_if_one_panics() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let counter = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&counter);
        let c3 = Arc::clone(&counter);

        // Hook 1: increments counter.
        instance.register_shutdown_hook(Box::new(move || {
            c1.fetch_add(1, Ordering::SeqCst);
        }));
        // Hook 2: panics — must not prevent hook 3 from running.
        instance.register_shutdown_hook(Box::new(|| {
            panic!("deliberate panic to test isolation between hooks");
        }));
        // Hook 3: increments counter.
        instance.register_shutdown_hook(Box::new(move || {
            c3.fetch_add(1, Ordering::SeqCst);
        }));

        shut_down(&instance).await;

        // Hooks 1 and 3 both ran despite hook 2 panicking.
        assert_eq!(
            counter.load(Ordering::SeqCst),
            2,
            "hooks 1 and 3 must both run even when hook 2 panics"
        );
    }

    // -----------------------------------------------------------------
    // Economy tests
    // -----------------------------------------------------------------

    #[test]
    fn economy_budget_creates_default_on_first_access() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let remaining = instance.with_economy_budget("ctx-1", |tracker| {
            tracker.remaining(&scp_did::DID::from("did:dht:zalice"))
        });
        assert_eq!(remaining.value(), 0);
    }

    #[test]
    fn economy_budget_mut_grants_and_reads() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let did = scp_did::DID::from("did:dht:zalice");
        instance.with_economy_budget_mut("ctx-eco", |tracker| {
            tracker.grant(&did, scp_protocol::economy::Amount::new(500));
        });
        let remaining = instance.with_economy_budget("ctx-eco", |tracker| tracker.remaining(&did));
        assert_eq!(remaining.value(), 500);
    }

    #[test]
    fn economy_antispam_creates_default_on_first_access() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let did = scp_did::DID::from("did:dht:zbob");
        let velocity =
            instance.with_economy_antispam("ctx-spam", |tracker| tracker.get_velocity(&did, 1000));
        assert_eq!(velocity, 0);
    }

    #[test]
    fn remove_economy_state_clears_both() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let did = scp_did::DID::from("did:dht:zalice");
        instance.with_economy_budget_mut("ctx-rm", |tracker| {
            tracker.grant(&did, scp_protocol::economy::Amount::new(100));
        });
        instance.with_economy_antispam("ctx-rm", |tracker| {
            tracker.record_message(&did, 1000);
        });

        instance.remove_economy_state("ctx-rm");

        // Budget should be fresh (zero) after removal.
        let remaining = instance.with_economy_budget("ctx-rm", |tracker| tracker.remaining(&did));
        assert_eq!(remaining.value(), 0);
    }

    #[test]
    fn economy_existing_context_id_bypasses_capacity_check() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let did = scp_did::DID::from("did:dht:zalice");

        // Create one entry.
        instance.with_economy_budget_mut("ctx-exist", |tracker| {
            tracker.grant(&did, scp_protocol::economy::Amount::new(777));
        });

        // Reading the same context ID when the map is non-empty uses the
        // existing entry (not ephemeral).
        let remaining =
            instance.with_economy_budget("ctx-exist", |tracker| tracker.remaining(&did));
        assert_eq!(
            remaining.value(),
            777,
            "existing entry must be served, not an ephemeral default"
        );
    }

    #[tokio::test]
    async fn economy_accessors_use_ephemeral_after_shutdown() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let did = scp_did::DID::from("did:dht:zalice");

        // Grant a budget before shutdown.
        instance.with_economy_budget_mut("ctx-sd", |tracker| {
            tracker.grant(&did, scp_protocol::economy::Amount::new(500));
        });

        shut_down(&instance).await;

        // Post-shutdown: budget should be empty (ephemeral), NOT re-populate the map.
        let remaining = instance.with_economy_budget("ctx-sd", |tracker| tracker.remaining(&did));
        assert_eq!(
            remaining.value(),
            0,
            "post-shutdown economy_budget must use ephemeral tracker"
        );

        // The DashMap must remain empty — economy_budget must NOT re-insert.
        assert!(
            instance.economy_budgets.is_empty(),
            "economy_budgets must not be re-populated after shutdown"
        );

        // with_economy_budget_mut also returns ephemeral.
        instance.with_economy_budget_mut("ctx-sd2", |tracker| {
            tracker.grant(&did, scp_protocol::economy::Amount::new(100));
        });
        assert!(
            instance.economy_budgets.is_empty(),
            "economy_budgets must not be re-populated after shutdown via _mut"
        );

        // with_economy_antispam also returns ephemeral.
        instance.with_economy_antispam("ctx-sd3", |tracker| {
            tracker.record_message(&did, 1000);
        });
        assert!(
            instance.economy_antispam.is_empty(),
            "economy_antispam must not be re-populated after shutdown"
        );
    }

    // -----------------------------------------------------------------
    // DID resolver tests
    // -----------------------------------------------------------------

    #[test]
    fn did_resolver_starts_none() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(instance.did_resolver().is_none());
    }

    // -----------------------------------------------------------------
    // Shutdown clears new registries
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_clears_economy_state() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());

        // Populate economy
        let did = scp_did::DID::from("did:dht:zalice");
        instance.with_economy_budget_mut("ctx-sd", |tracker| {
            tracker.grant(&did, scp_protocol::economy::Amount::new(100));
        });
        instance.with_economy_antispam("ctx-sd", |_| {});

        shut_down(&instance).await;

        // Economy DashMaps should be cleared
        assert!(instance.economy_budgets.is_empty());
        assert!(instance.economy_antispam.is_empty());
    }

    // -----------------------------------------------------------------
    // AC 2: persistence field and accessor
    // -----------------------------------------------------------------

    /// The bridge's relay-contact store is the supervisor's: a contact the
    /// supervisor's store records is the one the bridge reads, and a bridge
    /// with no supervisor has no store.
    #[tokio::test]
    async fn relay_contact_store_is_the_supervisors() {
        use scp_core::context::providers::InMemoryPersistence;

        let instance = CoreFields::with_persistence(
            Box::new(InMemoryPersistence::new()),
            test_delete_tokens(),
        );
        assert!(instance.relay_contact_store().is_none());
        let supervisor = test_supervisor();
        instance.set_supervisor(Arc::clone(&supervisor));
        supervisor
            .relay_contact_store()
            .store_last_relay_contact("ctx", 7)
            .await
            .unwrap();
        let bridge_store = instance
            .relay_contact_store()
            .expect("supervisor installed");
        assert_eq!(
            bridge_store.load_last_relay_contact("ctx").await.unwrap(),
            Some(7)
        );
    }

    #[test]
    fn new_instance_has_no_persistence() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(
            instance.persistence().is_none(),
            "new() must not have a persistence provider"
        );
    }

    #[test]
    fn with_persistence_sets_provider() {
        use scp_core::context::providers::InMemoryPersistence;

        let persistence = Box::new(InMemoryPersistence::new());
        let instance = CoreFields::with_persistence(persistence, test_delete_tokens());
        instance.set_supervisor(test_supervisor());
        assert!(
            instance.persistence().is_some(),
            "with_persistence() must set the persistence provider"
        );
    }

    // -----------------------------------------------------------------
    // AC 4: relay URL tracking (multi-URL since #1678)
    // -----------------------------------------------------------------

    #[test]
    fn pending_relay_urls_is_empty_by_default() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert!(instance.pending_relay_urls().is_empty());
        assert!(!instance.has_pending_relay_urls());
    }

    #[test]
    fn add_relay_url_stores_urls() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://relay1.example.com".to_owned());
        instance.add_relay_url("wss://relay2.example.com".to_owned());
        let urls = instance.pending_relay_urls();
        assert_eq!(urls.len(), 2);
        assert!(urls.contains("wss://relay1.example.com"));
        assert!(urls.contains("wss://relay2.example.com"));
    }

    #[test]
    fn context_relay_urls_is_the_sorted_set_of_the_installed_manager() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert_eq!(instance.context_relay_urls(), Ok(Vec::new()));
        instance
            .install_transport(Arc::new(manager_on("wss://relay2.example.com")))
            .unwrap();
        instance
            .add_relay_adapter("wss://relay1.example.com".to_owned(), Box::new(NoOpAdapter))
            .unwrap();
        // A URL registered only for reconnect names no adapter.
        instance.add_relay_url("wss://relay3.example.com".to_owned());
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec![
                "wss://relay1.example.com".to_owned(),
                "wss://relay2.example.com".to_owned(),
            ])
        );
        assert_eq!(instance.pending_relay_urls().len(), 3);
    }

    #[test]
    fn install_transport_replaces_the_relay_set_of_the_replaced_manager() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .install_transport(Arc::new(manager_on("wss://a.example")))
            .unwrap();
        instance
            .install_transport(Arc::new(manager_on("wss://b.example")))
            .unwrap();
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec!["wss://b.example".to_owned()]),
            "the replaced manager's relay is no longer connected"
        );
        assert_eq!(
            instance.pending_relay_urls(),
            HashSet::from(["wss://b.example".to_owned()])
        );
    }

    #[test]
    fn set_transport_keeps_the_pending_set_and_records_only_its_own_relays() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://a.example".to_owned());
        instance.add_relay_url("wss://b.example".to_owned());
        instance
            .set_transport(Arc::new(manager_on("wss://a.example")))
            .unwrap();
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec!["wss://a.example".to_owned()]),
            "a pending relay the manager has no adapter for hosts nothing"
        );
        assert_eq!(instance.pending_relay_urls().len(), 2);
    }

    #[test]
    fn add_relay_adapter_budget_eviction_removes_the_evicted_relay_everywhere() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .install_transport(Arc::new(manager_with(
                scp_transport::profile::TransportProfile::Constrained,
                &["wss://r0.example"],
            )))
            .unwrap();
        assert_eq!(
            instance.add_relay_adapter("wss://r1.example".to_owned(), Box::new(NoOpAdapter)),
            Ok(2)
        );
        // The third adapter exceeds the Constrained budget of 2 and evicts
        // the least recently used adapter, r0.
        assert_eq!(
            instance.add_relay_adapter("wss://r2.example".to_owned(), Box::new(NoOpAdapter)),
            Ok(2)
        );
        let recorded = instance.context_relay_urls().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(
            !recorded.contains(&"wss://r0.example".to_owned()),
            "an evicted relay hosts nothing"
        );
        assert!(recorded.contains(&"wss://r2.example".to_owned()));
        let pending = instance.pending_relay_urls();
        assert_eq!(pending.len(), 2);
        assert!(
            !pending.contains("wss://r0.example"),
            "a resume does not redial a relay the budget dropped"
        );
    }

    #[test]
    fn add_relay_adapter_without_a_transport_is_not_initialized() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        assert_eq!(
            instance.add_relay_adapter("wss://a.example".to_owned(), Box::new(NoOpAdapter)),
            Err(TransportLockError::NotInitialized)
        );
        assert!(instance.pending_relay_urls().is_empty());
    }

    #[test]
    fn add_relay_adapter_while_a_task_holds_the_manager_is_in_use() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .install_transport(Arc::new(manager_on("wss://a.example")))
            .unwrap();
        let held = instance.get_transport_arc().unwrap();
        assert_eq!(
            instance.add_relay_adapter("wss://b.example".to_owned(), Box::new(NoOpAdapter)),
            Err(TransportLockError::InUse)
        );
        drop(held);
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec!["wss://a.example".to_owned()])
        );
        assert!(!instance.pending_relay_urls().contains("wss://b.example"));
    }

    #[test]
    fn context_relay_urls_is_empty_without_an_installed_transport() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://pending.example".to_owned());
        assert_eq!(
            instance.context_relay_urls(),
            Ok(Vec::new()),
            "a pending relay with no transport hosts nothing"
        );
        instance
            .install_transport(Arc::new(manager_on("wss://a.example")))
            .unwrap();
        instance.clear_transport().unwrap();
        assert_eq!(instance.context_relay_urls(), Ok(Vec::new()));
        assert!(
            instance.pending_relay_urls().contains("wss://a.example"),
            "clear_transport keeps the relay for reconnect"
        );
    }

    /// The known-context cache names the first relay of the runtime's stored
    /// set, not the bridge's installed transport, so a context joined onto
    /// another relay set is cached with that set's relay.
    #[tokio::test]
    async fn register_known_context_from_runtime_reads_the_stored_relay_set() {
        let sup = test_supervisor();
        let stored = vec![
            "wss://relay-b.example/scp/v1".to_owned(),
            "wss://relay-a.example/scp/v1".to_owned(),
        ];
        sup.create_context(
            "known-from-runtime".to_owned(),
            scp_core::context::ContextParams {
                ceiling: vec![scp_core::context::Capability::MessagesRead],
                ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                    "did:dht:zknownfromruntime",
                ))
            },
            scp_did::DID::from("did:dht:zknownfromruntime"),
            None,
            stored,
        )
        .await
        .expect("create context");
        let instance = CoreFields::with_supervisor(sup, test_delete_tokens());
        instance
            .install_transport(Arc::new(manager_on("wss://bridge.example")))
            .unwrap();

        instance
            .register_known_context_from_runtime("known-from-runtime", [7; 32], "m".to_owned(), 5)
            .await;
        let known = instance
            .known_contexts()
            .get("known-from-runtime")
            .map(|e| e.value().clone())
            .expect("registered");
        assert_eq!(
            known.relay_url.as_deref(),
            Some("wss://relay-b.example/scp/v1")
        );
        assert_eq!(known.routing_id, [7; 32]);
        assert_eq!(known.member_did, "m");
        assert_eq!(known.last_seen, 5);

        // A context the runtime does not hold has no stored set.
        instance
            .register_known_context_from_runtime("not-in-runtime", [8; 32], "m".to_owned(), 5)
            .await;
        assert_eq!(
            instance
                .known_contexts()
                .get("not-in-runtime")
                .map(|e| e.value().relay_url.clone()),
            Some(None)
        );
    }

    /// Without a supervisor there is no stored relay set, so the cache records
    /// no relay even when the bridge has a transport installed.
    #[tokio::test]
    async fn register_known_context_from_runtime_without_supervisor_records_no_relay() {
        let instance = CoreFields::new(test_delete_tokens());
        instance
            .install_transport(Arc::new(manager_on("wss://bridge.example")))
            .unwrap();
        instance
            .register_known_context_from_runtime("ctx", [1; 32], "m".to_owned(), 1)
            .await;
        assert_eq!(
            instance
                .known_contexts()
                .get("ctx")
                .map(|e| e.value().relay_url.clone()),
            Some(None)
        );
    }

    #[test]
    fn add_relay_url_deduplicates() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://relay.example.com".to_owned());
        instance.add_relay_url("wss://relay.example.com".to_owned());
        assert_eq!(instance.pending_relay_urls().len(), 1);
    }

    #[test]
    fn remove_relay_url_drops_entry() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://relay1.example.com".to_owned());
        instance.add_relay_url("wss://relay2.example.com".to_owned());
        instance.remove_relay_url("wss://relay1.example.com");
        let urls = instance.pending_relay_urls();
        assert_eq!(urls.len(), 1);
        assert!(urls.contains("wss://relay2.example.com"));
    }

    #[tokio::test]
    async fn add_relay_url_after_shutdown_is_noop() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        shut_down(&instance).await;
        instance.add_relay_url("wss://relay.example.com".to_owned());
        assert!(
            instance.pending_relay_urls().is_empty(),
            "add_relay_url must not resurrect the relay_urls set after shutdown \
             cleared it — that would leak a URL into a subsequent resume attempt"
        );
        assert!(!instance.has_pending_relay_urls());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn add_relay_url_race_with_shutdown_never_leaks_urls() {
        // Regression: if `add_relay_url`'s `is_shutdown()` check happens
        // outside the lock, a concurrent shutdown can clear the URL set
        // between the check and the insert. The post-condition of a
        // completed shutdown is that `pending_relay_urls()` is empty; if
        // the race leaves any URL behind, a subsequent `resume()` would
        // dial a relay the caller already walked away from.
        //
        // Run 50 trials × 100 concurrent URL adds racing against shutdown.
        // Each trial constructs a fresh instance, launches a writer thread
        // pushing 100 distinct URLs, concurrently shuts the instance down,
        // joins both, and asserts the post-shutdown URL set is empty.
        use std::thread;
        for trial in 0..50 {
            let instance = Arc::new(CoreFields::with_supervisor(
                test_supervisor(),
                test_delete_tokens(),
            ));
            let writer_instance = Arc::clone(&instance);
            let writer = thread::spawn(move || {
                for i in 0..100 {
                    writer_instance.add_relay_url(format!("wss://relay{i}.example.com"));
                }
            });
            let shutdown_instance = Arc::clone(&instance);
            let shutter = tokio::spawn(async move {
                shut_down(&shutdown_instance).await;
            });
            writer.join().unwrap();
            shutter.await.unwrap();
            assert!(
                instance.pending_relay_urls().is_empty(),
                "trial {trial}: relay URLs leaked past shutdown — \
                 add_relay_url admitted a writer after shutdown cleared the set"
            );
            assert!(!instance.has_pending_relay_urls());
        }
    }

    #[test]
    fn clear_transport_preserves_relay_urls() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .set_transport(Arc::new(test_transport_manager()))
            .unwrap();
        instance.add_relay_url("wss://relay.example.com".to_owned());
        assert!(instance.has_pending_relay_urls());

        instance.clear_transport().unwrap();
        assert!(
            instance
                .pending_relay_urls()
                .contains("wss://relay.example.com"),
            "clear_transport must preserve relay URLs so callers can reconnect"
        );
    }

    #[tokio::test]
    async fn suspend_preserves_relay_urls() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .set_transport(Arc::new(test_transport_manager()))
            .unwrap();
        instance.add_relay_url("wss://relay.example.com".to_owned());

        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert!(
            instance
                .pending_relay_urls()
                .contains("wss://relay.example.com"),
            "suspend must preserve relay URLs so callers can reconnect after resume"
        );
    }

    #[tokio::test]
    async fn reconnect_transport_if_pending_is_noop_when_empty() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        // No URLs registered — should return Ok(()) without touching
        // the transport.
        assert!(
            instance.reconnect_transport_if_pending().await.is_ok(),
            "reconnect must succeed when no URLs are pending"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconnect_transport_if_pending_rejects_after_shutdown() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://relay.example.com".to_owned());
        shut_down(&instance).await;
        let result = instance.reconnect_transport_if_pending().await;
        assert!(
            matches!(result, Err(LifecycleError::AlreadyShutDown)),
            "shutdown must short-circuit with AlreadyShutDown, got {result:?}"
        );
    }

    /// Polls `reconnect` exactly once and asserts it is still pending.
    ///
    /// `reconnect_transport_if_pending` runs synchronously from entry
    /// through the `is_shutdown()` check, the reconnect-cancel token
    /// snapshot and the dial spawns until it parks in its collect
    /// `select!`. A pending first poll therefore proves the reconnect is
    /// in flight past the shutdown check, holding the token that a later
    /// `suspend()` / `shutdown()` cancels. The first poll is pending only
    /// while a dial is still outstanding, so callers dial
    /// [`stalling_relay_url`].
    async fn poll_reconnect_into_dial<F>(reconnect: &mut std::pin::Pin<&mut F>)
    where
        F: std::future::Future<Output = Result<(), LifecycleError>>,
    {
        let first =
            std::future::poll_fn(|cx| std::task::Poll::Ready(reconnect.as_mut().poll(cx))).await;
        assert!(
            first.is_pending(),
            "reconnect must park in its dial phase on the first poll, got {first:?}"
        );
    }

    /// Binds a loopback listener that never accepts and returns it with
    /// its `ws://` URL. A loopback `ws://` URL passes relay URL
    /// validation, the kernel completes the TCP handshake from the listen
    /// backlog, and the WebSocket handshake response never arrives, so a
    /// reconnect dial to the URL stays outstanding until
    /// `RECONNECT_PER_URL_TIMEOUT` while the listener is alive.
    async fn stalling_relay_url() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        (listener, url)
    }

    /// Asserts `result` is the error the mid-dial cancel branch of
    /// `reconnect_transport_if_pending` returns: `ReconnectFailed` with an
    /// empty `url` and the "while dials were in flight" reason. A per-URL
    /// dial failure carries the URL, and the cancel check before install
    /// carries a "before install" reason, so both fail this assertion.
    fn assert_cancelled_mid_dial(result: &Result<(), LifecycleError>) {
        assert!(
            matches!(
                result,
                Err(LifecycleError::ReconnectFailed { url, reason })
                    if url.is_empty() && reason.contains("while dials were in flight")
            ),
            "reconnect must end through the mid-dial cancel branch \
             (ReconnectFailed, empty url, \"while dials were in flight\"), got {result:?}"
        );
    }

    #[test]
    fn assert_cancelled_mid_dial_accepts_only_the_mid_dial_cancel_error() {
        let failed = |url: &str, reason: &str| -> Result<(), LifecycleError> {
            Err(LifecycleError::ReconnectFailed {
                url: url.to_owned(),
                reason: reason.to_owned(),
            })
        };
        assert_cancelled_mid_dial(&failed(
            "",
            "reconnect suspended during reconnect — caller invoked suspend()/shutdown() while dials were in flight",
        ));
        let rejected = [
            // Per-URL dial failure.
            failed("ws://192.0.2.1:1/", "connect timeout after 5s"),
            // Cancel check before install.
            failed(
                "",
                "reconnect suspended during reconnect — caller invoked suspend()/shutdown() before install",
            ),
            // Spawned dial task panicked.
            failed("", "spawned reconnect task panicked: boom"),
            Ok(()),
        ];
        for result in rejected {
            assert!(
                std::panic::catch_unwind(|| assert_cancelled_mid_dial(&result)).is_err(),
                "assert_cancelled_mid_dial must reject {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn suspend_cancels_in_flight_reconnect_dial() {
        // A `suspend()` firing while `reconnect_transport_if_pending` is
        // mid-dial must cancel the reconnect.
        use std::time::Duration;

        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let (_relay, url) = stalling_relay_url().await;
        instance.add_relay_url(url);

        let reconnect = instance.reconnect_transport_if_pending();
        tokio::pin!(reconnect);
        poll_reconnect_into_dial(&mut reconnect).await;

        // Fire suspend: cancels the token the reconnect snapshotted and
        // rotates in a fresh one.
        instance.suspend(TEST_DEADLINE).await.unwrap();

        // The collect `select!` is biased toward the cancel branch, so
        // the next poll takes it even if a dial has already finished.
        // The bound only guards against a hang.
        let reconnect_result = tokio::time::timeout(Duration::from_secs(2), reconnect)
            .await
            .unwrap();

        assert_cancelled_mid_dial(&reconnect_result);
        assert!(
            !instance.has_transport(),
            "suspend must leave transport cleared after the cancelled reconnect"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_cancels_in_flight_reconnect_dial() {
        // Shutdown must also cancel a pending reconnect. Same dynamics as
        // the suspend variant.
        use std::time::Duration;

        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let (_relay, url) = stalling_relay_url().await;
        instance.add_relay_url(url);

        let reconnect = instance.reconnect_transport_if_pending();
        tokio::pin!(reconnect);
        // Shutting down before the reconnect passes its `is_shutdown()`
        // check would make it return `AlreadyShutDown` instead of
        // exercising cancellation; the pending first poll rules that out.
        poll_reconnect_into_dial(&mut reconnect).await;

        shut_down(&instance).await;

        let reconnect_result = tokio::time::timeout(Duration::from_secs(2), reconnect)
            .await
            .unwrap();

        assert_cancelled_mid_dial(&reconnect_result);
    }

    #[tokio::test]
    async fn suspend_rotates_reconnect_cancel_token() {
        // #1696: the reconnect-cancel token must be rotated on every
        // suspend so subsequent resume cycles get a fresh cancellation
        // scope rather than inheriting an already-cancelled one. Without
        // rotation, every reconnect after the first suspend would short-
        // circuit on the cancellation branch.
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let token_before = instance.reconnect_cancel_token();
        assert!(!token_before.is_cancelled());

        instance.suspend(TEST_DEADLINE).await.unwrap();

        // Old token must be cancelled — any in-flight reconnect sees it.
        assert!(
            token_before.is_cancelled(),
            "suspend must cancel the previous reconnect token"
        );
        // New token must be fresh — future reconnects aren't pre-cancelled.
        let token_after = instance.reconnect_cancel_token();
        assert!(
            !token_after.is_cancelled(),
            "suspend must install a fresh reconnect-cancel token"
        );
    }

    #[tokio::test]
    async fn reconnect_transport_if_pending_reports_unreachable_urls() {
        // All pending URLs point at unreachable hosts. The function must
        // return a ReconnectFailed error (not panic, not silently succeed)
        // and the URL must remain in the pending set so callers can retry.
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        // Reserved TEST-NET-1 address (RFC 5737) with a closed port.
        let unreachable = "ws://192.0.2.1:1/".to_owned();
        instance.add_relay_url(unreachable.clone());
        let result = instance.reconnect_transport_if_pending().await;
        assert!(
            matches!(result, Err(LifecycleError::ReconnectFailed { .. })),
            "unreachable URL must surface as ReconnectFailed, got {result:?}"
        );
        assert!(
            instance.pending_relay_urls().contains(&unreachable),
            "failing URL must remain in pending set for retry"
        );
    }

    // Red-hat RED-1003: multi-relay reconnect must dial in parallel with
    // per-URL timeouts, so one slow relay cannot serialize behind itself
    // the dials for every other pending relay. With the serial-loop
    // implementation, three unreachable hosts would take roughly
    // 3 × (full TCP connect timeout) seconds; with the parallel
    // implementation + 5s per-URL timeout, they complete in ~5s.
    //
    // We assert only that the total elapsed time is bounded well below
    // the serial worst case — we do not assert an exact parallel lower
    // bound because `NativeRelayAdapter::connect_sourced` may surface
    // DNS or route-unreachable errors faster than the 5s ceiling. The
    // test is a regression guard: if someone reintroduces the serial
    // loop, this deadline trips.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn reconnect_transport_if_pending_dials_urls_in_parallel() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        // Three reserved TEST-NET-1 addresses, different ports — each
        // unroutable and distinct, so the OS cannot coalesce.
        for port in [10_000_u16, 10_001, 10_002] {
            instance.add_relay_url(format!("ws://192.0.2.1:{port}/"));
        }

        let start = std::time::Instant::now();
        let result = instance.reconnect_transport_if_pending().await;
        let elapsed = start.elapsed();

        // Must surface a ReconnectFailed rather than succeed.
        assert!(
            matches!(result, Err(LifecycleError::ReconnectFailed { .. })),
            "unreachable URLs must surface as ReconnectFailed, got {result:?}"
        );
        // Parallel + 5s-per-URL timeout: upper bound ~5s + scheduling
        // slack. Serial 3-URL loop with a per-URL ceiling >= 5s would
        // exceed 15s. Use a generous 10s ceiling to avoid CI flakes from
        // slow runners while still tripping on a regression to a serial
        // loop that lets the per-URL ceiling accumulate.
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "3 unreachable URLs must complete in under 10s with parallel \
             dials — got {elapsed:?}. A serial loop would compound each \
             URL's 5s timeout."
        );
    }

    #[tokio::test]
    async fn relay_urls_survive_suspend_resume_cycle() {
        // Multiple relay URLs must survive suspend/resume so callers can
        // reconnect to every one of them after resume. Nothing listens on
        // loopback ports 1 and 2, so the resume's reconnect fails and keeps
        // both URLs for a retry.
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance
            .set_transport(Arc::new(test_transport_manager()))
            .unwrap();
        instance.add_relay_url("ws://127.0.0.1:1/scp/v1".to_owned());
        instance.add_relay_url("ws://127.0.0.1:2/scp/v1".to_owned());
        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert_eq!(
            instance.pending_relay_urls().len(),
            2,
            "relay URLs must survive suspend"
        );
        let resumed = instance.resume().await;
        assert!(
            matches!(resumed, Err(LifecycleError::ReconnectFailed { .. })),
            "{resumed:?}"
        );
        assert_eq!(
            instance.pending_relay_urls().len(),
            2,
            "relay URLs must survive resume — caller uses them to reconnect"
        );
    }

    #[tokio::test]
    async fn shutdown_clears_relay_urls() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        instance.add_relay_url("wss://relay.example.com".to_owned());
        assert!(instance.has_pending_relay_urls());

        shut_down(&instance).await;
        assert!(
            instance.pending_relay_urls().is_empty(),
            "shutdown must clear relay URLs"
        );
    }

    // -----------------------------------------------------------------
    // AC 6: two-instance independence
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn two_instances_are_independent() {
        // BridgeInstances are containers — they carry no DID of their own.
        // The DID belongs to the `NodeMlsFactory` inside
        // each `Supervisor`'s attached manager. Two instances with distinct
        // supervisors must be independently shut-down-able.
        let sup1 = test_supervisor();
        let sup2 = test_supervisor();
        let bi1 = CoreFields::with_supervisor(Arc::clone(&sup1), test_delete_tokens());
        let bi2 = CoreFields::with_supervisor(Arc::clone(&sup2), test_delete_tokens());

        // Their Supervisor allocations are distinct.
        assert!(!Arc::ptr_eq(
            bi1.try_supervisor().unwrap(),
            bi2.try_supervisor().unwrap()
        ));

        // Shutting down one does not affect the other.
        shut_down(&bi1).await;
        assert!(bi1.is_shutdown());
        assert!(!bi2.is_shutdown());

        // bi2 is still ready to service operations.
        assert!(bi2.check_ready().is_ok());
    }

    // -----------------------------------------------------------------
    // AC 8: suspend/resume with persistence
    // -----------------------------------------------------------------

    /// A context persistence that keeps snapshots in memory, counts the
    /// writes that started, refuses every write while `fail` is set, and
    /// holds every write while a test holds `hold` for writing.
    #[derive(Default)]
    pub struct RecordingPersistence {
        snapshots: Mutex<HashMap<String, scp_core::context::state::ContextSnapshot>>,
        fail: AtomicBool,
        hold: tokio::sync::RwLock<()>,
        started: std::sync::atomic::AtomicUsize,
    }

    impl RecordingPersistence {
        fn started(&self) -> usize {
            self.started.load(Ordering::SeqCst)
        }

        /// Waits until at least `n` writes have started.
        async fn wait_started(&self, n: usize) {
            tokio::time::timeout(TEST_DEADLINE, async {
                while self.started() < n {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("a persist started");
        }

        fn stored(&self, context_id: &str) -> bool {
            self.snapshots.lock().unwrap().contains_key(context_id)
        }

        fn forget(&self, context_id: &str) {
            self.snapshots.lock().unwrap().remove(context_id);
        }
    }

    /// The `Box<dyn ContextPersistence>` a Supervisor takes, sharing one
    /// [`RecordingPersistence`] with the test.
    pub struct SharedRecording(pub Arc<RecordingPersistence>);

    #[async_trait::async_trait]
    impl ContextPersistence for SharedRecording {
        async fn persist_context(
            &self,
            context_id: &str,
            snapshot: &scp_core::context::state::ContextSnapshot,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.0.started.fetch_add(1, Ordering::SeqCst);
            let _held = self.0.hold.read().await;
            if self.0.fail.load(Ordering::SeqCst) {
                return Err("recording persistence refuses writes".into());
            }
            self.0
                .snapshots
                .lock()
                .unwrap()
                .insert(context_id.to_owned(), snapshot.clone());
            Ok(())
        }

        async fn load_context(
            &self,
            context_id: &str,
        ) -> Result<
            Option<scp_core::context::state::ContextSnapshot>,
            Box<dyn std::error::Error + Send + Sync>,
        > {
            Ok(self.0.snapshots.lock().unwrap().get(context_id).cloned())
        }

        async fn delete_context(
            &self,
            context_id: &str,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.0.forget(context_id);
            Ok(())
        }

        async fn list_persisted_contexts(
            &self,
        ) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(self.0.snapshots.lock().unwrap().keys().cloned().collect())
        }
    }

    /// A bridge instance over a Supervisor that persists through `recording`
    /// and holds one context, `context_id`, with a transport on
    /// `wss://suspend.example` installed.
    async fn instance_with_persisted_context(
        recording: &Arc<RecordingPersistence>,
        context_id: &str,
    ) -> CoreFields {
        instance_with_persisted_context_on(recording, context_id, "wss://suspend.example").await
    }

    /// [`instance_with_persisted_context`] with its transport on `relay_url`.
    async fn instance_with_persisted_context_on(
        recording: &Arc<RecordingPersistence>,
        context_id: &str,
        relay_url: &str,
    ) -> CoreFields {
        let key_resolver: scp_core::context::governance::KeyResolver =
            Arc::new(|_: &scp_did::DID, _: scp_did::SigningKeyId| None);
        let supervisor = Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                "did:test:suspend-flush".to_owned(),
                Arc::new(scp_clock::SystemClock),
            )),
            Box::new(LocalTransportProvider),
            Box::new(NoOpEventLog),
            key_resolver,
            Some(Box::new(SharedRecording(Arc::clone(recording)))),
            None,
            None,
            None,
            test_mls_storage(),
            scp_core::context::domain_handlers(),
        );
        supervisor
            .create_context(
                context_id.to_owned(),
                scp_core::context::ContextParams {
                    ceiling: vec![scp_core::context::Capability::MessagesRead],
                    ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                        "did:dht:zsuspendflushcreator",
                    ))
                },
                scp_did::DID::from("did:dht:zsuspendflushcreator"),
                None,
                Vec::new(),
            )
            .await
            .expect("create context");
        assert!(recording.stored(context_id), "create persists the context");
        let instance = CoreFields::with_supervisor(supervisor, test_delete_tokens());
        instance
            .install_transport(Arc::new(manager_on(relay_url)))
            .unwrap();
        instance
    }

    /// `suspend` writes every context's snapshot before it clears transport,
    /// on the default current-thread test runtime: the flush is awaited, not
    /// driven through `block_in_place`, which panics on that runtime.
    #[tokio::test]
    async fn suspend_flushes_every_context_before_clearing_transport() {
        let recording = Arc::new(RecordingPersistence::default());
        let instance = instance_with_persisted_context(&recording, "suspend-flush-ctx").await;
        recording.forget("suspend-flush-ctx");

        instance.suspend(TEST_DEADLINE).await.unwrap();

        assert!(
            recording.stored("suspend-flush-ctx"),
            "suspend wrote the context's snapshot"
        );
        assert!(instance.is_suspended());
        assert_eq!(instance.context_relay_urls(), Ok(Vec::new()));
        assert!(
            instance
                .pending_relay_urls()
                .contains("wss://suspend.example")
        );
    }

    /// A `suspend` whose flush fails returns `FlushFailed`, leaves the
    /// instance running with its transport connected, and a retry after the
    /// store recovers flushes and suspends.
    #[tokio::test]
    async fn suspend_that_cannot_flush_stays_running_and_reports_the_failure() {
        let recording = Arc::new(RecordingPersistence::default());
        let instance = instance_with_persisted_context(&recording, "suspend-fail-ctx").await;
        recording.forget("suspend-fail-ctx");
        recording.fail.store(true, Ordering::SeqCst);

        let err = instance.suspend(TEST_DEADLINE).await.unwrap_err();

        assert!(
            matches!(
                err,
                SuspendError::FlushFailed(scp_core::context::ContextError::PersistenceFailed(_))
            ),
            "{err:?}"
        );
        assert_eq!(
            classify_suspend_failure(&err),
            (
                SuspendFailureClass::Storage,
                crate::error_codes::STORAGE_8014
            )
        );
        assert!(!instance.is_suspended(), "a failed flush does not suspend");
        assert!(instance.check_ready().is_ok());
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec!["wss://suspend.example".to_owned()]),
            "a failed flush keeps the transport"
        );

        recording.fail.store(false, Ordering::SeqCst);
        instance.suspend(TEST_DEADLINE).await.unwrap();
        assert!(recording.stored("suspend-fail-ctx"), "the retry flushed");
        assert!(instance.is_suspended());
    }

    /// Every `SuspendError` maps to the class and code each bridge reports
    /// for a failed `suspend`: a poisoned transport lock to `SCP-TRANS-5001`,
    /// every way the flush did not land to `SCP-STORAGE-8014`.
    #[test]
    fn suspend_failures_carry_their_codes() {
        use crate::error_codes as codes;
        assert_eq!(
            classify_suspend_failure(&SuspendError::TransportLock(TransportLockError::Poisoned)),
            (SuspendFailureClass::Transport, codes::TRANS_5001)
        );
        for e in [
            SuspendError::FlushFailed(scp_core::context::ContextError::PersistenceFailed(
                "refused".to_owned(),
            )),
            SuspendError::DeadlineElapsed {
                deadline: Duration::from_secs(1),
            },
            SuspendError::Interrupted,
        ] {
            assert_eq!(
                classify_suspend_failure(&e),
                (SuspendFailureClass::Storage, codes::STORAGE_8014),
                "{e}"
            );
        }
    }

    /// A WebSocket server on loopback that completes the upgrade, then reads
    /// and discards every frame, so a resume's reconnect dial to it connects.
    async fn accepting_relay_url() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    use futures::StreamExt;
                    if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                        while ws.next().await.is_some() {}
                    }
                });
            }
        });
        format!("ws://{addr}/scp/v1")
    }

    /// A resume that arrives while a suspend is flushing waits for the
    /// suspend to finish, then reconnects: the instance ends running with a
    /// transport, never running with the transport the suspend cleared.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_during_a_suspend_flush_runs_after_it_and_reconnects() {
        let relay = accepting_relay_url().await;
        let recording = Arc::new(RecordingPersistence::default());
        let instance = Arc::new(
            instance_with_persisted_context_on(&recording, "resume-race-ctx", &relay).await,
        );
        let before = recording.started();
        let hold = recording.hold.write().await;
        let suspend = tokio::spawn({
            let instance = Arc::clone(&instance);
            async move { instance.suspend(TEST_DEADLINE).await }
        });
        recording.wait_started(before + 1).await;
        let resume = tokio::spawn({
            let instance = Arc::clone(&instance);
            async move { instance.resume().await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !resume.is_finished(),
            "a resume waits for the suspend that holds the lifecycle lock"
        );
        assert!(instance.is_suspended());

        drop(hold);
        suspend.await.unwrap().unwrap();
        resume.await.unwrap().unwrap();

        assert!(!instance.is_suspended());
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec![relay]),
            "the resume ran after the suspend cleared transport, and installed it again"
        );
    }

    /// Two suspends that overlap run one after the other. The first misses
    /// its deadline and reverts to running; the second then flushes and
    /// suspends, so the instance ends suspended with its transport cleared,
    /// not running with no transport.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn overlapping_suspends_end_suspended_with_the_transport_cleared() {
        tokio::time::timeout(HANG_LIMIT, async {
            let recording = Arc::new(RecordingPersistence::default());
            let instance =
                Arc::new(instance_with_persisted_context(&recording, "overlap-suspend-ctx").await);
            let before = recording.started();
            let hold = recording.hold.write().await;
            let first = tokio::spawn({
                let instance = Arc::clone(&instance);
                async move { instance.suspend(Duration::from_millis(300)).await }
            });
            recording.wait_started(before + 1).await;
            let second = tokio::spawn({
                let instance = Arc::clone(&instance);
                async move { instance.suspend(TEST_DEADLINE).await }
            });

            let first = first.await.unwrap();
            assert!(
                matches!(first, Err(SuspendError::DeadlineElapsed { .. })),
                "{first:?}"
            );
            drop(hold);
            second.await.unwrap().unwrap();

            assert!(
                instance.is_suspended(),
                "the first suspend's revert ran before the second suspend set the flag"
            );
            assert_eq!(instance.context_relay_urls(), Ok(Vec::new()));
        })
        .await
        .expect("a suspend hung past the test's limit");
    }

    /// A shutdown that starts while a suspend is flushing cancels the
    /// suspend: the suspend returns `Ok` at once, rather than a storage
    /// failure, while its flush is still wedged; the shutdown then runs its
    /// own flush and shuts down.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_during_a_suspend_flush_cancels_it_and_neither_fails() {
        tokio::time::timeout(HANG_LIMIT, async {
            let recording = Arc::new(RecordingPersistence::default());
            let instance =
                Arc::new(instance_with_persisted_context(&recording, "suspend-shutdown-ctx").await);
            let before = recording.started();
            let hold = recording.hold.write().await;
            let suspend = tokio::spawn({
                let instance = Arc::clone(&instance);
                async move { instance.suspend(TEST_DEADLINE).await }
            });
            recording.wait_started(before + 1).await;
            let shutdown = tokio::spawn({
                let instance = Arc::clone(&instance);
                async move { instance.shutdown_core_async(TEST_DEADLINE, None).await }
            });

            suspend
                .await
                .unwrap()
                .expect("a suspend that a shutdown supersedes returns Ok");
            assert!(
                !shutdown.is_finished(),
                "the shutdown's own flush is still wedged"
            );
            drop(hold);
            let outcome = shutdown.await.unwrap().unwrap();

            assert_eq!(outcome.flush(), &ShutdownFlush::Flushed, "{outcome:?}");
            assert!(instance.is_shutdown());
            assert!(!instance.is_suspended(), "shutdown supersedes suspension");
            assert_eq!(instance.context_relay_urls(), Ok(Vec::new()));
        })
        .await
        .expect("a lifecycle transition hung past the test's limit");
    }

    /// A shutdown never waits on a suspend past its own deadline: behind a
    /// `suspend(30 s)` whose flush is wedged, `shutdown(1 s)` returns within
    /// about one second, reporting its own wedged flush as timed out, and
    /// the suspend returns `Ok`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_behind_a_wedged_suspend_returns_within_its_deadline() {
        tokio::time::timeout(HANG_LIMIT, async {
            let recording = Arc::new(RecordingPersistence::default());
            let instance = Arc::new(
                instance_with_persisted_context(&recording, "wedged-suspend-shutdown-ctx").await,
            );
            let before = recording.started();
            let hold = recording.hold.write().await;
            let suspend = tokio::spawn({
                let instance = Arc::clone(&instance);
                async move { instance.suspend(Duration::from_secs(30)).await }
            });
            recording.wait_started(before + 1).await;

            let started = tokio::time::Instant::now();
            let outcome = instance
                .shutdown_core_async(Duration::from_secs(1), None)
                .await
                .unwrap();
            let took = started.elapsed();

            assert!(took < Duration::from_secs(3), "shutdown(1 s) took {took:?}");
            assert!(
                matches!(
                    &outcome,
                    ShutdownOutcome::TimedOut {
                        flush: ShutdownFlush::TimedOut,
                        ..
                    }
                ),
                "{outcome:?}"
            );
            suspend
                .await
                .unwrap()
                .expect("the superseded suspend returns Ok");
            assert!(instance.is_shutdown());
            drop(hold);
        })
        .await
        .expect("a shutdown waited on a wedged suspend past the test's limit");
    }

    /// A shutdown whose wait for the lifecycle lock runs out its deadline
    /// still runs its cleanup, clearing the transport, and reports
    /// `TimedOut` with a timed-out flush, even though every task then
    /// finished.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_whose_lock_wait_expires_cleans_up_and_reports_timed_out() {
        tokio::time::timeout(HANG_LIMIT, async {
            let recording = Arc::new(RecordingPersistence::default());
            let instance =
                instance_with_persisted_context(&recording, "lock-wait-shutdown-ctx").await;
            // A holder that never yields, as a transition stuck outside an
            // await would be.
            let held = instance.lifecycle.lock().await;

            let started = tokio::time::Instant::now();
            let outcome = instance
                .shutdown_core_async(Duration::from_millis(200), None)
                .await
                .unwrap();

            assert!(started.elapsed() < Duration::from_secs(3));
            assert!(
                matches!(
                    &outcome,
                    ShutdownOutcome::TimedOut {
                        flush: ShutdownFlush::TimedOut,
                        ..
                    }
                ),
                "{outcome:?}"
            );
            assert!(instance.is_shutdown());
            assert_eq!(instance.context_relay_urls(), Ok(Vec::new()));
            drop(held);
        })
        .await
        .expect("a shutdown waited on the lifecycle lock past the test's limit");
    }

    /// A suspend that arrives while a shutdown holds the lifecycle lock
    /// returns `Ok`, not a storage failure: the shutdown supersedes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_suspend_behind_a_shutdown_that_holds_the_lock_returns_ok() {
        tokio::time::timeout(HANG_LIMIT, async {
            let recording = Arc::new(RecordingPersistence::default());
            let instance =
                Arc::new(instance_with_persisted_context(&recording, "shutdown-first-ctx").await);
            let before = recording.started();
            let hold = recording.hold.write().await;
            let shutdown = tokio::spawn({
                let instance = Arc::clone(&instance);
                async move { instance.shutdown_core_async(TEST_DEADLINE, None).await }
            });
            // The shutdown holds the lock and is flushing.
            recording.wait_started(before + 1).await;

            let suspended = instance.suspend(Duration::from_millis(200)).await;

            assert!(matches!(suspended, Ok(())), "{suspended:?}");
            assert!(!instance.is_suspended());
            drop(hold);
            shutdown.await.unwrap().unwrap();
            assert!(instance.is_shutdown());
        })
        .await
        .expect("a suspend or shutdown hung past the test's limit");
    }

    /// A suspend whose future is dropped mid-flush, as a cancelled Swift
    /// `Task` or Kotlin coroutine drops it, still runs to the end through the
    /// trait: once the flush lands, the instance is suspended with its
    /// transport cleared.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_trait_suspend_whose_future_is_dropped_still_finishes() {
        let recording = Arc::new(RecordingPersistence::default());
        let bridge = Arc::new(TestBridge {
            core: instance_with_persisted_context(&recording, "dropped-trait-suspend-ctx").await,
        });
        let before = recording.started();
        let hold = recording.hold.write().await;

        let dropped = tokio::time::timeout(
            Duration::from_millis(100),
            Arc::clone(&bridge).suspend(TEST_DEADLINE),
        )
        .await;
        assert!(
            dropped.is_err(),
            "the suspend was still flushing when dropped"
        );
        recording.wait_started(before + 1).await;
        drop(hold);

        // The suspend task holds the lifecycle lock until it finishes.
        drop(
            tokio::time::timeout(TEST_DEADLINE, bridge.core().lifecycle.lock())
                .await
                .expect("the suspend task finished"),
        );
        assert!(bridge.core().is_suspended());
        assert_eq!(bridge.core().context_relay_urls(), Ok(Vec::new()));
    }

    /// `CoreFields::suspend` dropped mid-flush reverts to running and keeps
    /// its transport, as a failed flush does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_core_suspend_dropped_mid_flush_stays_running_with_its_transport() {
        let recording = Arc::new(RecordingPersistence::default());
        let instance =
            instance_with_persisted_context(&recording, "dropped-core-suspend-ctx").await;
        let before = recording.started();
        let hold = recording.hold.write().await;

        let dropped =
            tokio::time::timeout(Duration::from_millis(200), instance.suspend(TEST_DEADLINE)).await;

        assert!(
            dropped.is_err(),
            "the suspend was still flushing when dropped"
        );
        assert!(recording.started() > before, "the flush had started");
        assert!(
            !instance.is_suspended(),
            "a suspend dropped mid-flush reverts to running"
        );
        assert_eq!(
            instance.context_relay_urls(),
            Ok(vec!["wss://suspend.example".to_owned()])
        );
        drop(hold);
    }

    /// A suspend whose flush is wedged past its deadline returns
    /// `DeadlineElapsed`, which bridges report as `SCP-STORAGE-8014`, and
    /// leaves the instance running with its transport.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_suspend_with_a_wedged_flush_times_out_and_stays_running() {
        tokio::time::timeout(HANG_LIMIT, async {
            let recording = Arc::new(RecordingPersistence::default());
            let instance = instance_with_persisted_context(&recording, "wedged-suspend-ctx").await;
            let hold = recording.hold.write().await;

            let started = tokio::time::Instant::now();
            let err = instance
                .suspend(Duration::from_millis(300))
                .await
                .unwrap_err();

            assert!(started.elapsed() < Duration::from_secs(5));
            assert!(
                matches!(err, SuspendError::DeadlineElapsed { deadline } if deadline == Duration::from_millis(300)),
                "{err:?}"
            );
            assert_eq!(
                classify_suspend_failure(&err),
                (
                    SuspendFailureClass::Storage,
                    crate::error_codes::STORAGE_8014
                )
            );
            assert!(!instance.is_suspended());
            assert_eq!(
                instance.context_relay_urls(),
                Ok(vec!["wss://suspend.example".to_owned()])
            );
            drop(hold);
        })
        .await
        .expect("a wedged suspend hung past the test's limit");
    }

    /// A shutdown whose flush fails still shuts down, reports
    /// `ShutdownFlush::Failed` in its outcome, and its SDK result raises
    /// `SCP-STORAGE-8015` with the persistence error.
    #[tokio::test]
    async fn a_shutdown_whose_flush_fails_reports_the_failure() {
        let recording = Arc::new(RecordingPersistence::default());
        let instance = instance_with_persisted_context(&recording, "shutdown-fail-ctx").await;
        recording.forget("shutdown-fail-ctx");
        recording.fail.store(true, Ordering::SeqCst);

        let outcome = instance
            .shutdown_core_async(TEST_DEADLINE, None)
            .await
            .unwrap();

        assert!(
            matches!(outcome.flush(), ShutdownFlush::Failed { .. }),
            "{outcome:?}"
        );
        assert!(instance.is_shutdown());
        assert_eq!(
            instance.shutdown_flush.get(),
            Some(outcome.flush()),
            "the flush result is kept for a shutdown the runtime interrupts later"
        );
        let failure = sdk_shutdown_result(Ok(outcome)).unwrap_err();
        assert_eq!(failure.code, crate::error_codes::STORAGE_8015);
        assert!(
            failure
                .message
                .contains("recording persistence refuses writes"),
            "{failure:?}"
        );
    }

    // -----------------------------------------------------------------
    // AC 9: two instances operate concurrently (independent state)
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn two_instances_operate_concurrently() {
        let sup1 = test_supervisor();
        let sup2 = test_supervisor();
        let bi1 = CoreFields::with_supervisor(Arc::clone(&sup1), test_delete_tokens());
        let bi2 = CoreFields::with_supervisor(Arc::clone(&sup2), test_delete_tokens());

        // Register known contexts independently.
        bi1.register_known_context(
            "ctx-1",
            KnownContext {
                routing_id: [1u8; 32],
                relay_url: None,
                member_did: "did:dht:alice".to_owned(),
                last_seen: 100,
            },
        );
        bi2.register_known_context(
            "ctx-2",
            KnownContext {
                routing_id: [2u8; 32],
                relay_url: None,
                member_did: "did:dht:bob".to_owned(),
                last_seen: 200,
            },
        );

        // Each instance only knows about its own context.
        assert_eq!(bi1.known_context_count(), 1);
        assert!(bi1.has_known_context("ctx-1"));
        assert!(!bi1.has_known_context("ctx-2"));

        assert_eq!(bi2.known_context_count(), 1);
        assert!(bi2.has_known_context("ctx-2"));
        assert!(!bi2.has_known_context("ctx-1"));

        // Set relay URLs independently.
        bi1.add_relay_url("wss://relay1.example.com".to_owned());
        bi2.add_relay_url("wss://relay2.example.com".to_owned());
        assert!(
            bi1.pending_relay_urls()
                .contains("wss://relay1.example.com")
        );
        assert!(
            bi2.pending_relay_urls()
                .contains("wss://relay2.example.com")
        );

        // Shutdown of bi1 does not affect bi2's state.
        shut_down(&bi1).await;
        assert!(bi1.is_shutdown());
        assert!(!bi2.is_shutdown());
        assert_eq!(bi2.known_context_count(), 1);
        assert!(
            bi2.pending_relay_urls()
                .contains("wss://relay2.example.com")
        );
    }

    // -----------------------------------------------------------------
    // Commit 1: instance_id + handle affinity
    // -----------------------------------------------------------------

    #[test]
    fn instance_id_is_unique_across_instances() {
        let a = CoreFields::new(test_delete_tokens());
        let b = CoreFields::new(test_delete_tokens());
        assert_ne!(
            a.instance_id(),
            b.instance_id(),
            "two fresh instances must carry distinct instance_ids"
        );
    }

    #[test]
    fn instance_id_is_monotonic() {
        let a = CoreFields::new(test_delete_tokens());
        let b = CoreFields::new(test_delete_tokens());
        let c = CoreFields::new(test_delete_tokens());
        assert!(
            a.instance_id() < b.instance_id() && b.instance_id() < c.instance_id(),
            "instance_id allocation must be monotonically increasing: {} < {} < {}",
            a.instance_id(),
            b.instance_id(),
            c.instance_id()
        );
    }

    #[test]
    fn instance_id_is_never_zero() {
        // Zero is reserved as UNSET_INSTANCE_ID — live instances must never
        // collide with a handle whose id has not been assigned.
        let a = CoreFields::new(test_delete_tokens());
        assert_ne!(a.instance_id(), UNSET_INSTANCE_ID);
    }

    #[test]
    fn handle_affinity_accepts_same_instance() {
        let instance = CoreFields::new(test_delete_tokens());
        assert!(instance.check_handle(instance.instance_id()).is_ok());
    }

    #[test]
    fn handle_affinity_rejects_cross_instance() {
        let a = CoreFields::new(test_delete_tokens());
        let b = CoreFields::new(test_delete_tokens());
        // Handle minted against `a`, presented to `b`.
        let err = b.check_handle(a.instance_id()).unwrap_err();
        assert_eq!(err.handle_instance_id(), a.instance_id());
        assert_eq!(err.expected_instance_id(), b.instance_id());
    }

    #[test]
    fn handle_affinity_rejects_unset_id() {
        // A handle that forgot to attach itself to an instance carries the
        // reserved `UNSET_INSTANCE_ID` — the live instance must reject it.
        let instance = CoreFields::new(test_delete_tokens());
        assert!(instance.check_handle(UNSET_INSTANCE_ID).is_err());
    }

    #[test]
    fn handle_affinity_error_display_is_sanitized() {
        let err = HandleAffinityError::new(7, 11);
        let msg = err.to_string();
        // Ids must not leak into the display — operators read them from
        // Debug/log fields, users see the sanitized message.
        assert!(!msg.contains('7'));
        assert!(!msg.contains("11"));
        assert!(msg.contains("handle"));
    }

    // -----------------------------------------------------------------
    // with_mcp_allowlist helper
    // -----------------------------------------------------------------

    #[test]
    fn with_mcp_allowlist_runs_closure_and_returns_ok() {
        let core = CoreFields::new(test_delete_tokens());
        let len = core
            .with_mcp_allowlist(|a| a.snapshot().allowed.len())
            .unwrap();
        assert!(len > 0, "default allowlist must be non-empty");
    }

    #[test]
    fn with_mcp_allowlist_returns_closure_value_unchanged() {
        // Helper must surface the closure's return value verbatim; only
        // poisoning is converted into the typed `AllowlistGuardError`.
        let core = CoreFields::new(test_delete_tokens());
        let inner_err: Result<(), &'static str> = core
            .with_mcp_allowlist(|_a| Err::<(), &'static str>("inner-err"))
            .unwrap();
        assert_eq!(inner_err.unwrap_err(), "inner-err");
    }

    #[test]
    fn with_mcp_allowlist_drops_guard_before_returning() {
        // Two back-to-back calls must each acquire the lock cleanly — proving
        // the first call's guard dropped before the second call started.
        let core = CoreFields::new(test_delete_tokens());
        core.with_mcp_allowlist(|a| a.disable_enforcement(0))
            .unwrap();
        let unrestricted = core
            .with_mcp_allowlist(|a| a.snapshot().unrestricted)
            .unwrap();
        assert!(unrestricted, "first call's mutation must be visible");
    }

    #[test]
    fn with_mcp_allowlist_isolates_per_instance() {
        // Helper-mediated mutations on instance A must not affect instance B.
        let a = CoreFields::new(test_delete_tokens());
        let b = CoreFields::new(test_delete_tokens());
        a.with_mcp_allowlist(|x| x.disable_enforcement(0)).unwrap();
        let b_unrestricted = b.with_mcp_allowlist(|x| x.snapshot().unrestricted).unwrap();
        assert!(!b_unrestricted, "instance b must remain restricted");
    }

    // -----------------------------------------------------------------
    // Commit 1: shutdown_core_async
    // -----------------------------------------------------------------

    #[tokio::test]
    async fn shutdown_core_async_graceful_when_no_tasks() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let outcome = instance
            .shutdown_core_async(Duration::from_secs(1), None)
            .await
            .unwrap();
        let ShutdownOutcome::GracefulWithin {
            elapsed,
            panicked_tasks,
            flush,
        } = outcome
        else {
            unreachable!("expected GracefulWithin, got {outcome:?}");
        };
        assert!(elapsed < Duration::from_secs(1));
        assert_eq!(panicked_tasks, 0);
        assert_eq!(flush, ShutdownFlush::Flushed);
        assert!(instance.is_shutdown());
    }

    // `start_paused` makes the runtime clock jump to the 500 ms drain
    // deadline once the sleeping task is the only one left, so the test
    // reaches `TimedOut` without waiting on wall-clock time.
    #[tokio::test(start_paused = true)]
    async fn shutdown_core_async_times_out_with_long_task() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        {
            let mut tasks = instance.task_handle().await;
            tasks.spawn(async move {
                // Sleep far beyond the shutdown deadline below.
                tokio::time::sleep(Duration::from_mins(1)).await;
            });
        }
        let outcome = instance
            .shutdown_core_async(Duration::from_millis(500), None)
            .await
            .unwrap();
        let ShutdownOutcome::TimedOut {
            aborted_tasks,
            panicked_tasks,
            durable_store_open,
            ..
        } = outcome
        else {
            unreachable!("expected TimedOut, got {outcome:?}");
        };
        assert_eq!(aborted_tasks, 1);
        assert_eq!(panicked_tasks, 0);
        assert!(
            !durable_store_open,
            "an instance with no durable store never reports one open"
        );
        assert!(instance.is_shutdown());
    }

    #[tokio::test]
    async fn shutdown_core_async_fires_cancellation_token() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let observed = Arc::new(AtomicBool::new(false));
        let observed_clone = Arc::clone(&observed);
        let token = instance.cancel_token();
        {
            let mut tasks = instance.task_handle().await;
            tasks.spawn(async move {
                token.cancelled().await;
                observed_clone.store(true, Ordering::SeqCst);
            });
        }
        let outcome = instance
            .shutdown_core_async(Duration::from_secs(2), None)
            .await
            .unwrap();
        assert!(
            matches!(outcome, ShutdownOutcome::GracefulWithin { .. }),
            "task observing cancel_token should exit gracefully, got {outcome:?}"
        );
        assert!(
            observed.load(Ordering::SeqCst),
            "spawned task must have observed the cancellation signal"
        );
    }

    /// Drain deadline for [`shutdown_core_async_counts_panicked_tasks`].
    const SLOW_PANIC_DEADLINE: Duration = Duration::from_millis(100);
    /// Wall-clock time one panicking task holds the runtime thread before it
    /// panics. It exceeds [`SLOW_PANIC_DEADLINE`] on purpose.
    const SLOW_PANIC_STALL: Duration = Duration::from_millis(300);

    // `drain_under_deadline` bounds the drain with `tokio::time::timeout`,
    // which reads the runtime clock. On a real clock, wall time that a task
    // spends holding the only runtime thread counts against the deadline. A
    // panicking task holds that thread while the panic hook runs, and with
    // `RUST_BACKTRACE=1` (set in `.github/workflows/ci.yml`) the default hook
    // captures and symbolizes a backtrace, which took over 2 s on a loaded CI
    // runner. The time driver then fired the deadline before the clean task's
    // `yield_now` returned, so shutdown aborted that task and reported
    // `TimedOut { aborted_tasks: 1, panicked_tasks: 2 }`. That outcome is
    // correct shutdown behaviour for a deadline that has passed, so the defect
    // was the test's assumption that panicking takes less than the deadline.
    //
    // `start_paused` freezes the runtime clock: it moves only when every task
    // is idle, and no task in this test ever waits on time, so the deadline
    // cannot fire before the drain completes. `SLOW_PANIC_STALL` blocks the
    // thread for longer than the deadline to stand in for a slow panic hook;
    // on a real clock this test fails every run with the outcome above.
    #[tokio::test(start_paused = true)]
    #[allow(clippy::panic)]
    async fn shutdown_core_async_counts_panicked_tasks() {
        // The drain must count the two panicking tasks in
        // `GracefulWithin.panicked_tasks` and must not count the clean task.
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        {
            let mut tasks = instance.task_handle().await;
            tasks.spawn(async move {
                std::thread::sleep(SLOW_PANIC_STALL);
                panic!("intentional panic — shutdown_core_async_counts_panicked_tasks");
            });
            tasks.spawn(async move {
                panic!("intentional panic #2");
            });
            tasks.spawn(async move {
                // This task exits cleanly after one scheduler round-trip, so
                // it is still unfinished when the panicking tasks complete.
                tokio::task::yield_now().await;
            });
        }
        let outcome = instance
            .shutdown_core_async(SLOW_PANIC_DEADLINE, None)
            .await
            .unwrap();
        let ShutdownOutcome::GracefulWithin { panicked_tasks, .. } = outcome else {
            unreachable!("expected GracefulWithin, got {outcome:?}");
        };
        assert_eq!(
            panicked_tasks, 2,
            "two panicking tasks must be counted, got {panicked_tasks}"
        );
    }

    #[tokio::test]
    async fn shutdown_core_async_runs_hooks_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let counter = Arc::new(AtomicUsize::new(0));
        let counter_clone = Arc::clone(&counter);
        instance.register_shutdown_hook(Box::new(move || {
            counter_clone.fetch_add(1, Ordering::SeqCst);
        }));

        instance
            .shutdown_core_async(Duration::from_secs(1), None)
            .await
            .unwrap();
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shutdown_core_async_is_idempotent() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let first = instance
            .shutdown_core_async(Duration::from_secs(1), None)
            .await
            .unwrap();
        assert!(matches!(first, ShutdownOutcome::GracefulWithin { .. }));

        let err = instance
            .shutdown_core_async(Duration::from_secs(1), None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ShutdownError::AlreadyShutDown {
                durable_store_open: false
            }
        ));
    }

    // -----------------------------------------------------------------
    // Commit 2: BridgeInstanceCore trait behaves via &dyn
    // -----------------------------------------------------------------

    /// Minimal trait implementation used to exercise default `BridgeInstanceCore`
    /// methods without pulling in a concrete per-bridge struct (those land in
    /// commits 3–5). Holds a `CoreFields` and delegates the trait.
    struct TestBridge {
        core: CoreFields,
    }

    #[async_trait::async_trait]
    impl BridgeInstanceCore for TestBridge {
        fn core(&self) -> &CoreFields {
            &self.core
        }
        fn durable_store_closer(&self) -> Option<DurableStoreCloser> {
            None
        }
        // `shutdown` inherits the trait default (landed in commit 6 of
        // ADR-049): `self.release_streams()`, then
        // `self.core().shutdown_core_async(timeout, closer).await`, then
        // `self.bridge_specific_shutdown()`. Overriding it here would
        // diverge from production behavior and be caught by the
        // cross-bridge consistency gate.
    }

    #[test]
    fn trait_default_check_handle_rejects_cross_instance() {
        let a: Box<dyn BridgeInstanceCore> = Box::new(TestBridge {
            core: CoreFields::new(test_delete_tokens()),
        });
        let b: Box<dyn BridgeInstanceCore> = Box::new(TestBridge {
            core: CoreFields::new(test_delete_tokens()),
        });
        assert!(b.check_handle(a.instance_id()).is_err());
        assert!(a.check_handle(a.instance_id()).is_ok());
    }

    #[tokio::test]
    async fn trait_shutdown_delegates_to_core() {
        let bridge = Arc::new(TestBridge {
            core: CoreFields::with_supervisor(test_supervisor(), test_delete_tokens()),
        });
        let outcome = Arc::clone(&bridge)
            .shutdown(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(matches!(outcome, ShutdownOutcome::GracefulWithin { .. }));
        assert!(bridge.core().is_shutdown());
    }

    // -----------------------------------------------------------------
    // Drain before close (ADR-049 Decision 16; ADR-048 §5 as amended)
    // -----------------------------------------------------------------

    /// Event log whose `append_event`, once `armed`, signals `entered` and
    /// then waits for a permit on `gate`. Armed after the context is created,
    /// it wedges the actor turn that appends, so the `ShutdownSelf` queued
    /// behind that turn, and with it the Supervisor drain, cannot finish until
    /// the test adds a permit.
    struct GatedAppendEventLog {
        gate: Arc<tokio::sync::Semaphore>,
        armed: Arc<AtomicBool>,
        entered: Arc<tokio::sync::Notify>,
    }

    #[async_trait::async_trait]
    impl ContextEventLogProvider for GatedAppendEventLog {
        fn event_log_entries(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<Option<Vec<scp_event_log::Event>>, scp_protocol::context::ContextError>
        {
            Ok(None)
        }

        fn event_log_numbering(
            &self,
            _context_id: &[u8; 32],
        ) -> Result<scp_event_log::LogNumbering, scp_protocol::context::ContextError> {
            // This log is never pruned, so no prune renumbered it.
            Ok(scp_event_log::LogNumbering::Original)
        }

        #[allow(
            clippy::unused_async,
            reason = "async fn required by the ContextEventLogProvider async_trait; body has no await"
        )]
        async fn init_event_log(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
        async fn append_event(
            &self,
            _: &[u8; 32],
            _: scp_event_log::EventType,
            _: &str,
            _: scp_event_log::EventPayload,
            _timestamp_secs: u64,
        ) -> Result<(), ContextCreationError> {
            if !self.armed.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.entered.notify_one();
            self.gate
                .acquire()
                .await
                .map(drop)
                .map_err(|e| ContextCreationError::CreationFailed(e.to_string()))
        }
        #[allow(
            clippy::unused_async,
            reason = "async fn required by the ContextEventLogProvider async_trait; body has no await"
        )]
        async fn destroy_event_log(&self, _: &[u8; 32]) -> Result<(), ContextCreationError> {
            Ok(())
        }
    }

    /// Bridge whose durable store is a real `SqliteStorage`, so the drain-then-
    /// close ordering is observable through the directory's advisory lock.
    struct SqliteBackedBridge {
        core: CoreFields,
        storage: Arc<scp_platform::sqlite::SqliteStorage>,
    }

    #[async_trait::async_trait]
    impl BridgeInstanceCore for SqliteBackedBridge {
        fn core(&self) -> &CoreFields {
            &self.core
        }
        fn durable_store_closer(&self) -> Option<DurableStoreCloser> {
            let storage = Arc::clone(&self.storage);
            Some(Box::new(move || storage.close()))
        }
    }

    const SQLITE_TEST_KEY: [u8; 32] = [0x5au8; 32];

    fn unique_store_dir(label: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "scp-bridge-drain-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create store dir");
        dir
    }

    /// Builds a bridge over a Supervisor with one created context, so shutdown
    /// has an actor to stop. With `wedge`, the context's actor is left inside
    /// a turn whose event-log append waits for a permit on `gate`: an explicit
    /// TTL expiry appends its `ContextExpired` leaf, and the helper returns
    /// once that append has started. Without `wedge`, no append waits.
    async fn sqlite_bridge_with_context(
        dir: &std::path::Path,
        gate: Arc<tokio::sync::Semaphore>,
        wedge: bool,
    ) -> SqliteBackedBridge {
        let key_resolver: scp_core::context::governance::KeyResolver =
            Arc::new(|_: &scp_did::DID, _: scp_did::SigningKeyId| None);
        let armed = Arc::new(AtomicBool::new(false));
        let entered = Arc::new(tokio::sync::Notify::new());
        let supervisor = Supervisor::with_providers(
            Arc::new(NodeMlsFactory::new(
                "did:dht:zbridgedrain".to_owned(),
                Arc::new(scp_clock::SystemClock),
            )),
            Box::new(LocalTransportProvider),
            Box::new(GatedAppendEventLog {
                gate,
                armed: Arc::clone(&armed),
                entered: Arc::clone(&entered),
            }),
            key_resolver,
            None,
            None,
            None,
            None,
            test_mls_storage(),
            scp_core::context::domain_handlers(),
        );
        let params = scp_core::context::ContextParams {
            ceiling: vec![scp_core::context::Capability::MessagesRead],
            ttl: Some(Duration::from_secs(3_600)),
            ..scp_core::context::ContextParams::for_test_by(&scp_did::DID::from(
                "did:dht:zbridgedraincreator",
            ))
        };
        let handle = supervisor
            .create_context(
                "bridge-drain-ctx".to_owned(),
                params.clone(),
                scp_did::DID::from("did:dht:zbridgedraincreator"),
                None,
                Vec::new(),
            )
            .await
            .expect("create context");
        if wedge {
            armed.store(true, Ordering::SeqCst);
            let expiring = Arc::clone(&supervisor);
            let context_id = handle.context_id().to_owned();
            drop(tokio::spawn(async move {
                let (reply, _answer) = tokio::sync::oneshot::channel();
                let cmd = scp_core::context::actor::commands::TtlCloseCommand::ExecuteTtlClose {
                    payload: Box::new(scp_core::context::actor::commands::TtlContextPayload {
                        context_id,
                    }),
                    reply,
                };
                drop(expiring.dispatch_ttl_close_command(cmd).await);
            }));
            tokio::time::timeout(Duration::from_secs(10), entered.notified())
                .await
                .expect("the expiry turn reaches its event-log append");
        }
        let storage = Arc::new(
            scp_platform::sqlite::SqliteStorage::new(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                dir,
                &SQLITE_TEST_KEY,
            )
            .expect("open store"),
        );
        SqliteBackedBridge {
            core: CoreFields::with_supervisor(supervisor, test_delete_tokens()),
            storage,
        }
    }

    /// Bridge whose `release_streams` frees the gate a tracked writer waits
    /// on, standing in for a stream pump that settles once its receiver drops.
    struct StreamReleasingBridge {
        inner: SqliteBackedBridge,
        gate: Arc<tokio::sync::Semaphore>,
    }

    #[async_trait::async_trait]
    impl BridgeInstanceCore for StreamReleasingBridge {
        fn core(&self) -> &CoreFields {
            &self.inner.core
        }
        fn durable_store_closer(&self) -> Option<DurableStoreCloser> {
            self.inner.durable_store_closer()
        }
        fn release_streams(&self) {
            self.gate.add_permits(1);
        }
    }

    /// `shutdown` releases stream receivers before the Supervisor drain, so a
    /// writer that exits only once its stream is released lets the drain
    /// finish inside the deadline and the store close.
    #[tokio::test]
    async fn shutdown_releases_streams_before_the_drain() {
        let dir = unique_store_dir("release-streams");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let bridge = Arc::new(StreamReleasingBridge {
            inner: sqlite_bridge_with_context(&dir, Arc::clone(&gate), true).await,
            gate,
        });
        let outcome = bridge
            .shutdown(Duration::from_secs(5))
            .await
            .expect("shutdown reports an outcome");
        assert!(
            !matches!(outcome, ShutdownOutcome::TimedOut { .. }),
            "the drain must not wait on a writer that release_streams frees, got {outcome:?}"
        );
        assert!(sdk_shutdown_result(Ok(outcome)).is_ok());
        drop(
            scp_platform::sqlite::SqliteStorage::new(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir,
                &SQLITE_TEST_KEY,
            )
            .expect("reopen"),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shutdown whose Supervisor drain misses the deadline reports
    /// `TimedOut`, leaves the drain running, and keeps the store's lock: a
    /// reopen of the directory meanwhile fails with `StorageLockHeld`. Once
    /// the last writer exits, the late drain closes the store and the
    /// directory reopens.
    #[tokio::test]
    async fn timed_out_shutdown_keeps_lock_until_drain_finishes() {
        let dir = unique_store_dir("timeout");
        let gate = Arc::new(tokio::sync::Semaphore::new(0));
        let bridge = Arc::new(sqlite_bridge_with_context(&dir, Arc::clone(&gate), true).await);

        let outcome = bridge
            .shutdown(Duration::from_millis(200))
            .await
            .expect("shutdown reports an outcome");
        assert!(
            matches!(
                outcome,
                ShutdownOutcome::TimedOut {
                    drain: DrainState::Running,
                    durable_store_open: true,
                    ..
                }
            ),
            "a wedged drain must report TimedOut with the drain running and the store open, \
             got {outcome:?}"
        );
        assert!(
            sdk_shutdown_result(Ok(outcome)).is_err(),
            "an SDK shutdown must not report success while the store keeps its lock"
        );

        let reopen = scp_platform::sqlite::SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir,
            &SQLITE_TEST_KEY,
        );
        assert!(
            matches!(
                reopen,
                Err(scp_platform::PlatformError::StorageLockHeld { .. })
            ),
            "a reopen during a timed-out shutdown must fail with StorageLockHeld, got {:?}",
            reopen.map(|_| ())
        );

        // Release the wedged writer; the detached drain then closes the store.
        gate.add_permits(1);
        let deadline = crate::deadline::deadline_after(Duration::from_secs(10));
        let reopen = loop {
            match scp_platform::sqlite::SqliteStorage::new(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir,
                &SQLITE_TEST_KEY,
            ) {
                Err(scp_platform::PlatformError::StorageLockHeld { .. })
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                other => break other,
            }
        };
        reopen
            .expect("the late drain never released the store")
            .close()
            .expect("close the reopened store");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// A shutdown whose drain finishes inside the deadline reports
    /// `GracefulWithin` and has closed the store before returning, so the
    /// directory reopens on the first try.
    #[tokio::test]
    async fn graceful_shutdown_closes_store_before_returning() {
        let dir = unique_store_dir("graceful");
        let gate = Arc::new(tokio::sync::Semaphore::new(1));
        let bridge = Arc::new(sqlite_bridge_with_context(&dir, gate, false).await);

        let outcome = bridge
            .shutdown(Duration::from_secs(10))
            .await
            .expect("shutdown reports an outcome");
        assert!(
            matches!(outcome, ShutdownOutcome::GracefulWithin { .. }),
            "an unwedged drain must finish in time, got {outcome:?}"
        );
        let reopened = scp_platform::sqlite::SqliteStorage::new(
            &scp_sqlite_pools::ConnectionFence::new()
                .expect("the connection fence should construct"),
            &dir,
            &SQLITE_TEST_KEY,
        )
        .expect("the store closed before shutdown returned, so the first reopen succeeds");
        reopened.close().expect("close the reopened store");
        drop(std::fs::remove_dir_all(&dir));
    }

    /// A closer that only reports whether it ran.
    fn recording_closer(
        result: Result<(), scp_platform::PlatformError>,
        ran: &Arc<AtomicBool>,
    ) -> DurableStoreCloser {
        let ran = Arc::clone(ran);
        Box::new(move || {
            ran.store(true, Ordering::SeqCst);
            result
        })
    }

    /// A repeat shutdown given an hour-long timeout, which must return well
    /// inside five seconds of wall-clock time.
    async fn repeat_shutdown_with_long_timeout(
        instance: &CoreFields,
        unused: &Arc<AtomicBool>,
    ) -> ShutdownError {
        tokio::time::timeout(
            Duration::from_secs(5),
            instance.shutdown_core_async(
                Duration::from_secs(3600),
                Some(recording_closer(Ok(()), unused)),
            ),
        )
        .await
        .expect("a repeat shutdown returns at once once the store is settled")
        .unwrap_err()
    }

    /// A repeat shutdown reports the store released only after an earlier
    /// shutdown's closer closed it, never runs its own closer, and returns at
    /// once when no shutdown will ever close the store.
    #[tokio::test]
    async fn repeat_shutdown_reports_whether_the_store_still_holds_its_lock() {
        let unused = Arc::new(AtomicBool::new(false));

        let closed = CoreFields::new(test_delete_tokens());
        let ran = Arc::new(AtomicBool::new(false));
        closed
            .shutdown_core_async(Duration::from_secs(1), Some(recording_closer(Ok(()), &ran)))
            .await
            .unwrap();
        assert!(ran.load(Ordering::SeqCst));
        let err = repeat_shutdown_with_long_timeout(&closed, &unused).await;
        assert!(matches!(
            err,
            ShutdownError::AlreadyShutDown {
                durable_store_open: false
            }
        ));

        let refused = CoreFields::new(test_delete_tokens());
        let close_err = scp_platform::PlatformError::StorageError("close refused".to_owned());
        let first = refused
            .shutdown_core_async(
                Duration::from_secs(1),
                Some(recording_closer(Err(close_err), &ran)),
            )
            .await
            .unwrap_err();
        assert!(matches!(first, ShutdownError::DurableStoreClose { .. }));
        let err = repeat_shutdown_with_long_timeout(&refused, &unused).await;
        assert!(matches!(
            err,
            ShutdownError::AlreadyShutDown {
                durable_store_open: true
            }
        ));

        // A winner given no closer never closes the store.
        let no_closer = CoreFields::new(test_delete_tokens());
        no_closer
            .shutdown_core_async(Duration::from_secs(1), None)
            .await
            .unwrap();
        let err = repeat_shutdown_with_long_timeout(&no_closer, &unused).await;
        assert!(matches!(
            err,
            ShutdownError::AlreadyShutDown {
                durable_store_open: true
            }
        ));
        assert!(
            !unused.load(Ordering::SeqCst),
            "a losing call runs no closer"
        );
    }

    /// A settling closer records `Closed` only after a successful close, and
    /// `NotClosing` when its close fails or it is dropped unrun, as when the
    /// drain task that owns it panics.
    #[test]
    fn settling_closer_records_how_the_close_ended() {
        let unused = Arc::new(AtomicBool::new(false));
        let state = Arc::new(tokio::sync::watch::Sender::new(
            DurableStoreState::Unsettled,
        ));

        settling_closer(&state, recording_closer(Ok(()), &unused))().unwrap();
        assert_eq!(*state.borrow(), DurableStoreState::Closed);

        state.send_replace(DurableStoreState::Unsettled);
        let refused = scp_platform::PlatformError::StorageError("close refused".to_owned());
        settling_closer(&state, recording_closer(Err(refused), &unused))().unwrap_err();
        assert_eq!(*state.borrow(), DurableStoreState::NotClosing);

        state.send_replace(DurableStoreState::Unsettled);
        let ran = Arc::new(AtomicBool::new(false));
        let closer = settling_closer(&state, recording_closer(Ok(()), &ran));
        assert_eq!(*state.borrow(), DurableStoreState::Unsettled);
        drop(closer);
        assert_eq!(*state.borrow(), DurableStoreState::NotClosing);
        assert!(!ran.load(Ordering::SeqCst));
    }

    /// `GracefulWithin.elapsed` covers the durable store close, not only the
    /// bridge's own task drain.
    #[tokio::test]
    async fn graceful_elapsed_covers_the_store_close() {
        let instance = CoreFields::new(test_delete_tokens());
        let slow_close: DurableStoreCloser = Box::new(|| {
            std::thread::sleep(Duration::from_millis(50));
            Ok(())
        });
        let outcome = instance
            .shutdown_core_async(Duration::from_secs(5), Some(slow_close))
            .await
            .unwrap();
        let ShutdownOutcome::GracefulWithin { elapsed, .. } = outcome else {
            unreachable!("expected GracefulWithin, got {outcome:?}");
        };
        assert!(
            elapsed >= Duration::from_millis(50),
            "elapsed must include the 50 ms close, got {elapsed:?}"
        );
    }

    /// A shutdown that loses the race to one still closing the store reports
    /// the store open when its own timeout passes first, and released when
    /// the winner's close lands within that timeout.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_shutdown_waits_for_the_winner_to_close_the_store() {
        let instance = Arc::new(CoreFields::new(test_delete_tokens()));
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let closer: DurableStoreCloser = Box::new(move || {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            Ok(())
        });
        let winner = {
            let instance = Arc::clone(&instance);
            tokio::spawn(async move {
                instance
                    .shutdown_core_async(Duration::from_secs(10), Some(closer))
                    .await
            })
        };
        tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
            .await
            .unwrap();

        let unused = Arc::new(AtomicBool::new(false));
        let err = instance
            .shutdown_core_async(
                Duration::from_millis(20),
                Some(recording_closer(Ok(()), &unused)),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ShutdownError::AlreadyShutDown {
                durable_store_open: true
            }
        ));

        // Poll the loser once before releasing the winner, so it is parked
        // waiting on the winner's close rather than reading a store already
        // released.
        let mut loser = std::pin::pin!(instance.shutdown_core_async(
            Duration::from_secs(10),
            Some(recording_closer(Ok(()), &unused)),
        ));
        let parked = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(loser.as_mut(), cx).is_pending())
        })
        .await;
        assert!(parked, "the loser waits while the winner is still closing");
        release_tx.send(()).unwrap();
        assert!(matches!(
            loser.await,
            Err(ShutdownError::AlreadyShutDown {
                durable_store_open: false
            })
        ));
        assert!(matches!(
            winner.await.unwrap(),
            Ok(ShutdownOutcome::GracefulWithin { .. })
        ));
        assert!(
            !unused.load(Ordering::SeqCst),
            "a losing call runs no closer"
        );
    }

    /// The drain log lines name a durable store only for an instance that has
    /// one.
    #[test]
    fn drain_log_lines_name_the_store_only_when_one_exists() {
        for message in [
            drain_failed_message(JoinFailure::Panicked, true),
            drain_failed_message(JoinFailure::Cancelled, true),
            drain_timed_out_message(true),
            late_drain_finished_message(true),
        ] {
            assert!(message.contains("durable store"), "{message}");
        }
        for message in [
            drain_failed_message(JoinFailure::Panicked, false),
            drain_failed_message(JoinFailure::Cancelled, false),
            drain_timed_out_message(false),
            late_drain_finished_message(false),
        ] {
            assert!(!message.contains("store"), "{message}");
        }
    }

    /// A drain failure's log line names a panic as a panic and a
    /// cancellation as a cancellation.
    #[test]
    fn drain_failed_message_never_names_a_cancellation_a_panic() {
        for has_store in [true, false] {
            let panicked = drain_failed_message(JoinFailure::Panicked, has_store);
            assert!(panicked.contains("panicked"), "{panicked}");
            assert!(!panicked.contains("cancelled"), "{panicked}");
            let cancelled = drain_failed_message(JoinFailure::Cancelled, has_store);
            assert!(cancelled.contains("cancelled"), "{cancelled}");
            assert!(!cancelled.contains("panicked"), "{cancelled}");
        }
    }

    /// The SDK surface reports success only when no durable store is left
    /// holding its lock and the flush did not fail: `SCP-STORAGE-8005` for
    /// each way the store can stay locked, which wins over a failed flush,
    /// and `SCP-STORAGE-8015` for a failed or timed-out flush on a released
    /// store.
    #[test]
    fn sdk_shutdown_result_fails_while_the_store_keeps_its_lock_or_the_flush_failed() {
        use crate::error_codes::{STORAGE_8005, STORAGE_8015};
        let graceful = |flush| ShutdownOutcome::GracefulWithin {
            elapsed: Duration::ZERO,
            panicked_tasks: 0,
            flush,
        };
        let timed_out = |durable_store_open, flush| ShutdownOutcome::TimedOut {
            aborted_tasks: 1,
            panicked_tasks: 0,
            drain: if durable_store_open {
                DrainState::Running
            } else {
                DrainState::Finished
            },
            durable_store_open,
            flush,
        };
        let failed = || ShutdownFlush::Failed {
            message: "disk full".to_owned(),
        };

        for flush in [ShutdownFlush::Flushed, ShutdownFlush::Skipped] {
            assert_eq!(sdk_shutdown_result(Ok(graceful(flush.clone()))), Ok(()));
            assert_eq!(sdk_shutdown_result(Ok(timed_out(false, flush))), Ok(()));
        }
        assert_eq!(
            sdk_shutdown_result(Err(ShutdownError::AlreadyShutDown {
                durable_store_open: false
            })),
            Ok(())
        );

        let e = sdk_shutdown_result(Err(ShutdownError::AlreadyShutDown {
            durable_store_open: true,
        }))
        .unwrap_err();
        assert_eq!(e.code, STORAGE_8005);
        assert!(e.message.contains("keeps its advisory lock"), "{e:?}");

        let e = sdk_shutdown_result(Ok(timed_out(true, ShutdownFlush::Flushed))).unwrap_err();
        assert_eq!(e.code, STORAGE_8005);
        assert!(e.message.contains("keeps its advisory lock"), "{e:?}");

        let e = sdk_shutdown_result(Err(ShutdownError::DurableStoreClose {
            error: scp_platform::PlatformError::StorageError("close refused".to_owned()),
            flush: ShutdownFlush::Flushed,
        }))
        .unwrap_err();
        assert_eq!(e.code, STORAGE_8005);
        assert!(
            e.message.contains("close refused") && e.message.contains("keeps its advisory lock"),
            "{e:?}"
        );

        let e = sdk_shutdown_result(Err(ShutdownError::Interrupted { flush: None })).unwrap_err();
        assert_eq!(e.code, STORAGE_8005);

        // A failed flush on a store left locked: the lock's code, both reasons.
        let e = sdk_shutdown_result(Ok(timed_out(true, failed()))).unwrap_err();
        assert_eq!(e.code, STORAGE_8005);
        assert!(
            e.message.contains("keeps its advisory lock") && e.message.contains("disk full"),
            "{e:?}"
        );

        // A failed or timed-out flush on a released store.
        let e = sdk_shutdown_result(Ok(graceful(failed()))).unwrap_err();
        assert_eq!(e.code, STORAGE_8015);
        assert!(e.message.contains("disk full"), "{e:?}");
        let e = sdk_shutdown_result(Ok(timed_out(false, ShutdownFlush::TimedOut))).unwrap_err();
        assert_eq!(e.code, STORAGE_8015);
        assert!(e.message.contains("deadline"), "{e:?}");
    }

    /// `durable_store_open` is set only when the drain did not finish and the
    /// instance has a durable store; a finished drain closes the store even
    /// when the bridge's own tasks timed out. `drain` tells a drain still
    /// running past the deadline apart from a panicked or cancelled one, and
    /// a drain panic never counts in `panicked_tasks`.
    #[test]
    fn combine_shutdown_outcome_reports_the_drain_state_apart_from_bridge_tasks() {
        let graceful = || BridgeTasksDrain::Finished { panicked: 1 };
        let bridge_timed_out = || BridgeTasksDrain::TimedOut {
            aborted: 2,
            panicked: 0,
        };
        let elapsed = Duration::from_millis(7);
        let combine = |tasks, drain, has_store| {
            combine_shutdown_outcome(tasks, ShutdownFlush::Flushed, drain, has_store, elapsed)
                .unwrap()
        };
        let timed_out =
            |aborted_tasks, panicked_tasks, drain, durable_store_open| ShutdownOutcome::TimedOut {
                aborted_tasks,
                panicked_tasks,
                drain,
                durable_store_open,
                flush: ShutdownFlush::Flushed,
            };
        assert_eq!(
            combine(graceful(), SupervisorDrain::Finished(Ok(())), true),
            ShutdownOutcome::GracefulWithin {
                elapsed,
                panicked_tasks: 1,
                flush: ShutdownFlush::Flushed,
            }
        );
        assert_eq!(
            combine(graceful(), SupervisorDrain::Pending, true),
            timed_out(0, 1, DrainState::Running, true)
        );
        assert_eq!(
            combine(
                graceful(),
                SupervisorDrain::Failed(JoinFailure::Panicked),
                true
            ),
            timed_out(0, 1, DrainState::Panicked, true),
            "a drain panic is reported in `drain` and not added to the bridge's panicked tasks"
        );
        assert_eq!(
            combine(
                graceful(),
                SupervisorDrain::Failed(JoinFailure::Cancelled),
                false
            ),
            timed_out(0, 1, DrainState::Cancelled, false)
        );
        assert_eq!(
            combine(bridge_timed_out(), SupervisorDrain::Pending, false),
            timed_out(2, 0, DrainState::Running, false)
        );
        assert_eq!(
            combine(bridge_timed_out(), SupervisorDrain::Finished(Ok(())), true),
            timed_out(2, 0, DrainState::Finished, false)
        );
        assert!(matches!(
            combine_shutdown_outcome(
                graceful(),
                ShutdownFlush::Flushed,
                SupervisorDrain::Finished(Err(scp_platform::PlatformError::StorageError(
                    "close refused".to_owned()
                ))),
                true,
                elapsed,
            ),
            Err(ShutdownError::DurableStoreClose { .. })
        ));
    }

    /// A store that refuses to close, and a shutdown the runtime interrupts,
    /// carry the flush result, and their message names a flush that failed,
    /// timed out or had not finished; a flush that landed adds nothing.
    #[test]
    fn shutdown_errors_carry_and_name_the_flush_result() {
        let refused = || scp_platform::PlatformError::StorageError("close refused".to_owned());
        let failed = || ShutdownFlush::Failed {
            message: "disk full".to_owned(),
        };
        let err = combine_shutdown_outcome(
            BridgeTasksDrain::Finished { panicked: 0 },
            failed(),
            SupervisorDrain::Finished(Err(refused())),
            true,
            Duration::from_millis(1),
        )
        .unwrap_err();
        assert!(
            matches!(&err, ShutdownError::DurableStoreClose { flush, .. } if *flush == failed()),
            "{err:?}"
        );
        let message = err.to_string();
        assert!(
            message.contains("close refused") && message.contains("flush also failed (disk full)"),
            "{message}"
        );
        let sdk = sdk_shutdown_result(Err(err)).unwrap_err();
        assert_eq!(sdk.code, crate::error_codes::STORAGE_8005);
        assert!(sdk.message.contains("disk full"), "{sdk:?}");

        let clean = ShutdownError::DurableStoreClose {
            error: refused(),
            flush: ShutdownFlush::Flushed,
        };
        assert!(!clean.to_string().contains("flush"), "{clean}");

        for (flush, names) in [
            (
                Some(ShutdownFlush::TimedOut),
                Some("did not finish within the deadline"),
            ),
            (Some(failed()), Some("flush also failed (disk full)")),
            (None, Some("flush had not finished")),
            (Some(ShutdownFlush::Flushed), None),
            (Some(ShutdownFlush::Skipped), None),
        ] {
            let message = ShutdownError::Interrupted {
                flush: flush.clone(),
            }
            .to_string();
            match names {
                Some(names) => assert!(message.contains(names), "{flush:?}: {message}"),
                None => assert!(!message.contains("flush"), "{flush:?}: {message}"),
            }
        }
    }

    /// The flush result rides the outcome unchanged: a flush that failed or
    /// timed out does not change whether the tasks finished in time.
    #[test]
    fn combine_shutdown_outcome_carries_the_flush_result() {
        let elapsed = Duration::from_millis(7);
        assert_eq!(
            combine_shutdown_outcome(
                BridgeTasksDrain::Finished { panicked: 1 },
                ShutdownFlush::TimedOut,
                SupervisorDrain::Finished(Ok(())),
                true,
                elapsed
            )
            .unwrap(),
            ShutdownOutcome::GracefulWithin {
                elapsed,
                panicked_tasks: 1,
                flush: ShutdownFlush::TimedOut,
            }
        );
    }

    #[test]
    fn restore_transport_puts_the_previous_manager_back() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let previous = Arc::new(manager_on("wss://previous.example"));
        instance.install_transport(Arc::clone(&previous)).unwrap();
        let installed = Arc::new(manager_on("ws://127.0.0.1:1/scp/v1"));
        let replaced = instance.swap_transport(Arc::clone(&installed)).unwrap();
        assert!(replaced.is_some_and(|m| Arc::ptr_eq(&m, &previous)));

        instance.restore_transport(&installed, Some(Arc::clone(&previous)));

        assert_eq!(
            instance.with_transport(scp_transport::TransportManager::relay_urls),
            Ok(vec!["wss://previous.example".to_owned()]),
            "a restore puts back the manager the node start displaced"
        );
        assert_eq!(
            instance.pending_relay_urls(),
            HashSet::from(["wss://previous.example".to_owned()]),
        );
    }

    #[tokio::test]
    async fn restore_transport_on_a_suspended_instance_retargets_the_reconnect_set() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let installed = Arc::new(manager_on("ws://127.0.0.1:1/scp/v1"));
        instance.install_transport(Arc::clone(&installed)).unwrap();
        instance.suspend(TEST_DEADLINE).await.unwrap();

        instance.restore_transport(&installed, None);

        assert!(
            instance.pending_relay_urls().is_empty(),
            "a resume must not reconnect a stopped node's relay"
        );
        assert_eq!(
            instance.with_transport(|_| ()),
            Err(TransportLockError::NotInitialized)
        );
    }

    /// A restore that waits for the transport write lock while shutdown
    /// begins installs nothing once it gets the lock: it reads the shutdown
    /// flag under the lock, as an install does, so shutdown's clear of the
    /// transport is never undone by a restore that started before it. The
    /// restore signals just before it takes the lock, so shutdown begins
    /// only after every check made before the lock has run.
    #[test]
    fn restore_transport_waiting_on_the_lock_while_shutdown_begins_restores_nothing() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let previous = Arc::new(manager_on("wss://previous.example"));
        let installed = Arc::new(manager_on("ws://127.0.0.1:1/scp/v1"));
        instance.install_transport(Arc::clone(&installed)).unwrap();

        let (at_lock, reached_lock) = tokio::sync::oneshot::channel();
        *instance
            .restore_transport_lock_hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(at_lock);
        std::thread::scope(|scope| {
            let held = instance
                .transport
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let restore = scope.spawn(|| {
                instance.restore_transport(&installed, Some(Arc::clone(&previous)));
            });
            reached_lock
                .blocking_recv()
                .expect("the restore signals before it takes the lock");
            instance.shutdown.store(true, Ordering::SeqCst);
            drop(held);
            restore.join().unwrap();
        });

        assert_eq!(
            instance.with_transport(scp_transport::TransportManager::relay_urls),
            Ok(vec!["ws://127.0.0.1:1/scp/v1".to_owned()]),
            "a restore that got the lock after shutdown began must not install a manager"
        );
        assert_eq!(
            instance.pending_relay_urls(),
            HashSet::from(["ws://127.0.0.1:1/scp/v1".to_owned()]),
            "nor retarget the reconnect set"
        );
    }

    #[test]
    fn restore_transport_leaves_a_manager_another_call_installed() {
        let instance = CoreFields::with_supervisor(test_supervisor(), test_delete_tokens());
        let installed = Arc::new(manager_on("ws://127.0.0.1:1/scp/v1"));
        instance.install_transport(Arc::clone(&installed)).unwrap();
        instance
            .install_transport(Arc::new(manager_on("wss://later.example")))
            .unwrap();

        instance.restore_transport(&installed, None);

        assert_eq!(
            instance.with_transport(scp_transport::TransportManager::relay_urls),
            Ok(vec!["wss://later.example".to_owned()]),
            "a restore never removes a manager the node start did not install"
        );
    }
}
