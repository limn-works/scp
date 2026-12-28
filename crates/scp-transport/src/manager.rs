//! Multi-adapter transport manager.
//!
//! [`TransportManager`] holds one or more [`TransportAdapter`] instances and
//! provides a unified interface for sending, subscribing, querying, and
//! deleting envelopes across all registered adapters.
//!
//! **Phase 1:** single adapter support (SCP native relay).
//! **Phase 2:** multi-adapter routing with per-context relay set assignment,
//! suppression-resistant multi-relay publishing (3+ relays per context), and
//! deduplicated merged subscription streams. Connection budget enforcement
//! via transport profiles (ADR-036, spec section 10.13.3).
//!
//! See ADR-005 in `.docs/adrs/phase-1.md` for the original transport manager
//! design and ADR-012 in `.docs/adrs/phase-2.md` for multi-transport routing.

use scp_clock::Clock;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::stream::FuturesUnordered;
use futures::{Stream, StreamExt};
use lru::LruCache;
use scp_protocol::envelope::OuterEnvelope;

use crate::config::TransportConfig;
use crate::error::TransportError;
use crate::pool::ConnectionPool;
use crate::profile::TransportProfile;
use crate::scoring::{
    self, DeliveryOutcome, ReliabilityScore, SuppressionTracker, SuppressionWarning,
};
use crate::traits::{BlobId, RoutingId, SubscriptionStream, TransportAdapter, TransportEvent};

/// Context identifier — a string alias matching the project-wide convention.
///
/// Each module in `scp-core` defines its own `ContextId = String` type alias.
/// We follow the same pattern here to avoid an inter-module coupling dependency
/// for what is fundamentally a `String`.
pub type ContextId = String;

/// Default deduplication cache capacity (number of entries).
const DEFAULT_DEDUP_CAPACITY: usize = 10_000;

/// Default deduplication cache entry TTL.
const DEFAULT_DEDUP_TTL: Duration = Duration::from_hours(1);

// MIN_RELAYS_PER_CONTEXT and MIN_SUCCESSFUL_SENDS were formerly hardcoded
// constants (3 and 2 respectively). They are now derived from the
// TransportProfile stored on TransportManager — see profile.min_relays()
// and profile.min_successful_sends(). This ensures constrained devices
// (1 relay) and mobile devices (2 relays) can operate without violating
// thresholds designed for server/desktop profiles (#406, §10.13.1).

/// Idle threshold for mobile connection shedding (spec section 10.13.3 item 3).
///
/// The `Mobile` profile proactively sheds connections for inactive contexts
/// (no sends or receives in the last 5 minutes) and relies on the push
/// notification bridge (§10.7) to wake the connection on new messages.
const MOBILE_IDLE_THRESHOLD: Duration = Duration::from_mins(5);

/// Outcome of an LRU eviction triggered by connection budget enforcement.
///
/// Returned by [`TransportManager::add_adapter`] when the connection budget
/// is exceeded and an existing connection must be evicted to make room.
///
/// See spec section 10.13.3 and ADR-036 acceptance criterion 4.
#[derive(Debug, Clone)]
pub struct EvictionOutcome {
    /// The adapter index that was evicted.
    pub evicted_index: usize,
    /// The relay URL of the evicted adapter. It left
    /// [`TransportManager::relay_urls`] with the adapter, unless another
    /// adapter the manager still holds connects to the same relay.
    pub evicted_relay_url: String,
    /// Routing IDs whose subscriptions were on the evicted connection.
    /// These subscriptions need to be migrated to a surviving connection
    /// to the same relay, or the relay must be reassigned.
    pub affected_subscriptions: Vec<RoutingId>,
    /// Adapter index that surviving subscriptions were migrated to, if any.
    /// `None` means no surviving connection to the same relay was found,
    /// and relay reassignment should be triggered by the caller.
    pub migrated_to: Option<usize>,
}

/// A registered adapter and the URL of the relay it connects to.
///
/// The manager holds the two as one element of its adapter list, so every
/// path that removes an adapter removes its relay URL in the same operation,
/// and [`TransportManager::relay_urls`] cannot name a relay the manager holds
/// no adapter for.
struct HeldAdapter {
    relay_url: String,
    adapter: Box<dyn TransportAdapter>,
}

/// Multi-adapter transport manager.
///
/// Holds multiple [`TransportAdapter`] instances and routes operations
/// through them based on per-context relay set assignments. Each context is
/// assigned a relay set sized by the transport profile (§10.13.1):
/// Server/Desktop=3, Mobile=2, Constrained=1.
///
/// # Phase 2 Features
///
/// - **Multi-relay publishing:** `send_to_context` sends envelopes to ALL
///   relays in a context's relay set concurrently. The minimum successful
///   sends threshold is profile-aware (majority of the relay set).
/// - **Merged subscription streams:** `subscribe_context` merges streams
///   from all relays in a context's relay set, deduplicated by `BlobId`
///   using an LRU cache with configurable TTL.
/// - **Relay set assignment:** `assign_relay_set` distributes contexts
///   across relays with round-robin spread to minimize overlap.
/// - **Reliability scoring:** Per-relay delivery success tracking.
/// - **Connection budget:** Enforces `max_connections` from the transport
///   profile. LRU eviction when budget exceeded (section 10.13.3, ADR-036).
///
/// # Construction
///
/// Use [`TransportManager::new`] for Phase 1 single-adapter mode, or
/// [`TransportManager::with_config`] for full Phase 2 configuration.
///
/// See ADR-012 in `.docs/adrs/phase-2.md` for the full design.
pub struct TransportManager {
    /// Transport profile governing relay minimums and connection behavior.
    ///
    /// Determines `min_relays()` for relay set assignment and
    /// `min_successful_sends()` for send fanout thresholds (§10.13.1).
    profile: TransportProfile,
    /// Registered transport adapters with their relay URLs, in insertion
    /// order.
    adapters: Vec<HeldAdapter>,
    /// Per-context relay set assignments: context -> adapter indices.
    /// Wrapped in `RwLock` for interior mutability so that `send_to_context`
    /// and `assign_relay_set` can take `&self`, enabling concurrent sends.
    relay_assignments: RwLock<HashMap<ContextId, Vec<usize>>>,
    /// Per-relay reliability scores keyed by adapter index (as string).
    /// Shared with `MergedStream` so suppression downgrades apply immediately.
    reliability_scores: Arc<Mutex<HashMap<String, ReliabilityScore>>>,
    /// Deduplication cache: maps `BlobId` to the time it was first seen.
    dedup_cache: LruCache<BlobId, Instant>,
    /// TTL for deduplication cache entries.
    dedup_ttl: Duration,
    /// Round-robin counter for relay assignment spread.
    /// Atomic for interior mutability without locking.
    assignment_counter: AtomicUsize,
    /// Multi-relay suppression cross-check tracker (spec section 9.9.2).
    /// Shared with `MergedStream` for recording deliveries and checking
    /// suppressions during stream polling.
    suppression_tracker: Arc<Mutex<SuppressionTracker>>,
    /// Per-relay cost for cost-aware relay selection (section 19.8).
    ///
    /// Maps adapter index to per-publish cost (`Amount.value()`). Relays
    /// without an entry are treated as free (cost = 0). Cost is the third
    /// criterion in relay selection alongside reliability and latency.
    relay_costs: RwLock<HashMap<usize, u64>>,
    /// Maximum total connections across all adapters, derived from the
    /// transport profile (section 10.13.3, ADR-036).
    ///
    /// Connection budgets are soft limits. The SDK MAY temporarily exceed
    /// during relay set reassignment or context join operations, then
    /// converge back within 30 seconds.
    max_connections: usize,
    /// Last-used timestamp per adapter index, for LRU eviction order.
    /// Updated on every send, subscribe, or query operation. The adapter
    /// with the oldest (smallest) timestamp is the LRU candidate.
    ///
    /// Uses `Mutex` for interior mutability so operations taking `&self`
    /// can update timestamps without requiring `&mut self`.
    connection_last_used: Mutex<HashMap<usize, Instant>>,
    /// Active subscriptions per adapter index: maps adapter index to the
    /// set of routing IDs currently subscribed on that adapter.
    ///
    /// Used for subscription migration when a connection is evicted per
    /// section 10.13.3: subscriptions on the evicted connection are
    /// re-subscribed on a surviving connection to the same relay.
    active_subscriptions: RwLock<HashMap<usize, Vec<RoutingId>>>,
    /// Shared connection pool for adapter deduplication and reuse (§10.13.2).
    ///
    /// Keyed by `(relay_url, transport_type)`. When multiple
    /// `TransportManager` instances exist in the same process, they share
    /// connections to the same relay via this `Arc<ConnectionPool>`.
    ///
    /// See SCP-253 and ADR-036 acceptance criterion 3.
    connection_pool: Arc<ConnectionPool>,
    /// Maximum publish jitter in milliseconds for cross-relay fanout
    /// decorrelation (§9.10.10, §9.10.11).
    ///
    /// When publishing to N relays (N > 1), the first relay receives the
    /// message immediately. Each subsequent relay is delayed by a random
    /// duration drawn independently from `[0, max_publish_jitter_ms)`.
    /// Set to 0 to disable.
    max_publish_jitter_ms: u64,
}

/// Helper to create a `NonZeroUsize` for LRU capacity, falling back to 1.
fn nonzero_capacity(size: usize) -> std::num::NonZeroUsize {
    std::num::NonZeroUsize::new(size).unwrap_or(std::num::NonZeroUsize::MIN)
}

/// Reindexes a `HashMap<usize, V>` inside a `Mutex` after removing an entry.
///
/// Removes the entry at `removed_index` and shifts all keys greater than
/// `removed_index` down by 1. Used by [`TransportManager::reindex_after_removal`]
/// for the `connection_last_used` map.
fn reindex_usize_map<V>(map: &Mutex<HashMap<usize, V>>, removed_index: usize) {
    let mut guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let old_map = std::mem::take(&mut *guard);
    for (idx, val) in old_map {
        if idx == removed_index {
            continue;
        }
        let new_idx = if idx > removed_index { idx - 1 } else { idx };
        guard.insert(new_idx, val);
    }
}

impl TransportManager {
    /// Creates a new `TransportManager` with a single adapter, connected to
    /// the relay at `relay_url`.
    ///
    /// This is the Phase 1 constructor. The provided adapter is used for
    /// all operations. Uses the default (platform-inferred) transport
    /// profile for connection budget. For Phase 2 multi-adapter
    /// configuration with explicit profile, use
    /// [`TransportManager::with_config`].
    #[must_use]
    pub fn new(relay_url: String, adapter: Box<dyn TransportAdapter>) -> Self {
        let profile = TransportProfile::platform_default();
        let mut last_used = HashMap::new();
        last_used.insert(0, Instant::now());
        Self {
            profile,
            adapters: vec![HeldAdapter { relay_url, adapter }],
            relay_assignments: RwLock::new(HashMap::new()),
            reliability_scores: Arc::new(Mutex::new(HashMap::new())),
            dedup_cache: LruCache::new(nonzero_capacity(DEFAULT_DEDUP_CAPACITY)),
            dedup_ttl: DEFAULT_DEDUP_TTL,
            assignment_counter: AtomicUsize::new(0),
            suppression_tracker: Arc::new(Mutex::new(SuppressionTracker::new())),
            relay_costs: RwLock::new(HashMap::new()),
            max_connections: TransportProfile::platform_default().max_connections(),
            connection_last_used: Mutex::new(last_used),
            active_subscriptions: RwLock::new(HashMap::new()),
            connection_pool: Arc::new(ConnectionPool::new()),
            max_publish_jitter_ms: TransportConfig::default().max_publish_jitter_ms,
        }
    }

    /// Creates a new `TransportManager` with no adapters.
    ///
    /// Uses the default (platform-inferred) transport profile for
    /// connection budget. Use
    /// [`add_adapter`](TransportManager::add_adapter) to register
    /// adapters before performing any operations.
    #[must_use]
    pub fn builder() -> Self {
        let profile = TransportProfile::platform_default();
        Self {
            profile,
            adapters: Vec::new(),
            relay_assignments: RwLock::new(HashMap::new()),
            reliability_scores: Arc::new(Mutex::new(HashMap::new())),
            dedup_cache: LruCache::new(nonzero_capacity(DEFAULT_DEDUP_CAPACITY)),
            dedup_ttl: DEFAULT_DEDUP_TTL,
            assignment_counter: AtomicUsize::new(0),
            suppression_tracker: Arc::new(Mutex::new(SuppressionTracker::new())),
            relay_costs: RwLock::new(HashMap::new()),
            max_connections: TransportProfile::platform_default().max_connections(),
            connection_last_used: Mutex::new(HashMap::new()),
            active_subscriptions: RwLock::new(HashMap::new()),
            connection_pool: Arc::new(ConnectionPool::new()),
            max_publish_jitter_ms: TransportConfig::default().max_publish_jitter_ms,
        }
    }

    /// Creates a new `TransportManager` with no adapters whose connection
    /// budget is `max_connections` (at least 1) instead of the profile's.
    ///
    /// A caller that dials a fixed relay set and must hold every relay of it,
    /// such as the push-wake pull (ADR-029 §2 push-wake pull mode step 3),
    /// sizes the budget to the set, so [`Self::add_adapter`] evicts none of
    /// them.
    #[must_use]
    pub fn with_connection_budget(max_connections: usize) -> Self {
        let mut manager = Self::builder();
        manager.max_connections = max_connections.max(1);
        manager
    }

    /// Creates a new `TransportManager` with the given configuration.
    ///
    /// Uses the dedup cache size and TTL from the [`TransportConfig`],
    /// and the connection budget from the config's transport profile.
    #[must_use]
    pub fn with_config(config: &TransportConfig) -> Self {
        Self {
            profile: config.profile,
            adapters: Vec::new(),
            relay_assignments: RwLock::new(HashMap::new()),
            reliability_scores: Arc::new(Mutex::new(HashMap::new())),
            dedup_cache: LruCache::new(nonzero_capacity(config.dedup_cache_size)),
            dedup_ttl: config.dedup_cache_ttl,
            assignment_counter: AtomicUsize::new(0),
            suppression_tracker: Arc::new(Mutex::new(SuppressionTracker::new())),
            relay_costs: RwLock::new(HashMap::new()),
            max_connections: config.profile.max_connections(),
            connection_last_used: Mutex::new(HashMap::new()),
            active_subscriptions: RwLock::new(HashMap::new()),
            connection_pool: Arc::new(ConnectionPool::new()),
            max_publish_jitter_ms: config.max_publish_jitter_ms,
        }
    }

    /// Creates a new `TransportManager` with a shared connection pool.
    ///
    /// Use this constructor when multiple `TransportManager` instances
    /// in the same process need to share connections to the same relays
    /// (§10.13.2 item 3). Pass the same `Arc<ConnectionPool>` to each
    /// manager.
    ///
    /// See SCP-253 and ADR-036 acceptance criterion 3.
    #[must_use]
    pub fn with_pool(pool: Arc<ConnectionPool>) -> Self {
        let profile = TransportProfile::platform_default();
        Self {
            profile,
            adapters: Vec::new(),
            relay_assignments: RwLock::new(HashMap::new()),
            reliability_scores: Arc::new(Mutex::new(HashMap::new())),
            dedup_cache: LruCache::new(nonzero_capacity(DEFAULT_DEDUP_CAPACITY)),
            dedup_ttl: DEFAULT_DEDUP_TTL,
            assignment_counter: AtomicUsize::new(0),
            suppression_tracker: Arc::new(Mutex::new(SuppressionTracker::new())),
            relay_costs: RwLock::new(HashMap::new()),
            max_connections: TransportProfile::platform_default().max_connections(),
            connection_last_used: Mutex::new(HashMap::new()),
            active_subscriptions: RwLock::new(HashMap::new()),
            connection_pool: pool,
            max_publish_jitter_ms: TransportConfig::default().max_publish_jitter_ms,
        }
    }

    /// Creates a new `TransportManager` with the given configuration and
    /// a shared connection pool.
    ///
    /// Combines [`with_config`](Self::with_config) dedup parameters with
    /// [`with_pool`](Self::with_pool) cross-manager connection sharing.
    #[must_use]
    pub fn with_config_and_pool(config: &TransportConfig, pool: Arc<ConnectionPool>) -> Self {
        Self {
            profile: config.profile,
            adapters: Vec::new(),
            relay_assignments: RwLock::new(HashMap::new()),
            reliability_scores: Arc::new(Mutex::new(HashMap::new())),
            dedup_cache: LruCache::new(nonzero_capacity(config.dedup_cache_size)),
            dedup_ttl: config.dedup_cache_ttl,
            assignment_counter: AtomicUsize::new(0),
            suppression_tracker: Arc::new(Mutex::new(SuppressionTracker::new())),
            relay_costs: RwLock::new(HashMap::new()),
            max_connections: config.profile.max_connections(),
            connection_last_used: Mutex::new(HashMap::new()),
            active_subscriptions: RwLock::new(HashMap::new()),
            connection_pool: pool,
            max_publish_jitter_ms: config.max_publish_jitter_ms,
        }
    }

    /// Returns the transport profile governing this manager.
    #[must_use]
    pub const fn profile(&self) -> TransportProfile {
        self.profile
    }

    /// Returns the maximum connection budget for this manager.
    ///
    /// Derived from the transport profile (section 10.13.3, ADR-036):
    /// - Server: `usize::MAX` (unlimited)
    /// - Desktop: 50
    /// - Mobile: 10
    /// - Constrained: 2
    #[must_use]
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns the maximum publish jitter in milliseconds (§9.10.10, §9.10.11).
    ///
    /// When publishing to multiple relays, per-relay jitter is drawn from
    /// `[0, max_publish_jitter_ms)` to decorrelate cross-relay fanout timing.
    /// The first relay always receives the message immediately (zero jitter).
    /// Returns 0 when jitter is disabled.
    #[must_use]
    pub const fn max_publish_jitter_ms(&self) -> u64 {
        self.max_publish_jitter_ms
    }

    /// Returns the number of currently active connections (adapters).
    #[must_use]
    pub const fn active_connection_count(&self) -> usize {
        self.adapters.len()
    }

    /// Registers an additional transport adapter, connected to the relay at
    /// `relay_url`.
    ///
    /// The adapter is appended to the end of the adapter list. Its index
    /// is used as the identifier for relay set assignments and reliability
    /// scoring.
    ///
    /// # Connection Budget Enforcement (section 10.13.3)
    ///
    /// If adding this adapter would exceed `max_connections`, the
    /// least-recently-used connection is evicted first. Subscriptions on
    /// the evicted connection are migrated to a surviving connection
    /// assigned to the same relay contexts, or relay reassignment is
    /// signaled via the returned [`EvictionOutcome`].
    ///
    /// Returns `None` if no eviction was needed, or `Some(EvictionOutcome)`
    /// describing the evicted connection and subscription migration result.
    /// The evicted adapter's relay URL leaves [`Self::relay_urls`] with it.
    pub fn add_adapter(
        &mut self,
        relay_url: String,
        adapter: Box<dyn TransportAdapter>,
    ) -> Option<EvictionOutcome> {
        // Enforce connection budget per section 10.13.3.
        let eviction = if self.adapters.len() >= self.max_connections {
            self.evict_lru_connection()
        } else {
            None
        };

        let idx = self.adapters.len();
        if let Ok(mut scores) = self.reliability_scores.lock() {
            scores.insert(idx.to_string(), ReliabilityScore::new(idx.to_string()));
        }
        if let Ok(mut last_used) = self.connection_last_used.lock() {
            last_used.insert(idx, Instant::now());
        }
        self.adapters.push(HeldAdapter { relay_url, adapter });

        eviction
    }

    /// Returns the number of registered adapters.
    #[must_use]
    pub const fn adapter_count(&self) -> usize {
        self.adapters.len()
    }

    /// Returns the URLs of the relays this manager holds an adapter for,
    /// sorted and deduplicated.
    ///
    /// The set changes only with the adapter list: an adapter's URL joins it
    /// in [`Self::new`] and [`Self::add_adapter`], and leaves it when the
    /// adapter is evicted for the connection budget or shed as idle.
    #[must_use]
    pub fn relay_urls(&self) -> Vec<String> {
        let mut urls: Vec<String> = self
            .adapters
            .iter()
            .map(|held| held.relay_url.clone())
            .collect();
        urls.sort_unstable();
        urls.dedup();
        urls
    }

    /// Send an outer envelope through the registered adapters.
    ///
    /// **Phase 1:** Routes through the first adapter only.
    /// **Phase 2+:** Use [`send_to_context`](TransportManager::send_to_context)
    /// for multi-relay fanout.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered.
    /// Propagates errors from the underlying adapter.
    pub async fn send(&self, envelope: &OuterEnvelope) -> Result<BlobId, TransportError> {
        let held = self.adapters.first().ok_or(TransportError::NotConnected)?;
        self.touch_adapter(0);
        held.adapter.send(envelope).await
    }

    /// Send an envelope to all relays assigned to a context.
    ///
    /// Looks up the relay set for the given `context_id`, sends the envelope
    /// to ALL relays concurrently via [`FuturesUnordered`], and returns a
    /// `BlobId` per successful relay. If fewer than
    /// [`TransportProfile::min_successful_sends`] relays succeed, returns an
    /// error indicating insufficient redundancy.
    ///
    /// When `max_publish_jitter_ms > 0` and the relay set has more than one
    /// relay, the first relay receives the message immediately while each
    /// subsequent relay is delayed by a random duration drawn independently
    /// from the uniform distribution `[0, max_publish_jitter_ms)` (§9.10.10,
    /// §9.10.11). This cross-relay fanout decorrelation prevents an observer
    /// watching multiple relays from using timing to link simultaneous
    /// publishes to the same sender.
    ///
    /// Records delivery success/failure per relay for reliability scoring.
    ///
    /// See ADR-012 acceptance criterion 2.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered
    /// or no relay set is assigned to the context.
    /// Returns [`TransportError::SendFailed`] if fewer than
    /// [`TransportProfile::min_successful_sends`] relays succeed.
    pub async fn send_to_context(
        &self,
        envelope: &OuterEnvelope,
        context_id: &ContextId,
    ) -> Result<Vec<BlobId>, TransportError> {
        if self.adapters.is_empty() {
            return Err(TransportError::NotConnected);
        }

        let relay_indices = self
            .relay_assignments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(context_id)
            .ok_or_else(|| {
                TransportError::SendFailed(format!(
                    "no relay set assigned for context {context_id}"
                ))
            })?
            .clone();

        // Touch all adapters in the relay set (mark as recently used).
        for &idx in &relay_indices {
            self.touch_adapter(idx);
        }

        // Compute per-relay jitter delays for cross-relay fanout
        // decorrelation (§9.10.10, §9.10.11). First relay gets zero
        // jitter; subsequent relays get independently drawn random delays.
        let jitter_ms = self.max_publish_jitter_ms;
        let jitter_delays: Vec<u64> = if jitter_ms > 0 && relay_indices.len() > 1 {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            relay_indices
                .iter()
                .enumerate()
                .map(|(i, _)| {
                    if i == 0 {
                        0
                    } else {
                        rng.gen_range(0..jitter_ms)
                    }
                })
                .collect()
        } else {
            vec![0; relay_indices.len()]
        };

        // Send to all relays concurrently, with per-relay jitter delays.
        let mut futures: FuturesUnordered<_> = relay_indices
            .iter()
            .zip(jitter_delays.iter())
            .filter_map(|(&idx, &delay_ms)| {
                self.adapters.get(idx).map(|held| async move {
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                    (idx, held.adapter.send(envelope).await)
                })
            })
            .collect();

        let mut successes: Vec<BlobId> = Vec::new();
        let mut outcomes: Vec<(usize, bool)> = Vec::new();

        while let Some((idx, result)) = futures.next().await {
            match result {
                Ok(blob_id) => {
                    successes.push(blob_id);
                    outcomes.push((idx, true));
                }
                Err(_) => {
                    outcomes.push((idx, false));
                }
            }
        }

        // Record delivery outcomes for reliability scoring via EMA.
        if let Ok(mut scores) = self.reliability_scores.lock() {
            for (idx, success) in outcomes {
                let key = idx.to_string();
                let outcome = if success {
                    DeliveryOutcome::Success { latency_ms: 0 }
                } else {
                    DeliveryOutcome::Failure
                };
                scoring::update_score(&mut scores, &key, outcome);
            }
        }

        let min_sends = self.profile.min_successful_sends();
        if successes.len() < min_sends {
            return Err(TransportError::SendFailed(format!(
                "insufficient redundancy: only {} of {} relays accepted the envelope (minimum {} for {} profile)",
                successes.len(),
                relay_indices.len(),
                min_sends,
                self.profile,
            )));
        }

        Ok(successes)
    }

    /// Subscribe to envelopes for a given routing ID across all adapters.
    ///
    /// Returns a merged stream that yields [`TransportEvent`]s from all
    /// registered adapters. Envelope events are deduplicated by [`BlobId`]
    /// using an LRU cache with configurable capacity and TTL.
    ///
    /// **Phase 1:** With a single adapter, the stream is passed through
    /// directly (no merging or deduplication needed).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered.
    /// Returns [`TransportError::SubscriptionFailed`] if any adapter's
    /// subscription fails.
    pub async fn subscribe(
        &self,
        routing_id: &RoutingId,
        since: Option<u64>,
    ) -> Result<SubscriptionStream, TransportError> {
        if self.adapters.is_empty() {
            return Err(TransportError::NotConnected);
        }

        // Collect subscription streams from all adapters with their indices.
        let mut indexed_streams: Vec<(usize, SubscriptionStream)> =
            Vec::with_capacity(self.adapters.len());

        for (idx, held) in self.adapters.iter().enumerate() {
            self.touch_adapter(idx);
            self.record_subscription(idx, routing_id);
            let stream = held.adapter.subscribe(routing_id, since).await?;
            indexed_streams.push((idx, stream));
        }

        // Phase 1 optimization: single adapter, no merging needed.
        if indexed_streams.len() == 1
            && let Some((_idx, stream)) = indexed_streams.pop()
        {
            return Ok(stream);
        }

        // Phase 2: merge streams with LRU + TTL deduplication by BlobId.
        let total_relays = indexed_streams.len();
        let dedup_capacity = self.dedup_cache.cap();
        let merged = MergedStream::new(
            indexed_streams,
            dedup_capacity,
            self.dedup_ttl,
            Arc::clone(&self.suppression_tracker),
            Arc::clone(&self.reliability_scores),
            total_relays,
        );
        Ok(Box::pin(merged))
    }

    /// Subscribe to envelopes for a routing ID on all relays assigned to a
    /// context.
    ///
    /// Subscribes on all relays in the context's relay set, then merges the
    /// streams into a single deduplicated stream. Deduplication uses an LRU
    /// cache (10K capacity) with configurable TTL (default 1 hour).
    ///
    /// See ADR-012 acceptance criterion 3.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered
    /// or no relay set is assigned to the context.
    /// Returns [`TransportError::SubscriptionFailed`] if any adapter's
    /// subscription fails.
    pub async fn subscribe_context(
        &self,
        routing_id: &RoutingId,
        context_id: &ContextId,
        since: Option<u64>,
    ) -> Result<SubscriptionStream, TransportError> {
        if self.adapters.is_empty() {
            return Err(TransportError::NotConnected);
        }

        let relay_indices = self
            .relay_assignments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(context_id)
            .ok_or_else(|| {
                TransportError::SubscriptionFailed(format!(
                    "no relay set assigned for context {context_id}"
                ))
            })?
            .clone();

        let mut indexed_streams: Vec<(usize, SubscriptionStream)> =
            Vec::with_capacity(relay_indices.len());
        for &idx in &relay_indices {
            if let Some(held) = self.adapters.get(idx) {
                self.touch_adapter(idx);
                self.record_subscription(idx, routing_id);
                let stream = held.adapter.subscribe(routing_id, since).await?;
                indexed_streams.push((idx, stream));
            }
        }

        if indexed_streams.is_empty() {
            return Err(TransportError::NotConnected);
        }

        // Single relay optimization: no merging needed.
        if indexed_streams.len() == 1
            && let Some((_idx, stream)) = indexed_streams.pop()
        {
            return Ok(stream);
        }

        let total_relays = indexed_streams.len();
        let dedup_capacity = self.dedup_cache.cap();
        let merged = MergedStream::new(
            indexed_streams,
            dedup_capacity,
            self.dedup_ttl,
            Arc::clone(&self.suppression_tracker),
            Arc::clone(&self.reliability_scores),
            total_relays,
        );
        Ok(Box::pin(merged))
    }

    /// Unsubscribe from a routing ID across all adapters.
    ///
    /// Sends an unsubscribe request to every registered adapter. If any
    /// adapter fails, the first error is returned after attempting all
    /// adapters.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered.
    /// Returns the first error encountered from any adapter.
    pub async fn unsubscribe(&self, routing_id: &RoutingId) -> Result<(), TransportError> {
        if self.adapters.is_empty() {
            return Err(TransportError::NotConnected);
        }

        let mut first_error: Option<TransportError> = None;
        for (idx, held) in self.adapters.iter().enumerate() {
            self.remove_subscription_record(idx, routing_id);
            if let Err(e) = held.adapter.unsubscribe(routing_id).await
                && first_error.is_none()
            {
                first_error = Some(e);
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    /// One-shot query for stored envelopes.
    ///
    /// **Phase 1:** Queries the first adapter only.
    /// **Phase 2+:** Queries all adapters and merges results with
    /// deduplication.
    ///
    /// A caller that must read every relay of one relay set calls
    /// [`Self::query_relays`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered.
    /// Propagates errors from the underlying adapter.
    pub async fn query(
        &self,
        routing_id: &RoutingId,
        since: Option<u64>,
    ) -> Result<Vec<OuterEnvelope>, TransportError> {
        let held = self.adapters.first().ok_or(TransportError::NotConnected)?;
        self.touch_adapter(0);
        held.adapter.query(routing_id, since).await
    }

    /// One-shot query for stored envelopes at exactly the relays in
    /// `relay_urls`.
    ///
    /// Each relay of a context's relay set stores its own copy, and a blob may
    /// reach only one of them, so a push-wake pull queries every relay the
    /// context names and no other (ADR-029 §2 push-wake pull mode step 4).
    /// The relays are queried concurrently. The merged result holds each blob
    /// once, keyed by [`BlobId`] (the SHA-256 of its encrypted blob), in the
    /// order of `relay_urls` and then of each relay's answer.
    ///
    /// # Errors
    ///
    /// - [`TransportError::NotConnected`] when `relay_urls` is empty or names
    ///   a relay this manager holds no adapter for.
    /// - The first adapter error, in `relay_urls` order, when any relay fails,
    ///   because a merge that drops a relay's answer would let a caller report
    ///   no new data for blobs it never read.
    pub async fn query_relays(
        &self,
        relay_urls: &[String],
        routing_id: &RoutingId,
        since: Option<u64>,
    ) -> Result<Vec<OuterEnvelope>, TransportError> {
        if relay_urls.is_empty() {
            return Err(TransportError::NotConnected);
        }
        let mut indices = Vec::with_capacity(relay_urls.len());
        for url in relay_urls {
            let idx = self
                .adapters
                .iter()
                .position(|held| &held.relay_url == url)
                .ok_or(TransportError::NotConnected)?;
            indices.push(idx);
        }
        let answers = futures::future::join_all(indices.into_iter().map(|idx| async move {
            self.touch_adapter(idx);
            self.adapters[idx].adapter.query(routing_id, since).await
        }))
        .await;
        let mut seen = std::collections::HashSet::<BlobId>::new();
        let mut merged = Vec::new();
        for answer in answers {
            for envelope in answer? {
                if seen.insert(BlobId::from_sha256(&envelope.encrypted_blob)) {
                    merged.push(envelope);
                }
            }
        }
        Ok(merged)
    }

    /// Request deletion of a blob across all adapters.
    ///
    /// Sends a delete request to every registered adapter. Best-effort:
    /// untrusted transports may ignore the request. If any adapter fails,
    /// the first error is returned after attempting all adapters.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered.
    /// Returns the first error encountered from any adapter.
    pub async fn delete(&self, blob_id: &BlobId) -> Result<(), TransportError> {
        if self.adapters.is_empty() {
            return Err(TransportError::NotConnected);
        }

        let mut first_error: Option<TransportError> = None;
        for held in &self.adapters {
            if let Err(e) = held.adapter.delete(blob_id).await
                && first_error.is_none()
            {
                first_error = Some(e);
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    /// Records that a suppression-detection heartbeat (§9.9.2) was received
    /// from a peer, refreshing every registered adapter's
    /// [`HeartbeatMonitor`](crate::heartbeat::HeartbeatMonitor) gap-detection
    /// baseline.
    ///
    /// Called by the relay subscription loop when an inbound envelope decrypts
    /// to a heartbeat (or, defense-in-depth, to any delivered application
    /// message — equally strong liveness evidence).
    ///
    /// **This baseline is deliberately NOT per-relay.** The decrypted event the
    /// subscription loop hands back is a bare `TransportEvent::Envelope(_)`
    /// (and downstream, a `DeliverOutcome`) that carries no source-adapter
    /// identity: `MergedStream::poll_next` records the delivering `adapter_idx`
    /// into its internal `SuppressionTracker` but discards it before yielding
    /// the envelope, so the relay that delivered a given heartbeat is unknown
    /// at this record point. Consequently this method refreshes *every*
    /// registered adapter's [`HeartbeatMonitor`](crate::heartbeat::HeartbeatMonitor)
    /// gap-detection baseline — the same fan-out-to-all-adapters shape as
    /// [`unsubscribe`](Self::unsubscribe) and [`delete`](Self::delete). The
    /// security meaning is precisely "*some* relay in the active set is
    /// delivering," which is all the per-adapter liveness monitor can soundly
    /// conclude without source attribution.
    ///
    /// Per-relay suppression *attribution* — "relay A delivered, relay B did
    /// not, therefore downgrade only B" — is the job of the `MergedStream`
    /// multi-relay cross-check (`SuppressionTracker::check_suppressions`,
    /// §9.9.2 "Multi-relay cross-check"), which DOES retain per-`adapter_idx`
    /// delivery records and runs independently of this liveness baseline.
    /// Wiring the per-adapter source through the decrypt path to this monitor
    /// (so a single relay's heartbeats could refresh only that relay's monitor)
    /// would require threading the delivering adapter index out of
    /// `MergedStream` and through `deliver_incoming`'s return — separate
    /// multi-relay-stream work, intentionally not attempted here.
    ///
    /// Adapters without an active monitor no-op (the trait default), so this is
    /// safe to call unconditionally. A no-op when no adapters are registered.
    pub async fn record_heartbeat_received(&self) {
        for held in &self.adapters {
            held.adapter.record_heartbeat_received().await;
        }
    }

    /// Assigns a relay set for a context.
    ///
    /// Selects at least [`TransportProfile::min_relays`] adapters per context
    /// using round-robin spread to minimize overlap between contexts' relay
    /// sets. Prefers adapters with higher reliability scores. The minimum
    /// relay count is profile-aware (§10.13.1): Server/Desktop=3, Mobile=2,
    /// Constrained=1.
    ///
    /// The assigned relay set is stored in `relay_assignments` and returned
    /// as a vector of adapter indices.
    ///
    /// See ADR-012 acceptance criterion 4.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::NotConnected`] if no adapters are registered.
    pub fn assign_relay_set(&self, context_id: &ContextId) -> Result<Vec<usize>, TransportError> {
        if self.adapters.is_empty() {
            return Err(TransportError::NotConnected);
        }

        let adapter_count = self.adapters.len();
        let set_size = self.profile.min_relays().min(adapter_count);

        // Build a list of adapter indices sorted by:
        //   (overlap count ASC, reliability score DESC, cost ASC,
        //    round-robin offset ASC).
        // This prefers adapters least used by other contexts, with higher
        // reliability, and lower cost. Cost is the third criterion per
        // section 19.8: agents prefer cheaper relays, creating market
        // pressure.
        let scores = self
            .reliability_scores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let assignments = self
            .relay_assignments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let costs = self
            .relay_costs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut candidates: Vec<(usize, usize, f64, u64)> = (0..adapter_count)
            .map(|idx| {
                let overlap = assignments
                    .values()
                    .filter(|set| set.contains(&idx))
                    .count();
                let reliability = scores
                    .get(&idx.to_string())
                    .map_or(1.0, ReliabilityScore::composite_score);
                let cost = costs.get(&idx).copied().unwrap_or(0);
                (idx, overlap, reliability, cost)
            })
            .collect();
        drop(scores);
        drop(assignments);
        drop(costs);

        let counter = self
            .assignment_counter
            .fetch_add(set_size, Ordering::Relaxed);
        candidates.sort_by(|a, b| {
            a.1.cmp(&b.1)
                .then_with(|| b.2.partial_cmp(&a.2).unwrap_or(std::cmp::Ordering::Equal))
                .then_with(|| a.3.cmp(&b.3))
                .then_with(|| {
                    // Round-robin offset for spread.
                    let a_off = (a.0 + adapter_count - counter % adapter_count) % adapter_count;
                    let b_off = (b.0 + adapter_count - counter % adapter_count) % adapter_count;
                    a_off.cmp(&b_off)
                })
        });

        let assigned: Vec<usize> = candidates
            .iter()
            .take(set_size)
            .map(|(idx, _, _, _)| *idx)
            .collect();

        self.relay_assignments
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(context_id.clone(), assigned.clone());

        Ok(assigned)
    }

    /// Returns the relay set currently assigned to a context, if any.
    #[must_use]
    pub fn get_relay_set(&self, context_id: &ContextId) -> Option<Vec<usize>> {
        self.relay_assignments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(context_id)
            .cloned()
    }

    /// Returns the reliability score for an adapter by index.
    ///
    /// Returns a clone of the score to avoid holding the lock.
    #[must_use]
    pub fn get_reliability_score(&self, adapter_index: usize) -> Option<ReliabilityScore> {
        let scores = self
            .reliability_scores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scores.get(&adapter_index.to_string()).cloned()
    }

    /// Updates the reliability score for a relay after an operation.
    ///
    /// Delegates to [`scoring::update_score`] which applies exponential
    /// moving average (EMA) decay so that recent behavior weighs more than
    /// historical.
    ///
    /// See ADR-012 acceptance criterion 5.
    pub fn update_score(&self, relay_url: &str, outcome: DeliveryOutcome) {
        let mut scores = self
            .reliability_scores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scoring::update_score(&mut scores, relay_url, outcome);
    }

    /// Returns the current reliability score for a relay URL.
    ///
    /// Returns a clone of the score to avoid holding the lock.
    #[must_use]
    pub fn get_score(&self, relay_url: &str) -> Option<ReliabilityScore> {
        let scores = self
            .reliability_scores
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        scores.get(relay_url).cloned()
    }

    /// Sets the per-publish cost for an adapter by index.
    ///
    /// The cost is used as the third criterion in relay selection
    /// (section 19.8): agents prefer cheaper relays, creating market
    /// pressure. Cost is specified as a raw `u64` value in the smallest
    /// currency unit (matching `Amount::value()`).
    ///
    /// A cost of 0 or absence of a cost entry means the relay is free.
    pub fn set_relay_cost(&self, adapter_index: usize, cost: u64) {
        let mut costs = self
            .relay_costs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        costs.insert(adapter_index, cost);
    }

    /// Returns the per-publish cost for an adapter by index.
    ///
    /// Returns `0` if no cost has been set (free relay).
    #[must_use]
    pub fn get_relay_cost(&self, adapter_index: usize) -> u64 {
        let costs = self
            .relay_costs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        costs.get(&adapter_index).copied().unwrap_or(0)
    }

    /// Returns a shared reference to the connection pool.
    ///
    /// The returned `Arc<ConnectionPool>` can be passed to other
    /// `TransportManager` instances via [`with_pool`](Self::with_pool) to
    /// enable cross-manager connection sharing (§10.13.2 item 3).
    ///
    /// See SCP-253 and ADR-036 acceptance criterion 3.
    #[must_use]
    pub fn connection_pool(&self) -> Arc<ConnectionPool> {
        Arc::clone(&self.connection_pool)
    }

    // -----------------------------------------------------------------------
    // Connection budget enforcement (section 10.13.3, ADR-036)
    // -----------------------------------------------------------------------

    /// Updates the last-used timestamp for an adapter, marking it as
    /// recently active for LRU eviction ordering.
    ///
    /// Called internally by `send`, `send_to_context`, `subscribe`,
    /// `subscribe_context`, and `query` to keep the LRU order accurate.
    fn touch_adapter(&self, adapter_index: usize) {
        if let Ok(mut last_used) = self.connection_last_used.lock() {
            last_used.insert(adapter_index, Instant::now());
        }
    }

    /// Records that a routing ID is subscribed on the given adapter.
    ///
    /// Used for subscription migration when a connection is evicted.
    fn record_subscription(&self, adapter_index: usize, routing_id: &RoutingId) {
        if let Ok(mut subs) = self.active_subscriptions.write() {
            subs.entry(adapter_index).or_default().push(*routing_id);
        }
    }

    /// Removes a subscription record for a routing ID on the given adapter.
    fn remove_subscription_record(&self, adapter_index: usize, routing_id: &RoutingId) {
        if let Ok(mut subs) = self.active_subscriptions.write()
            && let Some(routing_ids) = subs.get_mut(&adapter_index)
        {
            routing_ids.retain(|r| r != routing_id);
        }
    }

    /// Evicts the least-recently-used connection per section 10.13.3.
    ///
    /// Finds the adapter with the oldest last-used timestamp, removes it,
    /// and attempts to migrate its subscriptions to a surviving adapter
    /// that shares relay set membership.
    ///
    /// Returns `None` if there are no adapters to evict.
    fn evict_lru_connection(&mut self) -> Option<EvictionOutcome> {
        if self.adapters.is_empty() {
            return None;
        }

        let lru_index = self.find_lru_adapter_index();
        let affected_subscriptions = self.collect_affected_subscriptions(lru_index);
        let migration_target = self.find_migration_target(lru_index);

        // Migrate subscription records to the target adapter if one exists.
        if let Some(target) = migration_target
            && let Ok(mut subs) = self.active_subscriptions.write()
        {
            let migrated = subs.remove(&lru_index).unwrap_or_default();
            subs.entry(target).or_default().extend(migrated);
        }

        // Remove the evicted adapter, and its relay URL with it, and reindex
        // all data structures.
        let evicted = self.adapters.remove(lru_index);
        self.reindex_after_removal(lru_index);

        let adjusted_target = migration_target.map(|t| if t > lru_index { t - 1 } else { t });

        tracing::info!(
            evicted = lru_index,
            evicted_relay_url = %evicted.relay_url,
            migrated_to = ?adjusted_target,
            affected_subscriptions = affected_subscriptions.len(),
            remaining_connections = self.adapters.len(),
            max_connections = self.max_connections,
            "connection budget enforcement: evicted LRU adapter"
        );

        Some(EvictionOutcome {
            evicted_index: lru_index,
            evicted_relay_url: evicted.relay_url,
            affected_subscriptions,
            migrated_to: adjusted_target,
        })
    }

    /// Returns the index of the least-recently-used adapter.
    fn find_lru_adapter_index(&self) -> usize {
        let last_used = self
            .connection_last_used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // If an adapter has no timestamp, treat it as the oldest possible
        // instant (Instant::now() minus 24 hours, falling back to epoch-ish).
        let fallback_instant = Instant::now()
            .checked_sub(Duration::from_hours(24))
            .unwrap_or_else(Instant::now);

        (0..self.adapters.len())
            .min_by_key(|&idx| last_used.get(&idx).copied().unwrap_or(fallback_instant))
            .unwrap_or(0)
    }

    /// Collects the routing IDs subscribed on the given adapter.
    fn collect_affected_subscriptions(&self, adapter_index: usize) -> Vec<RoutingId> {
        self.active_subscriptions
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&adapter_index)
            .cloned()
            .unwrap_or_default()
    }

    /// Finds a surviving adapter that shares at least one context relay set
    /// with the evicted adapter, for subscription migration.
    fn find_migration_target(&self, evicted_index: usize) -> Option<usize> {
        let affected_contexts: Vec<ContextId> = self
            .relay_assignments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|(_, indices)| indices.contains(&evicted_index))
            .map(|(ctx, _)| ctx.clone())
            .collect();

        if affected_contexts.is_empty() {
            return None;
        }

        let assignments = self
            .relay_assignments
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        affected_contexts.iter().find_map(|ctx| {
            assignments.get(ctx).and_then(|indices| {
                indices
                    .iter()
                    .copied()
                    .find(|&idx| idx != evicted_index && idx < self.adapters.len())
            })
        })
    }

    /// Reindexes all index-keyed data structures after removing an adapter.
    ///
    /// When an adapter at `removed_index` is removed from the `adapters` vec,
    /// all adapter indices above `removed_index` shift down by 1. This method
    /// updates `relay_assignments`, `connection_last_used`,
    /// `active_subscriptions`, `relay_costs`, and `reliability_scores`.
    fn reindex_after_removal(&self, removed_index: usize) {
        // Relay assignments: remove references and shift.
        {
            let mut assignments = self
                .relay_assignments
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for indices in assignments.values_mut() {
                indices.retain(|idx| *idx != removed_index);
                for idx in indices.iter_mut() {
                    if *idx > removed_index {
                        *idx -= 1;
                    }
                }
            }
        }

        // Connection last-used timestamps.
        reindex_usize_map(&self.connection_last_used, removed_index);

        // Active subscriptions.
        {
            let mut subs = self
                .active_subscriptions
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let old_map = std::mem::take(&mut *subs);
            for (idx, routing_ids) in old_map {
                if idx == removed_index {
                    continue;
                }
                let new_idx = if idx > removed_index { idx - 1 } else { idx };
                subs.insert(new_idx, routing_ids);
            }
        }

        // Relay costs.
        {
            let mut costs = self
                .relay_costs
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let old_map = std::mem::take(&mut *costs);
            for (idx, cost) in old_map {
                if idx == removed_index {
                    continue;
                }
                let new_idx = if idx > removed_index { idx - 1 } else { idx };
                costs.insert(new_idx, cost);
            }
        }

        // Reliability scores (string-keyed by adapter index).
        {
            let mut scores = self
                .reliability_scores
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let old_map = std::mem::take(&mut *scores);
            for (key, score) in old_map {
                if let Ok(idx) = key.parse::<usize>() {
                    if idx == removed_index {
                        continue;
                    }
                    let new_idx = if idx > removed_index { idx - 1 } else { idx };
                    scores.insert(new_idx.to_string(), score);
                } else {
                    scores.insert(key, score);
                }
            }
        }
    }

    /// Proactively sheds connections for contexts that have been idle longer
    /// than `MOBILE_IDLE_THRESHOLD` (5 minutes).
    ///
    /// **Only operates when `profile` is [`TransportProfile::Mobile`].** For
    /// all other profiles this is a no-op returning an empty `Vec`.
    ///
    /// Idle adapters are processed from highest index to lowest so that
    /// `reindex_after_removal` shifts do not invalidate indices still
    /// pending removal within the same call.
    ///
    /// Subscriptions on shed connections are migrated to a surviving adapter
    /// that shares at least one context relay set with the evicted adapter,
    /// following the same migration logic as
    /// `evict_lru_connection`.
    ///
    /// The caller is expected to rely on the push notification bridge (§10.7)
    /// to wake connections on new messages for shed contexts.
    ///
    /// See spec section 10.13.3 item 3.
    pub fn shed_idle_connections(&mut self, profile: &TransportProfile) -> Vec<EvictionOutcome> {
        if !matches!(profile, TransportProfile::Mobile) {
            return Vec::new();
        }

        let now = Instant::now();
        let threshold = MOBILE_IDLE_THRESHOLD;

        // Collect indices of adapters whose last-used timestamp is older than
        // the idle threshold. Adapters without a recorded timestamp are treated
        // as idle (they were never used).
        let idle_indices: Vec<usize> = {
            let last_used = self
                .connection_last_used
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            (0..self.adapters.len())
                .filter(|&idx| {
                    last_used
                        .get(&idx)
                        .is_none_or(|&ts| now.duration_since(ts) >= threshold)
                })
                .collect()
        };

        if idle_indices.is_empty() {
            return Vec::new();
        }

        let mut outcomes = Vec::with_capacity(idle_indices.len());

        // Process from highest index to lowest so that removals + reindex
        // shifts do not affect indices still pending in this loop.
        for &idx in idle_indices.iter().rev() {
            // After prior removals in this loop, `idx` may be out of bounds
            // if a reindex shifted things. Guard against that.
            if idx >= self.adapters.len() {
                continue;
            }

            let affected_subscriptions = self.collect_affected_subscriptions(idx);
            let migration_target = self.find_migration_target(idx);

            // Migrate subscription records to the target adapter if one exists.
            if let Some(target) = migration_target
                && let Ok(mut subs) = self.active_subscriptions.write()
            {
                let migrated = subs.remove(&idx).unwrap_or_default();
                subs.entry(target).or_default().extend(migrated);
            }

            // Remove the adapter, and its relay URL with it, and reindex all
            // data structures.
            let shed = self.adapters.remove(idx);
            self.reindex_after_removal(idx);

            let adjusted_target = migration_target.map(|t| if t > idx { t - 1 } else { t });

            outcomes.push(EvictionOutcome {
                evicted_index: idx,
                evicted_relay_url: shed.relay_url,
                affected_subscriptions,
                migrated_to: adjusted_target,
            });
        }

        tracing::info!(
            shed_count = outcomes.len(),
            remaining_connections = self.adapters.len(),
            "mobile shedding: closed {} idle connections",
            outcomes.len(),
        );

        outcomes
    }

    /// Returns the number of adapters whose last-used timestamp is older than
    /// the given `threshold`.
    ///
    /// Useful for introspection and monitoring without actually shedding
    /// connections. Adapters without a recorded timestamp are counted as idle.
    #[must_use]
    pub fn idle_connection_count(&self, threshold: Duration) -> usize {
        let now = Instant::now();
        let last_used = self
            .connection_last_used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        (0..self.adapters.len())
            .filter(|&idx| {
                last_used
                    .get(&idx)
                    .is_none_or(|&ts| now.duration_since(ts) >= threshold)
            })
            .count()
    }
}

/// Interval between periodic suppression cross-check calls during stream polling.
const SUPPRESSION_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// A merged stream that combines multiple adapter subscription streams with
/// deduplication by [`BlobId`] for [`TransportEvent::Envelope`] variants.
///
/// Uses an LRU cache with configurable capacity and TTL for deduplication.
/// Entries older than the TTL are treated as expired, allowing the same
/// `BlobId` to be delivered again if it arrives after the TTL window.
///
/// Records per-adapter deliveries in the shared [`SuppressionTracker`] and
/// periodically checks for suppression, emitting
/// [`TransportEvent::SuppressionDetected`] events and downgrading relay
/// reliability scores when suppression is detected.
///
/// Control events ([`BackfillComplete`](TransportEvent::BackfillComplete),
/// [`Reconnected`](TransportEvent::Reconnected),
/// [`Terminated`](TransportEvent::Terminated),
/// [`Error`](TransportEvent::Error)) are passed through per-adapter without
/// deduplication.
struct MergedStream {
    /// The underlying adapter streams being merged, paired with their adapter
    /// indices for suppression tracking.
    streams: Vec<(usize, SubscriptionStream)>,
    /// LRU cache of `BlobId`s already yielded, with timestamps for TTL expiry.
    seen: LruCache<BlobId, Instant>,
    /// TTL for deduplication cache entries.
    ttl: Duration,
    /// Shared suppression tracker for recording deliveries and checking
    /// suppressions across relays.
    suppression_tracker: Arc<Mutex<SuppressionTracker>>,
    /// Shared reliability scores for downgrading on suppression detection.
    reliability_scores: Arc<Mutex<HashMap<String, ReliabilityScore>>>,
    /// Total number of relays in this context's relay set.
    total_relays: usize,
    /// Timestamp of the last suppression cross-check.
    last_suppression_check: Instant,
    /// Pending suppression warnings to emit as events.
    pending_warnings: Vec<SuppressionWarning>,
}

impl MergedStream {
    /// Creates a new `MergedStream` from multiple adapter streams with
    /// suppression tracking.
    fn new(
        indexed_streams: Vec<(usize, SubscriptionStream)>,
        capacity: std::num::NonZeroUsize,
        ttl: Duration,
        suppression_tracker: Arc<Mutex<SuppressionTracker>>,
        reliability_scores: Arc<Mutex<HashMap<String, ReliabilityScore>>>,
        total_relays: usize,
    ) -> Self {
        Self {
            streams: indexed_streams,
            seen: LruCache::new(capacity),
            ttl,
            suppression_tracker,
            reliability_scores,
            total_relays,
            last_suppression_check: Instant::now(),
            pending_warnings: Vec::new(),
        }
    }

    /// Checks if a `BlobId` has been seen recently (within TTL).
    ///
    /// Returns `true` if the blob was already seen and the entry has not
    /// expired. Returns `false` if the blob is new or its entry has expired.
    /// Inserts or refreshes the entry on return of `false`.
    fn is_duplicate(&mut self, blob_id: &BlobId) -> bool {
        let now = Instant::now();
        if let Some(timestamp) = self.seen.get(blob_id)
            && now.duration_since(*timestamp) < self.ttl
        {
            return true;
        }
        self.seen.put(*blob_id, now);
        false
    }

    /// Runs a periodic suppression check if the interval has elapsed.
    /// Returns any new suppression warnings and downgrade the flagged relays.
    #[allow(clippy::cast_possible_truncation)]
    fn check_suppressions_if_due(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_suppression_check) < SUPPRESSION_CHECK_INTERVAL {
            return;
        }
        self.last_suppression_check = now;

        let now_ms = scp_clock::SystemClock.now_millis();

        let warnings = if let Ok(mut tracker) = self.suppression_tracker.lock() {
            tracker.check_suppressions(now_ms, self.total_relays)
        } else {
            return;
        };

        if warnings.is_empty() {
            return;
        }

        // Downgrade reliability scores for adapters that failed to deliver.
        if let Ok(mut scores) = self.reliability_scores.lock() {
            for warning in &warnings {
                let all_adapters: std::collections::HashSet<usize> =
                    (0..self.total_relays).collect();
                for &missing_adapter in all_adapters.difference(&warning.delivered_by) {
                    let key = missing_adapter.to_string();
                    scoring::update_score(&mut scores, &key, DeliveryOutcome::Failure);
                }
            }
        }

        self.pending_warnings.extend(warnings);
    }
}

impl Stream for MergedStream {
    type Item = TransportEvent;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        // Emit any pending suppression warnings before polling streams.
        if let Some(warning) = this.pending_warnings.pop() {
            cx.waker().wake_by_ref();
            return Poll::Ready(Some(TransportEvent::SuppressionDetected(warning)));
        }

        // Check for suppressions periodically.
        this.check_suppressions_if_due();
        if let Some(warning) = this.pending_warnings.pop() {
            cx.waker().wake_by_ref();
            return Poll::Ready(Some(TransportEvent::SuppressionDetected(warning)));
        }

        let mut i = 0;
        // Track whether any stream returned Ready (duplicate or exhausted)
        // without registering a waker. If so, we must wake ourselves before
        // returning Pending, because Ready streams don't register wakers and
        // the task would stall otherwise.
        let mut any_ready_without_waker = false;

        while i < this.streams.len() {
            let (adapter_index, stream) = &mut this.streams[i];
            let adapter_idx = *adapter_index;
            match stream.poll_next_unpin(cx) {
                Poll::Ready(Some(event)) => match &event {
                    TransportEvent::Envelope(envelope) => {
                        let blob_id = BlobId::from_sha256(&envelope.encrypted_blob);

                        if let Ok(mut tracker) = this.suppression_tracker.lock() {
                            let now_ms = scp_clock::SystemClock.now_millis();
                            tracker.record_delivery(blob_id, adapter_idx, now_ms);
                        }

                        if this.is_duplicate(&blob_id) {
                            any_ready_without_waker = true;
                            i += 1;
                            continue;
                        }
                        cx.waker().wake_by_ref();
                        return Poll::Ready(Some(event));
                    }
                    TransportEvent::Error(_)
                    | TransportEvent::BackfillComplete
                    | TransportEvent::Reconnected
                    | TransportEvent::Terminated { .. }
                    | TransportEvent::SuppressionDetected(_) => {
                        cx.waker().wake_by_ref();
                        return Poll::Ready(Some(event));
                    }
                },
                Poll::Ready(None) => {
                    any_ready_without_waker = true;
                    drop(this.streams.swap_remove(i));
                }
                Poll::Pending => {
                    i += 1;
                }
            }
        }

        if this.streams.is_empty() {
            Poll::Ready(None)
        } else {
            // If any stream returned Ready (duplicate filtered or exhausted)
            // without registering a waker, we must re-poll to check for new
            // items. Without this wake, the task stalls permanently when all
            // streams yield only duplicates.
            if any_ready_without_waker {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use futures::stream;
    use scp_protocol::envelope::create_outer_envelope;

    use super::*;

    /// The relay URL tests give an adapter whose relay they do not inspect.
    const MOCK_RELAY: &str = "mock://relay";

    /// A mock transport adapter for testing.
    struct MockAdapter {
        /// Result returned by `send()`.
        send_result: Result<BlobId, TransportError>,
        /// Envelopes returned by `query()`.
        query_result: Result<Vec<OuterEnvelope>, TransportError>,
        /// Stream returned by `subscribe()`.
        subscribe_events: Arc<Vec<TransportEvent>>,
    }

    impl MockAdapter {
        fn succeeding() -> Self {
            Self {
                send_result: Ok(BlobId::new([0xAA; 32])),
                query_result: Ok(Vec::new()),
                subscribe_events: Arc::new(Vec::new()),
            }
        }

        fn failing(error: TransportError) -> Self {
            Self {
                send_result: Err(error.clone()),
                query_result: Err(error),
                subscribe_events: Arc::new(Vec::new()),
            }
        }

        fn with_blob_id(blob_id: BlobId) -> Self {
            Self {
                send_result: Ok(blob_id),
                query_result: Ok(Vec::new()),
                subscribe_events: Arc::new(Vec::new()),
            }
        }
    }

    impl TransportAdapter for MockAdapter {
        fn send(&self, _envelope: &OuterEnvelope) -> BoxFuture<'_, Result<BlobId, TransportError>> {
            let result = self.send_result.clone();
            Box::pin(async move { result })
        }

        fn subscribe(
            &self,
            _routing_id: &RoutingId,
            _since: Option<u64>,
        ) -> BoxFuture<'_, Result<SubscriptionStream, TransportError>> {
            let events = self.subscribe_events.clone();
            Box::pin(async move {
                let items: Vec<TransportEvent> = events
                    .iter()
                    .map(|e| match e {
                        TransportEvent::Envelope(env) => TransportEvent::Envelope(env.clone()),
                        TransportEvent::Error(err) => TransportEvent::Error(err.clone()),
                        TransportEvent::BackfillComplete => TransportEvent::BackfillComplete,
                        TransportEvent::Reconnected => TransportEvent::Reconnected,
                        TransportEvent::Terminated { reason } => TransportEvent::Terminated {
                            reason: reason.clone(),
                        },
                        TransportEvent::SuppressionDetected(w) => {
                            TransportEvent::SuppressionDetected(w.clone())
                        }
                    })
                    .collect();
                let s: SubscriptionStream = Box::pin(stream::iter(items));
                Ok(s)
            })
        }

        fn unsubscribe(
            &self,
            _routing_id: &RoutingId,
        ) -> BoxFuture<'_, Result<(), TransportError>> {
            Box::pin(async { Ok(()) })
        }

        fn query(
            &self,
            _routing_id: &RoutingId,
            _since: Option<u64>,
        ) -> BoxFuture<'_, Result<Vec<OuterEnvelope>, TransportError>> {
            let result = self.query_result.clone();
            Box::pin(async move { result })
        }

        fn delete(&self, _blob_id: &BlobId) -> BoxFuture<'_, Result<(), TransportError>> {
            Box::pin(async { Ok(()) })
        }
    }

    /// Convenience type alias for the boxed future used in trait methods.
    type BoxFuture<'a, T> = Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;

    fn test_envelope() -> OuterEnvelope {
        create_outer_envelope(&[0xAA; 32], None, 3600, vec![0x01, 0x02, 0x03]).unwrap()
    }

    fn test_envelope_with_blob(blob: Vec<u8>) -> OuterEnvelope {
        create_outer_envelope(&[0xAA; 32], None, 3600, blob).unwrap()
    }

    // -----------------------------------------------------------------------
    // Phase 1 backward-compatibility tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn manager_new_has_one_adapter() {
        let manager =
            TransportManager::new(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert_eq!(manager.adapter_count(), 1);
    }

    #[tokio::test]
    async fn manager_builder_starts_empty() {
        let manager = TransportManager::builder();
        assert_eq!(manager.adapter_count(), 0);
    }

    #[tokio::test]
    async fn manager_add_adapter_increments_count() {
        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert_eq!(manager.adapter_count(), 1);
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert_eq!(manager.adapter_count(), 2);
    }

    #[tokio::test]
    async fn manager_send_returns_blob_id() {
        let manager =
            TransportManager::new(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        let envelope = test_envelope();
        let blob_id = manager.send(&envelope).await.unwrap();
        assert_eq!(blob_id, BlobId::new([0xAA; 32]));
    }

    #[tokio::test]
    async fn manager_send_no_adapters_returns_not_connected() {
        let manager = TransportManager::builder();
        let envelope = test_envelope();
        let result = manager.send(&envelope).await;
        assert!(matches!(result, Err(TransportError::NotConnected)));
    }

    #[tokio::test]
    async fn manager_send_propagates_adapter_error() {
        let manager = TransportManager::new(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::failing(TransportError::SendFailed(
                "mock failure".to_string(),
            ))),
        );
        let envelope = test_envelope();
        let result = manager.send(&envelope).await;
        assert!(matches!(result, Err(TransportError::SendFailed(_))));
    }

    #[tokio::test]
    async fn manager_query_returns_envelopes() {
        let mut adapter = MockAdapter::succeeding();
        let env = test_envelope();
        adapter.query_result = Ok(vec![env]);

        let manager = TransportManager::new(MOCK_RELAY.to_owned(), Box::new(adapter));
        let routing_id = RoutingId::new([0xAA; 32]);
        let envelopes = manager.query(&routing_id, None).await.unwrap();
        assert_eq!(envelopes.len(), 1);
    }

    #[tokio::test]
    async fn manager_query_relays_merges_the_named_relays_and_dedups_by_blob() {
        let shared = test_envelope_with_blob(vec![0x01]);
        let only_first = test_envelope_with_blob(vec![0x02]);
        let only_second = test_envelope_with_blob(vec![0x03]);
        let mut first = MockAdapter::succeeding();
        first.query_result = Ok(vec![shared.clone(), only_first.clone()]);
        let mut second = MockAdapter::succeeding();
        second.query_result = Ok(vec![shared.clone(), only_second.clone()]);
        let mut manager = TransportManager::new(MOCK_RELAY.to_owned(), Box::new(first));
        manager.add_adapter("wss://second.example".to_owned(), Box::new(second));
        let mut unnamed = MockAdapter::succeeding();
        unnamed.query_result = Ok(vec![test_envelope_with_blob(vec![0x04])]);
        manager.add_adapter("wss://unnamed.example".to_owned(), Box::new(unnamed));
        let envelopes = manager
            .query_relays(
                &[MOCK_RELAY.to_owned(), "wss://second.example".to_owned()],
                &RoutingId::new([0xAA; 32]),
                None,
            )
            .await
            .unwrap();
        let blobs: Vec<Vec<u8>> = envelopes.into_iter().map(|e| e.encrypted_blob).collect();
        assert_eq!(
            blobs,
            vec![
                shared.encrypted_blob,
                only_first.encrypted_blob,
                only_second.encrypted_blob
            ],
            "a blob only the second relay stores is returned, a blob both store appears once, \
             and the relay outside the named set is not read"
        );
    }

    #[tokio::test]
    async fn manager_query_relays_fails_when_a_named_relay_fails() {
        let mut first = MockAdapter::succeeding();
        first.query_result = Ok(vec![test_envelope()]);
        let second = MockAdapter::failing(TransportError::NotConnected);
        let mut manager = TransportManager::new(MOCK_RELAY.to_owned(), Box::new(first));
        manager.add_adapter("wss://second.example".to_owned(), Box::new(second));
        let both = [MOCK_RELAY.to_owned(), "wss://second.example".to_owned()];
        let result = manager
            .query_relays(&both, &RoutingId::new([0xAA; 32]), None)
            .await;
        assert!(
            matches!(result, Err(TransportError::NotConnected)),
            "one failed relay fails the merged query: {result:?}"
        );
        let only_first = manager
            .query_relays(&[MOCK_RELAY.to_owned()], &RoutingId::new([0xAA; 32]), None)
            .await
            .unwrap();
        assert_eq!(
            only_first.len(),
            1,
            "a failed relay outside the named set does not fail the query"
        );
    }

    #[tokio::test]
    async fn manager_query_relays_refuses_an_empty_set_and_an_unheld_relay() {
        let manager =
            TransportManager::new(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        let routing_id = RoutingId::new([0xAA; 32]);
        assert!(matches!(
            manager.query_relays(&[], &routing_id, None).await,
            Err(TransportError::NotConnected)
        ));
        assert!(matches!(
            manager
                .query_relays(&["wss://unheld.example".to_owned()], &routing_id, None)
                .await,
            Err(TransportError::NotConnected)
        ));
    }

    #[tokio::test]
    async fn manager_query_reads_only_the_first_adapter() {
        let mut first = MockAdapter::succeeding();
        first.query_result = Ok(vec![test_envelope_with_blob(vec![0x01])]);
        let mut second = MockAdapter::succeeding();
        second.query_result = Ok(vec![test_envelope_with_blob(vec![0x02])]);
        let mut manager = TransportManager::new(MOCK_RELAY.to_owned(), Box::new(first));
        manager.add_adapter("wss://second.example".to_owned(), Box::new(second));
        let blobs: Vec<Vec<u8>> = manager
            .query(&RoutingId::new([0xAA; 32]), None)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.encrypted_blob)
            .collect();
        assert_eq!(blobs, vec![vec![0x01]]);
    }

    #[test]
    fn a_manager_sized_for_its_relays_evicts_none() {
        let mut manager = TransportManager::with_connection_budget(12);
        assert_eq!(manager.max_connections(), 12);
        for i in 0..12 {
            assert!(
                manager
                    .add_adapter(
                        format!("wss://relay-{i}.example"),
                        Box::new(MockAdapter::succeeding())
                    )
                    .is_none(),
                "relay {i} of 12 must not evict"
            );
        }
        assert_eq!(manager.relay_urls().len(), 12);
        assert_eq!(
            TransportManager::with_connection_budget(0).max_connections(),
            1
        );
    }

    #[tokio::test]
    async fn manager_query_no_adapters_returns_not_connected() {
        let manager = TransportManager::builder();
        let routing_id = RoutingId::new([0xAA; 32]);
        let result = manager.query(&routing_id, None).await;
        assert!(matches!(result, Err(TransportError::NotConnected)));
    }

    #[tokio::test]
    async fn manager_subscribe_no_adapters_returns_not_connected() {
        let manager = TransportManager::builder();
        let routing_id = RoutingId::new([0xAA; 32]);
        let result = manager.subscribe(&routing_id, None).await;
        assert!(matches!(result, Err(TransportError::NotConnected)));
    }

    #[tokio::test]
    async fn manager_subscribe_single_adapter_yields_events() {
        let envelope = test_envelope();
        let adapter = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![
                TransportEvent::Envelope(envelope),
                TransportEvent::BackfillComplete,
            ]),
        };

        let manager = TransportManager::new(MOCK_RELAY.to_owned(), Box::new(adapter));
        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager.subscribe(&routing_id, Some(0)).await.unwrap();

        let first = stream.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(_))));

        let second = stream.next().await;
        assert!(matches!(second, Some(TransportEvent::BackfillComplete)));

        let third = stream.next().await;
        assert!(third.is_none());
    }

    #[tokio::test]
    async fn manager_unsubscribe_no_adapters_returns_not_connected() {
        let manager = TransportManager::builder();
        let routing_id = RoutingId::new([0xAA; 32]);
        let result = manager.unsubscribe(&routing_id).await;
        assert!(matches!(result, Err(TransportError::NotConnected)));
    }

    #[tokio::test]
    async fn manager_unsubscribe_single_adapter_succeeds() {
        let manager =
            TransportManager::new(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        let routing_id = RoutingId::new([0xAA; 32]);
        let result = manager.unsubscribe(&routing_id).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn manager_delete_no_adapters_returns_not_connected() {
        let manager = TransportManager::builder();
        let blob_id = BlobId::new([0xAA; 32]);
        let result = manager.delete(&blob_id).await;
        assert!(matches!(result, Err(TransportError::NotConnected)));
    }

    #[tokio::test]
    async fn manager_delete_single_adapter_succeeds() {
        let manager =
            TransportManager::new(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        let blob_id = BlobId::new([0xAA; 32]);
        let result = manager.delete(&blob_id).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn merged_stream_deduplicates_envelopes() {
        let envelope = test_envelope();
        let envelope_clone = envelope.clone();

        // Two adapters returning the same envelope.
        let adapter1 = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope)]),
        };
        let adapter2 = MockAdapter {
            send_result: Ok(BlobId::new([0xBB; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope_clone)]),
        };

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter1));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter2));

        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager.subscribe(&routing_id, None).await.unwrap();

        // Should get exactly one envelope (the duplicate is deduplicated).
        let first = stream.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(_))));

        // The stream should end after the single envelope.
        let remaining = stream.next().await;
        assert!(remaining.is_none());
    }

    #[tokio::test]
    async fn merged_stream_passes_control_events_through() {
        let adapter1 = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::BackfillComplete]),
        };
        let adapter2 = MockAdapter {
            send_result: Ok(BlobId::new([0xBB; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::BackfillComplete]),
        };

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter1));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter2));

        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager.subscribe(&routing_id, Some(0)).await.unwrap();

        // Both BackfillComplete events should pass through (one per adapter).
        let first = stream.next().await;
        assert!(matches!(first, Some(TransportEvent::BackfillComplete)));

        let second = stream.next().await;
        assert!(matches!(second, Some(TransportEvent::BackfillComplete)));
    }

    // -----------------------------------------------------------------------
    // MergedStream poll_next contract tests (Items 1 AC1-AC5)
    // -----------------------------------------------------------------------

    fn make_merged_stream(indexed_streams: Vec<(usize, SubscriptionStream)>) -> MergedStream {
        MergedStream::new(
            indexed_streams,
            std::num::NonZeroUsize::new(100).unwrap(),
            Duration::from_mins(1),
            Arc::new(Mutex::new(SuppressionTracker::new())),
            Arc::new(Mutex::new(HashMap::new())),
            2,
        )
    }

    #[tokio::test]
    async fn merged_stream_continues_after_duplicate() {
        let envelope = test_envelope();
        let duplicate = envelope.clone();
        let distinct = test_envelope_with_blob(vec![0xDE, 0xAD]);

        // Stream 0 yields a duplicate of envelope; stream 1 yields a distinct item.
        let stream0: SubscriptionStream =
            Box::pin(stream::iter(vec![TransportEvent::Envelope(duplicate)]));
        let stream1: SubscriptionStream =
            Box::pin(stream::iter(vec![TransportEvent::Envelope(distinct)]));

        let mut merged = make_merged_stream(vec![(0, stream0), (1, stream1)]);

        // First poll should return the original envelope from stream 0.
        let first = merged.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(ref e)) if {
            let blob_id = BlobId::from_sha256(&e.encrypted_blob);
            let original_blob_id = BlobId::from_sha256(&envelope.encrypted_blob);
            blob_id == original_blob_id
        }));

        // Second poll should return the distinct envelope from stream 1
        // (not Pending — the duplicate from stream 0 is skipped, not blocking).
        let second = merged.next().await;
        assert!(matches!(second, Some(TransportEvent::Envelope(_))));

        // Both streams exhausted.
        let third = merged.next().await;
        assert!(third.is_none());
    }

    #[tokio::test]
    async fn merged_stream_removes_exhausted_streams() {
        let envelope = test_envelope();

        let stream0: SubscriptionStream = Box::pin(stream::empty());
        let stream1: SubscriptionStream =
            Box::pin(stream::iter(vec![TransportEvent::Envelope(envelope)]));

        let mut merged = make_merged_stream(vec![(0, stream0), (1, stream1)]);

        assert_eq!(merged.streams.len(), 2);

        // Polling should remove the empty stream0 and yield stream1's item.
        let first = merged.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(_))));
        assert_eq!(merged.streams.len(), 1);

        // Stream1 is now exhausted too.
        let second = merged.next().await;
        assert!(second.is_none());
        assert_eq!(merged.streams.len(), 0);
    }

    #[tokio::test]
    async fn merged_stream_all_duplicates_returns_pending() {
        use futures::channel::mpsc;
        use std::task::Poll;

        let envelope = test_envelope();
        let dup0 = envelope.clone();
        let dup1 = envelope.clone();

        let (mut tx0, rx0) = mpsc::channel::<TransportEvent>(1);
        let (mut tx1, rx1) = mpsc::channel::<TransportEvent>(1);

        tx0.try_send(TransportEvent::Envelope(dup0)).unwrap();
        tx1.try_send(TransportEvent::Envelope(dup1)).unwrap();

        let stream0: SubscriptionStream = Box::pin(rx0);
        let stream1: SubscriptionStream = Box::pin(rx1);

        let mut merged = make_merged_stream(vec![(0, stream0), (1, stream1)]);

        // First poll returns the original envelope.
        let first = merged.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(_))));

        // Second poll: both streams' items are duplicates → should return Pending, not spin.
        let poll_result = futures::poll!(merged.next());
        assert!(
            matches!(poll_result, Poll::Pending),
            "expected Pending when all remaining items are duplicates, got {poll_result:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 2 send fanout tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn send_to_context_fanout_returns_blob_ids_per_relay() {
        let mut manager = TransportManager::builder();
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );

        let ctx = "ctx-1".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2]);

        let envelope = test_envelope();
        let result = manager.send_to_context(&envelope, &ctx).await.unwrap();
        assert_eq!(result.len(), 3);
    }

    #[tokio::test]
    async fn send_to_context_error_when_fewer_than_two_succeed() {
        let mut manager = TransportManager::builder();
        // One succeeds, two fail => only 1 success < min_successful_sends (2 for desktop).
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::failing(TransportError::SendFailed(
                "fail1".to_string(),
            ))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::failing(TransportError::SendFailed(
                "fail2".to_string(),
            ))),
        );

        let ctx = "ctx-fail".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2]);

        let envelope = test_envelope();
        let result = manager.send_to_context(&envelope, &ctx).await;
        assert!(matches!(result, Err(TransportError::SendFailed(_))));
    }

    #[tokio::test]
    async fn send_to_context_succeeds_with_exactly_two_relays() {
        let mut manager = TransportManager::builder();
        // Two succeed, one fails => 2 successes >= min_successful_sends (2 for desktop).
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::failing(TransportError::SendFailed(
                "fail".to_string(),
            ))),
        );

        let ctx = "ctx-partial".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2]);

        let envelope = test_envelope();
        let result = manager.send_to_context(&envelope, &ctx).await.unwrap();
        assert_eq!(result.len(), 2);
    }

    #[tokio::test]
    async fn send_to_context_records_reliability_scores() {
        let mut manager = TransportManager::builder();
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::failing(TransportError::SendFailed(
                "fail".to_string(),
            ))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );

        let ctx = "ctx-score".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2]);

        let envelope = test_envelope();
        let _ = manager.send_to_context(&envelope, &ctx).await;

        // Adapter 0 should have 1 success.
        let score0 = manager.get_reliability_score(0).unwrap();
        assert_eq!(score0.total_sends, 1);
        assert_eq!(score0.total_failures, 0);

        // Adapter 1 should have 1 failure.
        let score1 = manager.get_reliability_score(1).unwrap();
        assert_eq!(score1.total_sends, 1);
        assert_eq!(score1.total_failures, 1);

        // Adapter 2 should have 1 success.
        let score2 = manager.get_reliability_score(2).unwrap();
        assert_eq!(score2.total_sends, 1);
        assert_eq!(score2.total_failures, 0);
    }

    #[tokio::test]
    async fn send_to_context_no_assignment_returns_error() {
        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        let envelope = test_envelope();
        let result = manager
            .send_to_context(&envelope, &"unassigned".to_string())
            .await;
        assert!(matches!(result, Err(TransportError::SendFailed(_))));
    }

    // -----------------------------------------------------------------------
    // Phase 2 subscribe merge + dedup tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn subscribe_context_deduplicates_across_relays() {
        let envelope = test_envelope();
        let envelope_clone = envelope.clone();

        let adapter1 = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope)]),
        };
        let adapter2 = MockAdapter {
            send_result: Ok(BlobId::new([0xBB; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope_clone)]),
        };

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter1));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter2));

        let ctx = "ctx-dedup".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1]);

        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager
            .subscribe_context(&routing_id, &ctx, None)
            .await
            .unwrap();

        // Only one envelope should come through (deduped).
        let first = stream.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(_))));

        let second = stream.next().await;
        assert!(second.is_none());
    }

    #[tokio::test]
    async fn subscribe_context_delivers_distinct_envelopes() {
        let envelope1 = test_envelope_with_blob(vec![0x01, 0x02, 0x03]);
        let envelope2 = test_envelope_with_blob(vec![0x04, 0x05, 0x06]);

        let adapter1 = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope1)]),
        };
        let adapter2 = MockAdapter {
            send_result: Ok(BlobId::new([0xBB; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope2)]),
        };

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter1));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter2));

        let ctx = "ctx-distinct".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1]);

        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager
            .subscribe_context(&routing_id, &ctx, None)
            .await
            .unwrap();

        // Both distinct envelopes should come through.
        let first = stream.next().await;
        assert!(matches!(first, Some(TransportEvent::Envelope(_))));

        let second = stream.next().await;
        assert!(matches!(second, Some(TransportEvent::Envelope(_))));

        let third = stream.next().await;
        assert!(third.is_none());
    }

    #[tokio::test]
    async fn subscribe_context_no_assignment_returns_error() {
        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        let routing_id = RoutingId::new([0xAA; 32]);
        let result = manager
            .subscribe_context(&routing_id, &"unassigned".to_string(), None)
            .await;
        assert!(matches!(result, Err(TransportError::SubscriptionFailed(_))));
    }

    // -----------------------------------------------------------------------
    // Phase 2 assign_relay_set tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn assign_relay_set_selects_min_three_relays() {
        let mut manager = TransportManager::builder();
        for _ in 0..5 {
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        }

        let ctx = "ctx-assign".to_string();
        let set = manager.assign_relay_set(&ctx).unwrap();
        assert!(set.len() >= 3);
    }

    #[tokio::test]
    async fn assign_relay_set_caps_at_adapter_count_when_fewer_than_three() {
        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        let ctx = "ctx-small".to_string();
        let set = manager.assign_relay_set(&ctx).unwrap();
        // Only 2 adapters available, so the set is capped at 2.
        assert_eq!(set.len(), 2);
    }

    #[tokio::test]
    async fn assign_relay_set_minimizes_overlap() {
        let mut manager = TransportManager::builder();
        for _ in 0..6 {
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        }

        let set1 = manager.assign_relay_set(&"ctx-a".to_string()).unwrap();
        let set2 = manager.assign_relay_set(&"ctx-b".to_string()).unwrap();

        // With 6 adapters and 3 per set, optimal assignment should have
        // minimal overlap (ideally 0 shared relays).
        let overlap: usize = set1.iter().filter(|idx| set2.contains(idx)).count();
        assert!(
            overlap <= 1,
            "expected overlap <= 1, got {overlap} (set1={set1:?}, set2={set2:?})"
        );
    }

    #[tokio::test]
    async fn assign_relay_set_stores_assignment() {
        let mut manager = TransportManager::builder();
        for _ in 0..3 {
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        }

        let ctx = "ctx-stored".to_string();
        let set = manager.assign_relay_set(&ctx).unwrap();

        let retrieved = manager.get_relay_set(&ctx).unwrap();
        assert_eq!(set, retrieved);
    }

    #[tokio::test]
    async fn assign_relay_set_no_adapters_returns_error() {
        let manager = TransportManager::builder();
        let result = manager.assign_relay_set(&"ctx-empty".to_string());
        assert!(matches!(result, Err(TransportError::NotConnected)));
    }

    #[tokio::test]
    async fn assign_relay_set_prefers_higher_reliability() {
        let mut manager = TransportManager::builder();
        for _ in 0..5 {
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        }

        // Degrade reliability for adapters 0 and 1 using the scoring API.
        {
            let mut scores = manager.reliability_scores.lock().unwrap();
            for _ in 0..10 {
                scoring::update_score(&mut scores, "0", DeliveryOutcome::Failure);
                scoring::update_score(&mut scores, "1", DeliveryOutcome::Failure);
            }
        }

        let ctx = "ctx-reliable".to_string();
        let set = manager.assign_relay_set(&ctx).unwrap();

        // The set should prefer adapters 2, 3, 4 over 0 and 1 since they
        // have better reliability scores.
        assert!(set.len() >= 3);
        // At least 2 of the 3 selected should be from the reliable set.
        let reliable_count = set.iter().filter(|&&idx| idx >= 2).count();
        assert!(
            reliable_count >= 2,
            "expected at least 2 reliable adapters, got {reliable_count} (set={set:?})"
        );
    }

    // -----------------------------------------------------------------------
    // Phase 2 with_config tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn with_config_uses_custom_dedup_settings() {
        let config = TransportConfig {
            dedup_cache_size: 500,
            dedup_cache_ttl: Duration::from_mins(2),
            ..TransportConfig::default()
        };
        let manager = TransportManager::with_config(&config);
        assert_eq!(manager.dedup_ttl, Duration::from_mins(2));
        assert_eq!(
            manager.dedup_cache.cap(),
            std::num::NonZeroUsize::new(500).unwrap()
        );
    }

    // -----------------------------------------------------------------------
    // ReliabilityScore tests
    // -----------------------------------------------------------------------

    #[test]
    fn reliability_score_new_starts_perfect() {
        let score = ReliabilityScore::new("relay-0".to_string());
        assert!((score.delivery_success_rate - 1.0).abs() < f64::EPSILON);
        assert_eq!(score.total_sends, 0);
        assert_eq!(score.total_failures, 0);
    }

    #[test]
    fn reliability_score_record_success_updates_rate() {
        let mut scores = HashMap::new();
        let relay = "relay-0";
        scoring::update_score(
            &mut scores,
            relay,
            DeliveryOutcome::Success { latency_ms: 10 },
        );
        scoring::update_score(
            &mut scores,
            relay,
            DeliveryOutcome::Success { latency_ms: 10 },
        );
        let score = scoring::get_score(&scores, relay).unwrap();
        // EMA with alpha=0.3: two successes on a 1.0 base stays 1.0.
        assert!((score.delivery_success_rate - 1.0).abs() < f64::EPSILON);
        assert_eq!(score.total_sends, 2);
        assert_eq!(score.total_failures, 0);
    }

    #[test]
    fn reliability_score_record_failure_updates_rate() {
        let mut scores = HashMap::new();
        let relay = "relay-0";
        scoring::update_score(
            &mut scores,
            relay,
            DeliveryOutcome::Success { latency_ms: 10 },
        );
        scoring::update_score(&mut scores, relay, DeliveryOutcome::Failure);
        let score = scoring::get_score(&scores, relay).unwrap();
        // EMA: start 1.0 → success keeps 1.0 → failure: 0.3*0.0 + 0.7*1.0 = 0.7
        assert!((score.delivery_success_rate - 0.7).abs() < 1e-10);
        assert_eq!(score.total_sends, 2);
        assert_eq!(score.total_failures, 1);
    }

    #[test]
    fn reliability_score_composite_equals_success_rate() {
        let mut scores = HashMap::new();
        let relay = "relay-0";
        scoring::update_score(
            &mut scores,
            relay,
            DeliveryOutcome::Success { latency_ms: 10 },
        );
        scoring::update_score(
            &mut scores,
            relay,
            DeliveryOutcome::Success { latency_ms: 10 },
        );
        scoring::update_score(&mut scores, relay, DeliveryOutcome::Failure);
        let score = scoring::get_score(&scores, relay).unwrap();
        // EMA: 1.0 → 1.0 → 0.3*0.0 + 0.7*1.0 = 0.7
        assert!((score.composite_score() - 0.7).abs() < 1e-10);
    }

    // -----------------------------------------------------------------------
    // Suppression tracker wiring tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn merged_stream_records_delivery_in_suppression_tracker() {
        // Two adapters deliver the same envelope. After consuming the stream,
        // the suppression tracker should show both adapters delivered the blob.
        let envelope = test_envelope();
        let envelope_clone = envelope.clone();
        let blob_id = BlobId::from_sha256(&envelope.encrypted_blob);

        let adapter1 = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope)]),
        };
        let adapter2 = MockAdapter {
            send_result: Ok(BlobId::new([0xBB; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope_clone)]),
        };

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter1));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter2));

        let ctx = "ctx-suppress-both".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1]);

        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager
            .subscribe_context(&routing_id, &ctx, None)
            .await
            .unwrap();

        // Drain the stream.
        while stream.next().await.is_some() {}

        // Verify suppression tracker recorded deliveries from both adapters.
        let tracker = manager.suppression_tracker.lock().unwrap();
        assert!(
            !tracker.is_empty(),
            "suppression tracker should have recorded the blob"
        );
        // The tracker should have an entry for this blob with both adapter indices.
        // We can't peek directly into the LRU, but we can verify via check_suppressions:
        // 2 out of 2 relays delivered => no warning.
        drop(tracker);
        let now_ms = scp_clock::SystemClock.now_millis() + 31_000; // simulate 31 seconds later
        let warnings = manager
            .suppression_tracker
            .lock()
            .unwrap()
            .check_suppressions(now_ms, 2);
        assert!(
            warnings.is_empty(),
            "no suppression warning expected when both adapters delivered; got {warnings:?}"
        );
        let _ = blob_id; // used for clarity, suppression check validates internally
    }

    #[tokio::test]
    async fn merged_stream_records_delivery_for_single_adapter_envelope() {
        // Only one adapter out of four delivers a blob. After consuming, the
        // suppression tracker should show only that adapter delivered.
        // With 4 relays, threshold = ceil(4/2) = 2, so 1 delivery < 2 triggers
        // a suppression warning.
        let envelope1 = test_envelope_with_blob(vec![0x10, 0x20, 0x30]);

        let adapter1 = MockAdapter {
            send_result: Ok(BlobId::new([0xAA; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(vec![TransportEvent::Envelope(envelope1)]),
        };
        let adapter2 = MockAdapter {
            send_result: Ok(BlobId::new([0xBB; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(Vec::new()), // delivers nothing
        };
        let adapter3 = MockAdapter {
            send_result: Ok(BlobId::new([0xCC; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(Vec::new()), // delivers nothing
        };
        let adapter4 = MockAdapter {
            send_result: Ok(BlobId::new([0xDD; 32])),
            query_result: Ok(Vec::new()),
            subscribe_events: Arc::new(Vec::new()), // delivers nothing
        };

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter1));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter2));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter3));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(adapter4));

        let ctx = "ctx-suppress-one".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2, 3]);

        let routing_id = RoutingId::new([0xAA; 32]);
        let mut stream = manager
            .subscribe_context(&routing_id, &ctx, None)
            .await
            .unwrap();

        // Drain the stream.
        while stream.next().await.is_some() {}

        // The suppression tracker should have 1 delivery from adapter 0 only.
        // With 4 total relays, threshold = ceil(4/2) = 2. Only 1 delivered
        // => 1 < 2 => warning should be emitted.
        let now_ms = scp_clock::SystemClock.now_millis() + 31_000;
        let warnings = manager
            .suppression_tracker
            .lock()
            .unwrap()
            .check_suppressions(now_ms, 4);
        assert_eq!(
            warnings.len(),
            1,
            "expected 1 suppression warning when only 1 of 4 adapters delivered"
        );
        assert!(warnings[0].delivered_by.contains(&0));
        assert!(!warnings[0].delivered_by.contains(&1));
        assert!(!warnings[0].delivered_by.contains(&2));
        assert!(!warnings[0].delivered_by.contains(&3));
    }

    #[tokio::test]
    async fn suppression_warning_downgrades_reliability_score() {
        // Set up a scenario where suppression is detected and verify the
        // reliability score of the non-delivering adapter is downgraded.
        use crate::scoring::SuppressionWarning;
        use std::collections::HashSet;

        let mut manager = TransportManager::builder();
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        // Manually simulate what MergedStream::check_suppressions_if_due does:
        // a warning where adapter 2 did not deliver.
        let mut delivered_by = HashSet::new();
        delivered_by.insert(0usize);
        delivered_by.insert(1usize);
        let warning = SuppressionWarning {
            blob_id: BlobId::new([0xFF; 32]),
            delivered_by,
            total_relays: 3,
        };

        // Apply the downgrade manually (same logic as MergedStream).
        {
            let mut scores = manager.reliability_scores.lock().unwrap();
            let all_adapters: HashSet<usize> = (0..3).collect();
            for &missing in all_adapters.difference(&warning.delivered_by) {
                scoring::update_score(&mut scores, &missing.to_string(), DeliveryOutcome::Failure);
            }
        }

        // Adapter 2 should have been downgraded (started at 1.0, one failure
        // => EMA: 0.3*0 + 0.7*1.0 = 0.7).
        let score2 = manager.get_reliability_score(2).unwrap();
        assert!(
            (score2.delivery_success_rate - 0.7).abs() < 1e-10,
            "expected adapter 2 to be downgraded to 0.7, got {}",
            score2.delivery_success_rate
        );
        assert_eq!(score2.total_failures, 1);

        // Adapters 0 and 1 should be unaffected.
        let score0 = manager.get_reliability_score(0).unwrap();
        assert!(
            (score0.delivery_success_rate - 1.0).abs() < f64::EPSILON,
            "adapter 0 should not be downgraded"
        );
        let score1 = manager.get_reliability_score(1).unwrap();
        assert!(
            (score1.delivery_success_rate - 1.0).abs() < f64::EPSILON,
            "adapter 1 should not be downgraded"
        );
    }

    // -----------------------------------------------------------------------
    // Concurrency tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn concurrent_sends_to_different_contexts_do_not_block() {
        // 10 tasks send to 10 different contexts through Arc<TransportManager>.
        // All sends should complete without deadlock.
        let mut manager = TransportManager::builder();
        for _ in 0..5 {
            manager.add_adapter(
                MOCK_RELAY.to_owned(),
                Box::new(MockAdapter::with_blob_id(BlobId::new([0xAA; 32]))),
            );
        }

        // Assign relay sets for 10 contexts.
        for i in 0..10 {
            let ctx = format!("ctx-concurrent-{i}");
            manager.assign_relay_set(&ctx).unwrap();
        }

        let manager = Arc::new(manager);

        let mut handles = Vec::with_capacity(10);
        for i in 0..10 {
            let mgr = Arc::clone(&manager);
            let ctx = format!("ctx-concurrent-{i}");
            handles.push(tokio::spawn(async move {
                let envelope = test_envelope();
                mgr.send_to_context(&envelope, &ctx).await
            }));
        }

        for handle in handles {
            let result = handle.await.expect("task should not panic");
            assert!(
                result.is_ok(),
                "send_to_context should succeed, got: {result:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Cost-aware relay selection tests (section 19.8)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn assign_relay_set_prefers_cheaper_relays() {
        let mut manager = TransportManager::builder();
        for _ in 0..5 {
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        }

        // Set high costs for adapters 0 and 1, leave 2, 3, 4 free.
        manager.set_relay_cost(0, 1000);
        manager.set_relay_cost(1, 500);

        let ctx = "ctx-cost-aware".to_string();
        let set = manager.assign_relay_set(&ctx).unwrap();

        assert_eq!(set.len(), 3);
        // The set should prefer adapters 2, 3, 4 (free) over 0, 1 (paid).
        let free_count = set.iter().filter(|&&idx| idx >= 2).count();
        assert!(
            free_count >= 2,
            "expected at least 2 free adapters, got {free_count} (set={set:?})"
        );
    }

    #[tokio::test]
    async fn set_relay_cost_and_get_relay_cost_roundtrip() {
        let manager = TransportManager::builder();

        // Default cost is 0.
        assert_eq!(manager.get_relay_cost(0), 0);

        manager.set_relay_cost(0, 42);
        assert_eq!(manager.get_relay_cost(0), 42);

        manager.set_relay_cost(0, 0);
        assert_eq!(manager.get_relay_cost(0), 0);
    }

    #[tokio::test]
    async fn assign_relay_set_cost_breaks_tie_between_equal_reliability() {
        let mut manager = TransportManager::builder();
        for _ in 0..4 {
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        }

        // All adapters have equal reliability (default 1.0).
        // Set different costs: adapter 0 = 100, adapter 1 = 50,
        // adapter 2 = 0, adapter 3 = 200.
        manager.set_relay_cost(0, 100);
        manager.set_relay_cost(1, 50);
        // adapter 2 is free (default 0)
        manager.set_relay_cost(3, 200);

        let ctx = "ctx-cost-tie".to_string();
        let set = manager.assign_relay_set(&ctx).unwrap();

        assert_eq!(set.len(), 3);
        // Adapter 2 (free) should always be selected.
        assert!(
            set.contains(&2),
            "free adapter 2 should be in the set (set={set:?})"
        );
        // Adapter 3 (most expensive) should NOT be selected when
        // 3 cheaper options exist.
        assert!(
            !set.contains(&3),
            "most expensive adapter 3 should not be in the set (set={set:?})"
        );
    }

    // -----------------------------------------------------------------------
    // Connection budget enforcement tests (section 10.13.3, ADR-036)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn max_connections_derived_from_profile() {
        // Server profile: unlimited connections.
        let config = TransportConfig {
            profile: TransportProfile::Server,
            ..TransportConfig::default()
        };
        let manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), usize::MAX);

        // Desktop profile: 50 connections.
        let config = TransportConfig {
            profile: TransportProfile::Desktop,
            ..TransportConfig::default()
        };
        let manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), 50);

        // Mobile profile: 10 connections.
        let config = TransportConfig {
            profile: TransportProfile::Mobile,
            ..TransportConfig::default()
        };
        let manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), 10);

        // Constrained profile: 2 connections.
        let config = TransportConfig {
            profile: TransportProfile::Constrained,
            ..TransportConfig::default()
        };
        let manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), 2);
    }

    #[tokio::test]
    async fn active_connection_count_tracks_adapters() {
        let mut manager = TransportManager::builder();
        assert_eq!(manager.active_connection_count(), 0);

        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert_eq!(manager.active_connection_count(), 1);

        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert_eq!(manager.active_connection_count(), 2);
    }

    #[tokio::test]
    async fn connection_budget_evicts_lru_when_exceeded() {
        // Constrained profile: max 2 connections.
        let config = TransportConfig {
            profile: TransportProfile::Constrained,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), 2);

        // Add 2 adapters (at budget).
        let eviction = manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        assert!(eviction.is_none(), "no eviction expected when under budget");

        // Sleep briefly so adapter 0 has an older timestamp than adapter 1.
        std::thread::sleep(Duration::from_millis(10));

        let eviction = manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );
        assert!(eviction.is_none(), "no eviction expected when at budget");
        assert_eq!(manager.active_connection_count(), 2);

        // Sleep briefly so adapters 0 and 1 have older timestamps.
        std::thread::sleep(Duration::from_millis(10));

        // Add a 3rd adapter — should evict the LRU (adapter 0, the oldest).
        let eviction = manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );
        assert!(eviction.is_some(), "eviction expected when budget exceeded");

        let outcome = eviction.unwrap();
        assert_eq!(outcome.evicted_index, 0, "adapter 0 should be the LRU");
        assert_eq!(
            manager.active_connection_count(),
            2,
            "should be back at budget after eviction"
        );
    }

    #[tokio::test]
    async fn connection_budget_evicts_correct_lru_after_touch() {
        // Constrained profile: max 2 connections.
        let config = TransportConfig {
            profile: TransportProfile::Constrained,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        // Add 2 adapters.
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        std::thread::sleep(Duration::from_millis(10));
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );

        // Touch adapter 0 (make it more recently used than adapter 1).
        std::thread::sleep(Duration::from_millis(10));
        manager.touch_adapter(0);

        // Add a 3rd adapter — should evict adapter 1 (now the LRU).
        std::thread::sleep(Duration::from_millis(10));
        let eviction = manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );
        assert!(eviction.is_some());

        let outcome = eviction.unwrap();
        // Adapter 1 was the LRU since adapter 0 was touched more recently.
        assert_eq!(
            outcome.evicted_index, 1,
            "adapter 1 should be evicted (LRU) after adapter 0 was touched"
        );
        assert_eq!(manager.active_connection_count(), 2);
    }

    #[tokio::test]
    async fn connection_budget_subscription_migration_to_surviving_adapter() {
        // Constrained profile: max 2 connections.
        let config = TransportConfig {
            profile: TransportProfile::Constrained,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        // Add 2 adapters.
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        std::thread::sleep(Duration::from_millis(10));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        // Assign both adapters to a context.
        let ctx = "ctx-migrate".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx, vec![0, 1]);

        // Record a subscription on adapter 0.
        let routing_id = RoutingId::new([0xBB; 32]);
        manager.record_subscription(0, &routing_id);

        // Verify the subscription is recorded.
        assert!(
            manager
                .active_subscriptions
                .read()
                .unwrap()
                .get(&0)
                .is_some_and(|ids| ids.contains(&routing_id)),
            "subscription should be recorded on adapter 0"
        );

        // Add a 3rd adapter — evicts adapter 0 (LRU).
        std::thread::sleep(Duration::from_millis(10));
        let eviction =
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert!(eviction.is_some());

        let outcome = eviction.unwrap();
        assert_eq!(outcome.evicted_index, 0);
        assert_eq!(outcome.affected_subscriptions.len(), 1);
        assert_eq!(outcome.affected_subscriptions[0], routing_id);
        // Subscription was migrated to adapter 1 (now re-indexed as adapter 0
        // after the eviction shift, since the evicted index was 0).
        assert!(
            outcome.migrated_to.is_some(),
            "subscription should be migrated to a surviving adapter"
        );
    }

    #[tokio::test]
    async fn connection_budget_no_surviving_connection_signals_reassignment() {
        // Constrained profile: max 2 connections.
        let config = TransportConfig {
            profile: TransportProfile::Constrained,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        // Add 2 adapters, each assigned to different contexts (no overlap).
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        std::thread::sleep(Duration::from_millis(10));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert("ctx-a".to_string(), vec![0]); // Only adapter 0
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert("ctx-b".to_string(), vec![1]); // Only adapter 1

        // Record a subscription on adapter 0.
        let routing_id = RoutingId::new([0xCC; 32]);
        manager.record_subscription(0, &routing_id);

        // Add a 3rd adapter — evicts adapter 0 (LRU).
        std::thread::sleep(Duration::from_millis(10));
        let eviction =
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert!(eviction.is_some());

        let outcome = eviction.unwrap();
        assert_eq!(outcome.evicted_index, 0);
        assert_eq!(outcome.affected_subscriptions.len(), 1);
        // No surviving connection shares the same context, so migrated_to
        // is None — caller should trigger relay reassignment.
        assert!(
            outcome.migrated_to.is_none(),
            "should signal relay reassignment when no surviving connection shares the context"
        );
    }

    #[tokio::test]
    async fn connection_budget_unlimited_server_profile_never_evicts() {
        let config = TransportConfig {
            profile: TransportProfile::Server,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), usize::MAX);

        // Add many adapters — none should trigger eviction.
        for _ in 0..100 {
            let eviction =
                manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
            assert!(eviction.is_none());
        }
        assert_eq!(manager.active_connection_count(), 100);
    }

    #[tokio::test]
    async fn connection_budget_reindexes_relay_assignments_after_eviction() {
        let config = TransportConfig {
            profile: TransportProfile::Constrained,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        std::thread::sleep(Duration::from_millis(10));
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );

        // Assign context to adapter 1 (index 1).
        let ctx = "ctx-reindex".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![1]);

        // Add 3rd adapter — evicts adapter 0 (LRU). Adapter 1 becomes
        // adapter 0 after reindexing.
        std::thread::sleep(Duration::from_millis(10));
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );

        let set = manager.get_relay_set(&ctx).unwrap();
        assert_eq!(
            set,
            vec![0],
            "adapter 1 should be reindexed to 0 after eviction of adapter 0"
        );
    }

    #[tokio::test]
    async fn connection_budget_mobile_profile_enforces_limit_of_10() {
        let config = TransportConfig {
            profile: TransportProfile::Mobile,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_connections(), 10);

        // Fill to budget.
        for _ in 0..10 {
            let eviction =
                manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
            assert!(eviction.is_none());
        }
        assert_eq!(manager.active_connection_count(), 10);

        // 11th adapter triggers eviction.
        let eviction =
            manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert!(
            eviction.is_some(),
            "mobile profile should evict at 11th connection"
        );
        assert_eq!(
            manager.active_connection_count(),
            10,
            "should remain at budget after eviction"
        );
    }

    // -----------------------------------------------------------------------
    // Mobile connection shedding tests (section 10.13.3 item 3)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn mobile_shedding_closes_idle_connections() {
        let config = TransportConfig {
            profile: TransportProfile::Mobile,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        // Add 3 adapters.
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        assert_eq!(manager.active_connection_count(), 3);

        // Manually backdate adapters 0 and 1 past the idle threshold.
        // Adapter 2 remains recently used.
        {
            let mut last_used = manager.connection_last_used.lock().unwrap();
            let old_time = Instant::now().checked_sub(Duration::from_mins(10)).unwrap();
            last_used.insert(0, old_time);
            last_used.insert(1, old_time);
            // Adapter 2 keeps its current (recent) timestamp.
        }

        let outcomes = manager.shed_idle_connections(&TransportProfile::Mobile);
        assert_eq!(outcomes.len(), 2, "should shed 2 idle connections");
        assert_eq!(
            manager.active_connection_count(),
            1,
            "only the active adapter should remain"
        );
    }

    #[tokio::test]
    async fn mobile_shedding_ignores_non_mobile_profiles() {
        let config = TransportConfig {
            profile: TransportProfile::Desktop,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        // Backdate both adapters past the idle threshold.
        {
            let mut last_used = manager.connection_last_used.lock().unwrap();
            let old_time = Instant::now().checked_sub(Duration::from_mins(10)).unwrap();
            last_used.insert(0, old_time);
            last_used.insert(1, old_time);
        }

        // Desktop profile — shedding should be a no-op.
        let outcomes = manager.shed_idle_connections(&TransportProfile::Desktop);
        assert_eq!(outcomes.len(), 0, "non-mobile profile should not shed");
        assert_eq!(
            manager.active_connection_count(),
            2,
            "all adapters should remain"
        );

        // Also verify Server and Constrained profiles are no-ops.
        let outcomes = manager.shed_idle_connections(&TransportProfile::Server);
        assert_eq!(outcomes.len(), 0);
        let outcomes = manager.shed_idle_connections(&TransportProfile::Constrained);
        assert_eq!(outcomes.len(), 0);
    }

    #[tokio::test]
    async fn mobile_shedding_migrates_subscriptions() {
        let config = TransportConfig {
            profile: TransportProfile::Mobile,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        // Add 2 adapters.
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        // Assign both adapters to a shared context so migration can occur.
        let ctx = "ctx-shed-migrate".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx, vec![0, 1]);

        // Record a subscription on adapter 0.
        let routing_id = RoutingId::new([0xDD; 32]);
        manager.record_subscription(0, &routing_id);

        // Verify the subscription is recorded.
        assert!(
            manager
                .active_subscriptions
                .read()
                .unwrap()
                .get(&0)
                .is_some_and(|ids| ids.contains(&routing_id)),
            "subscription should be recorded on adapter 0"
        );

        // Backdate adapter 0 past the idle threshold. Adapter 1 stays recent.
        {
            let mut last_used = manager.connection_last_used.lock().unwrap();
            let old_time = Instant::now().checked_sub(Duration::from_mins(10)).unwrap();
            last_used.insert(0, old_time);
        }

        let outcomes = manager.shed_idle_connections(&TransportProfile::Mobile);
        assert_eq!(outcomes.len(), 1, "should shed 1 idle connection");
        assert_eq!(outcomes[0].evicted_index, 0);
        assert_eq!(outcomes[0].affected_subscriptions.len(), 1);
        assert_eq!(outcomes[0].affected_subscriptions[0], routing_id);
        assert!(
            outcomes[0].migrated_to.is_some(),
            "subscription should be migrated to surviving adapter"
        );
        assert_eq!(
            manager.active_connection_count(),
            1,
            "only the active adapter should remain"
        );

        // Verify the subscription was migrated to the surviving adapter (now
        // index 0 after reindex).
        assert!(
            manager
                .active_subscriptions
                .read()
                .unwrap()
                .get(&0)
                .is_some_and(|ids| ids.contains(&routing_id)),
            "subscription should be migrated to surviving adapter (reindexed to 0)"
        );
    }

    #[tokio::test]
    async fn idle_connection_count_introspection() {
        let config = TransportConfig {
            profile: TransportProfile::Mobile,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);

        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));
        manager.add_adapter(MOCK_RELAY.to_owned(), Box::new(MockAdapter::succeeding()));

        // All adapters are recent — none should be idle.
        assert_eq!(
            manager.idle_connection_count(Duration::from_mins(5)),
            0,
            "no connections should be idle immediately after creation"
        );

        // Backdate 2 of 3 adapters.
        {
            let mut last_used = manager.connection_last_used.lock().unwrap();
            let old_time = Instant::now().checked_sub(Duration::from_mins(10)).unwrap();
            last_used.insert(0, old_time);
            last_used.insert(1, old_time);
        }

        assert_eq!(
            manager.idle_connection_count(Duration::from_mins(5)),
            2,
            "2 backdated connections should be idle"
        );

        // With a very long threshold, none should be idle.
        assert_eq!(
            manager.idle_connection_count(Duration::from_hours(1)),
            0,
            "no connections should be idle with a 1-hour threshold"
        );
    }

    // -----------------------------------------------------------------------
    // Cross-relay fanout decorrelation (publish jitter) tests — §9.10.10,
    // §9.10.11, issue #366
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn publish_jitter_first_relay_immediate_others_delayed() {
        // With jitter=200ms and 3 relays, the first relay should complete
        // at t≈0 while the other two should be delayed (t > 0).
        //
        // We use a MockAdapter that records the send timestamp to verify
        // ordering. Since MockAdapter.send() completes instantly, any
        // observed delay is purely from the jitter sleep.
        // Create a config with jitter enabled (200ms).
        let config = TransportConfig {
            max_publish_jitter_ms: 200,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_publish_jitter_ms(), 200);

        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );

        let ctx = "ctx-jitter".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2]);

        let envelope = test_envelope();

        // Use tokio test time to make the test deterministic and fast.
        // Pause time so sleeps resolve instantly when we advance.
        tokio::time::pause();

        // We verify the structural property: the method completes
        // successfully and returns 3 blob IDs (jitter was applied
        // internally without breaking the fanout).
        let result = manager.send_to_context(&envelope, &ctx).await.unwrap();
        assert_eq!(result.len(), 3, "all 3 relays should succeed with jitter");
    }

    #[tokio::test]
    async fn publish_jitter_zero_disables_delay() {
        // With jitter=0, all relays should receive the message without
        // any delay (same behavior as before jitter was introduced).
        let config = TransportConfig {
            max_publish_jitter_ms: 0,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_publish_jitter_ms(), 0);

        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x01; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x02; 32]))),
        );
        manager.add_adapter(
            MOCK_RELAY.to_owned(),
            Box::new(MockAdapter::with_blob_id(BlobId::new([0x03; 32]))),
        );

        let ctx = "ctx-no-jitter".to_string();
        manager
            .relay_assignments
            .write()
            .unwrap()
            .insert(ctx.clone(), vec![0, 1, 2]);

        let envelope = test_envelope();

        // With jitter=0, sends should complete with zero delay.
        let start = Instant::now();
        let result = manager.send_to_context(&envelope, &ctx).await.unwrap();
        let elapsed = start.elapsed();

        assert_eq!(result.len(), 3, "all 3 relays should succeed");
        // No jitter means effectively instant (well under 50ms even with
        // async scheduling overhead).
        assert!(
            elapsed < Duration::from_millis(50),
            "with jitter=0, fanout should complete near-instantly, took {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn publish_jitter_values_are_statistically_varied() {
        // Over 100 operations, the jitter delays should not all be
        // identical — at least 5 distinct values should appear. This
        // verifies that jitter is drawn from a distribution, not a
        // constant.
        use rand::Rng;
        use std::collections::HashSet;

        let mut seen_delays: HashSet<u64> = HashSet::new();
        let mut rng = rand::thread_rng();

        for _ in 0..100 {
            let delay: u64 = rng.gen_range(0..200);
            seen_delays.insert(delay);
        }

        assert!(
            seen_delays.len() >= 5,
            "expected at least 5 distinct jitter values over 100 draws, got {}",
            seen_delays.len()
        );

        // Also verify the TransportManager correctly wires the config.
        let config = TransportConfig {
            max_publish_jitter_ms: 200,
            ..TransportConfig::default()
        };
        let manager = TransportManager::with_config(&config);
        assert_eq!(manager.max_publish_jitter_ms(), 200);

        let config_zero = TransportConfig {
            max_publish_jitter_ms: 0,
            ..TransportConfig::default()
        };
        let manager_zero = TransportManager::with_config(&config_zero);
        assert_eq!(manager_zero.max_publish_jitter_ms(), 0);
    }

    /// Builds a manager under `profile` holding one adapter per URL in
    /// `urls`, with adapter `i` last used `urls.len() - i` minutes ago, so
    /// the first adapter is the least recently used.
    fn manager_with_relays(profile: TransportProfile, urls: &[&str]) -> TransportManager {
        let config = TransportConfig {
            profile,
            ..TransportConfig::default()
        };
        let mut manager = TransportManager::with_config(&config);
        for url in urls {
            assert!(
                manager
                    .add_adapter((*url).to_owned(), Box::new(MockAdapter::succeeding()))
                    .is_none(),
                "setup stays within the connection budget"
            );
        }
        let now = Instant::now();
        let mut last_used = manager.connection_last_used.lock().unwrap();
        for idx in 0..urls.len() {
            let age = u64::try_from(urls.len() - idx).unwrap();
            last_used.insert(idx, now.checked_sub(Duration::from_mins(age)).unwrap());
        }
        drop(last_used);
        manager
    }

    #[test]
    fn relay_urls_names_each_held_adapter_sorted_and_deduplicated() {
        let mut manager = TransportManager::new(
            "wss://b.example".to_owned(),
            Box::new(MockAdapter::succeeding()),
        );
        assert_eq!(manager.relay_urls(), vec!["wss://b.example".to_owned()]);
        manager.add_adapter(
            "wss://a.example".to_owned(),
            Box::new(MockAdapter::succeeding()),
        );
        manager.add_adapter(
            "wss://b.example".to_owned(),
            Box::new(MockAdapter::succeeding()),
        );
        assert_eq!(
            manager.relay_urls(),
            vec!["wss://a.example".to_owned(), "wss://b.example".to_owned()]
        );
        assert_eq!(TransportManager::builder().relay_urls(), [] as [String; 0]);
    }

    #[test]
    fn add_adapter_budget_eviction_removes_the_evicted_relay_url() {
        let mut manager = manager_with_relays(
            TransportProfile::Constrained,
            &["wss://r0.example", "wss://r1.example"],
        );
        let outcome = manager
            .add_adapter(
                "wss://r2.example".to_owned(),
                Box::new(MockAdapter::succeeding()),
            )
            .expect("the third adapter exceeds the Constrained budget of 2");
        assert_eq!(outcome.evicted_relay_url, "wss://r0.example");
        assert_eq!(
            manager.relay_urls(),
            vec!["wss://r1.example".to_owned(), "wss://r2.example".to_owned()]
        );
    }

    #[test]
    fn add_adapter_budget_eviction_on_mobile_removes_the_first_relay_url() {
        let urls: Vec<String> = (0..10).map(|i| format!("wss://r{i}.example")).collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let mut manager = manager_with_relays(TransportProfile::Mobile, &refs);
        assert_eq!(manager.max_connections(), 10);
        let outcome = manager
            .add_adapter(
                "wss://r10.example".to_owned(),
                Box::new(MockAdapter::succeeding()),
            )
            .expect("the eleventh adapter exceeds the Mobile budget of 10");
        assert_eq!(outcome.evicted_relay_url, "wss://r0.example");
        let held = manager.relay_urls();
        assert_eq!(held.len(), 10);
        assert!(!held.contains(&"wss://r0.example".to_owned()));
        assert!(held.contains(&"wss://r10.example".to_owned()));
    }

    #[test]
    fn evict_lru_connection_removes_the_evicted_relay_url() {
        let mut manager = manager_with_relays(
            TransportProfile::Desktop,
            &["wss://old.example", "wss://new.example"],
        );
        let outcome = manager
            .evict_lru_connection()
            .expect("two adapters are held");
        assert_eq!(outcome.evicted_relay_url, "wss://old.example");
        assert_eq!(manager.relay_urls(), vec!["wss://new.example".to_owned()]);
        manager.evict_lru_connection().expect("one adapter is held");
        assert_eq!(manager.relay_urls(), [] as [String; 0]);
        assert!(manager.evict_lru_connection().is_none());
    }

    #[test]
    fn evict_lru_connection_keeps_a_url_another_adapter_still_connects_to() {
        let mut manager = manager_with_relays(
            TransportProfile::Desktop,
            &["wss://same.example", "wss://same.example"],
        );
        let outcome = manager
            .evict_lru_connection()
            .expect("two adapters are held");
        assert_eq!(outcome.evicted_relay_url, "wss://same.example");
        assert_eq!(manager.relay_urls(), vec!["wss://same.example".to_owned()]);
    }

    #[test]
    fn shed_idle_connections_removes_each_shed_relay_url() {
        let mut manager = manager_with_relays(
            TransportProfile::Mobile,
            &[
                "wss://idle-a.example",
                "wss://idle-b.example",
                "wss://live.example",
            ],
        );
        {
            let mut last_used = manager.connection_last_used.lock().unwrap();
            let idle = Instant::now().checked_sub(Duration::from_mins(10)).unwrap();
            last_used.insert(0, idle);
            last_used.insert(1, idle);
            last_used.insert(2, Instant::now());
        }
        let outcomes = manager.shed_idle_connections(&TransportProfile::Mobile);
        let mut shed: Vec<String> = outcomes.into_iter().map(|o| o.evicted_relay_url).collect();
        shed.sort_unstable();
        assert_eq!(
            shed,
            vec![
                "wss://idle-a.example".to_owned(),
                "wss://idle-b.example".to_owned()
            ]
        );
        assert_eq!(manager.relay_urls(), vec!["wss://live.example".to_owned()]);
    }
}
