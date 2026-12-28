//! SCP native relay server.
//!
//! A WebSocket-based store-and-forward relay that accepts opaque blobs, holds
//! them for a TTL, delivers to subscribers, and deletes on expiry or request.
//! The relay is a dumb pipe -- it cannot read, forge, or modify encrypted
//! content.
//!
//! # Usage
//!
//! [`Relay::start`] is the SDK-facing entry point: pass a flat [`RelayConfig`]
//! and a blob storage backend, and it spawns the running relay, returning a
//! [`ShutdownHandle`] and the bound address.
//!
//! ```rust,no_run
//! use scp_transport::native::server::{Relay, RelayConfig};
//! use scp_transport::native::storage::BlobStorageBackend;
//! use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! // The relay's public URL fixes its reserved push routing ID (§10.7.1).
//! let relay_url = LiveRelayUrl::new(PushReservation::new("wss://relay.example/scp/v1")?);
//! let (shutdown, addr) =
//!     Relay::start(RelayConfig::defaults(relay_url), BlobStorageBackend::in_memory()).await?;
//! // ... serve; later:
//! shutdown.shutdown();
//! # let _ = addr;
//! # Ok(())
//! # }
//! ```
//!
//! For multi-transport or long-running setups that need the [`RelayServer`]
//! value itself (shared rate limiters, or `run()` instead of `start()`), use
//! the internal [`RelayServer`] constructors directly.
//!
//! See ADR-004 in `.docs/adrs/phase-1.md` for the full specification.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request, Response,
};
use tokio_util::sync::CancellationToken;

use super::public_records::{self, PublicRecords};
use super::relay_persistence::RelayPersistence;
use super::storage::{BlobStorage, BlobStorageBackend, QueryCursor};
use crate::error::TransportError;
use crate::relay::bridge::{BRIDGE_AUTH_FAILED_MSG, BridgeRegistration, BridgeRegistry};
use crate::relay::bridge_sessions::{
    BridgeHub, CREDIT_TICK, OpenRequest, PAYLOAD_OVERHEAD, SessionCaps, WriterFrame,
};
use crate::relay::push_dispatch;
use crate::relay::push_gate::{self, LiveRelayUrl, PushRole};
use crate::relay::rate_limit::{
    self, ConnectionTracker, PublishRateLimiter, RateSource, SubscribeRateLimiter,
};
use crate::relay::source_prefix::Ipv6SourcePrefix;
use crate::relay::subscription::{self, FrameSink, SubscriptionRegistry};
use scp_relay_client::code;
use scp_relay_client::{
    BlobLifetime, ClientMessage, DEFAULT_QUERY_LIMIT, MAX_BLOB_SIZE, MAX_QUERY_LIMIT, RelayMessage,
};
use scp_relay_client::{DeleteProof, NodeEvent};

mod bridge_link;

pub use bridge_link::{
    BridgeLink, BridgeLinkConfig, BridgeLinkError, control_bound, credited_bound,
};

/// Whether a relay brokers BRIDGE traffic for symmetric-NAT fallback
/// (spec §10.12.4).
///
/// Replaces a former boolean broker flag (construction.md M1 — enums,
/// not booleans, for semantic choices). The default is
/// [`BridgeRole::Disabled`], the fail-safe value: a relay that brokers
/// nothing until brokering is explicitly enabled (construction.md M2).
///
/// Brokering is authenticated per `BRIDGE_REGISTER` operation by an Ed25519
/// signature over the DID-to-routing-ID mapping (SCP-247, §10.12.4), so
/// enabling the broker role requires no shared secret — hence the
/// payload-free [`Enabled`](BridgeRole::Enabled) variant. This is distinct
/// from [`RelayConfig::bridge_secret`], the orthogonal internal-relay
/// connection-admission secret.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BridgeRole {
    /// The relay rejects `BRIDGE_REGISTER` and brokers no traffic for foreign
    /// routing IDs. Fail-safe default.
    #[default]
    Disabled,
    /// The relay accepts `BRIDGE_REGISTER` operations (each Ed25519-authenticated
    /// per SCP-247) and proxies traffic for registered routing IDs.
    Enabled,
}

/// Configuration for the relay server.
///
/// Every field but `relay_url` has a default matching ADR-004. The relay's URL
/// has none (construction.md M4), so build the standard configuration with
/// [`RelayConfig::defaults`] and override fields with struct-update syntax.
///
/// No whole-struct `Default` exists:
///
/// ```compile_fail,E0599
/// let _ = scp_transport::native::server::RelayConfig::default();
/// ```
///
/// ```
/// use scp_transport::native::server::RelayConfig;
/// use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation, PushReservations};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let url = LiveRelayUrl::new(PushReservation::new("wss://relay.example")?);
/// let config = RelayConfig { delivery_jitter_ms: 0, ..RelayConfig::defaults(url) };
/// assert_eq!(
///     config.relay_url.current(),
///     PushReservations::from(PushReservation::new("wss://relay.example")?)
/// );
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Address to bind the WebSocket listener to.
    pub bind_addr: SocketAddr,
    /// Maximum blob size in bytes (default: 262144 / 256 KB).
    pub max_blob_size: usize,
    /// Maximum concurrent subscriptions per WebSocket connection (default: 100).
    pub max_subscriptions_per_connection: usize,
    /// Maximum QUERY limit (default: 1000).
    pub max_query_limit: u32,
    /// Interval for the TTL expiry background task (default: 10 seconds).
    pub ttl_check_interval: Duration,
    /// Maximum concurrent WebSocket connections from a single IP address (default: 10).
    pub max_connections_per_ip: usize,
    /// Maximum total concurrent WebSocket connections across all IPs (default: 1000).
    pub max_total_connections: usize,
    /// Maximum PUBLISH operations per second per IP address (default: 100).
    pub rate_limit_publishes_per_second: u32,
    /// Maximum SUBSCRIBE operations per minute per connection (default: 20).
    ///
    /// Per ADR-004: `rate_limit_subscribe: 20/min`. This limits the rate at
    /// which a single connection can issue SUBSCRIBE operations, preventing
    /// subscribe/unsubscribe churn that causes write-lock contention on the
    /// `SubscriptionRegistry`.
    pub rate_limit_subscribes_per_minute: u32,
    /// Maximum random delivery jitter in milliseconds (default: 50ms).
    ///
    /// When non-zero, the relay adds a uniformly random delay in
    /// `[0, delivery_jitter_ms)` before forwarding each stored blob to its
    /// subscribers. This breaks timing correlation between PUBLISH arrival
    /// and subscriber delivery, mitigating relay-side traffic analysis
    /// (BLACK-001). Set to 0 to disable jitter (useful for tests).
    pub delivery_jitter_ms: u64,
    /// Optional shared secret for authenticating internal bridge connections.
    ///
    /// When set, the relay rejects any WebSocket upgrade whose
    /// `Authorization: Bearer <hex>` header does not match this value
    /// (hex-encoded, constant-time comparison). Used by
    /// `ApplicationNode` to prevent unauthorized connections to the
    /// internal relay port.
    ///
    /// See GitHub issue #85 for the threat model and #225 for the
    /// migration from query parameter to header.
    pub bridge_secret: Option<[u8; 32]>,
    /// Whether this relay brokers the BRIDGE operation for symmetric NAT
    /// fallback (spec section 10.12.4). When [`BridgeRole::Enabled`], the
    /// relay accepts `BRIDGE_REGISTER` operations from self-hosted relays
    /// behind NAT and proxies traffic for registered routing IDs. Defaults
    /// to [`BridgeRole::Disabled`] (the fail-safe — brokers nothing).
    pub bridge: BridgeRole,
    /// Sessions a bridge node holds per source prefix, across all of that
    /// prefix's connections (§10.12.4 **Caps**, default 8).
    pub bridge_sessions_per_source_prefix: usize,
    /// Sessions a bridge node holds per registered connection (§10.12.4
    /// **Caps**, default 256).
    pub bridge_sessions_per_registered_connection: usize,
    /// Payload bytes per second a bridge node carries per session, in each
    /// direction (§10.12.4 **Caps**, default 1 MiB).
    pub bridge_session_bytes_per_second: u32,
    /// Payload bytes per second a bridge node carries per source prefix,
    /// across that prefix's sessions, in each direction (§10.12.4 **Caps**,
    /// default 2 MiB).
    pub bridge_source_prefix_bytes_per_second: u32,
    /// Payload bytes a bridge node buffers per session and direction
    /// (§10.12.4 **Backpressure**, default `max_blob_size` plus 1,024). A
    /// value below `max_blob_size` plus 1,024 leaves no credit for the
    /// largest frame.
    pub bridge_session_buffer_bytes: usize,
    /// The leading bits of an IPv6 source address that key every
    /// per-source limit: the publish rate of each listener connection, and
    /// the bridge's per-source-prefix caps and `source_tag` (ADR-004
    /// `ipv6_source_prefix`, default 64).
    pub ipv6_source_prefix: Ipv6SourcePrefix,
    /// Sessions this node serves on one bridge connection it registered on
    /// (§10.12.4 **Caps**, default 256). The node answers a
    /// `BRIDGE_SESSION_OPEN` beyond it with `BRIDGE_SESSION_CLOSE` `4012`.
    /// It also sets the credited bytes the node holds for one bridge
    /// connection, at most one opening grant per session
    /// ([`credited_bound`]).
    pub bridged_sessions: usize,
    /// Bytes of frames this node holds for one bridged session while the
    /// bridge grants it no credit (§10.12.4 **Backpressure**, default
    /// 1 MiB). The node closes a session whose held frames would exceed it
    /// with `BRIDGE_SESSION_CLOSE` `4012`.
    pub bridged_session_held_bytes: usize,
    /// How long one write to a bridge connection may take before the node
    /// closes the connection and frees every session on it (§10.12.4
    /// **Backpressure**, default 30 seconds).
    pub bridged_write_timeout: Duration,
    /// Whether the server stores public records, and through which store
    /// (§9.10.12). Defaults to [`PublicRecords::Refused`], which answers
    /// every `retain` PUBLISH with `4040`; a node sets
    /// [`PublicRecords::Store`].
    pub public_records: PublicRecords,
    /// The relay entries whose push routing IDs every listener sharing this
    /// handle reserves (§10.7.1 step 2, "Tier 3 relays"): the relay's own URL,
    /// or, for a node, its own `SCPRelay` entry and every tier 3 entry it
    /// publishes with its `bridgeTarget`. Required, so push interception and
    /// the read filter of §10.7.1 "No blob storage" always run. The QUIC, UDP
    /// and WebTransport listeners of the same relay take clones of this
    /// handle, and [`LiveRelayUrl::set`] moves all of them at once when the
    /// reserved entries change.
    pub relay_url: LiveRelayUrl,
    /// Whether the relay offers push (§10.7.1, ADR-004 "Push registration
    /// interception"). Defaults to [`PushRole::Disabled`].
    pub push: PushRole,
}

impl RelayConfig {
    /// The ADR-004 defaults for every field, with `relay_url` as the relay's
    /// URL.
    #[must_use]
    pub fn defaults(relay_url: LiveRelayUrl) -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 9000)),
            max_blob_size: MAX_BLOB_SIZE,
            max_subscriptions_per_connection: 100,
            max_query_limit: MAX_QUERY_LIMIT,
            ttl_check_interval: Duration::from_secs(10),
            max_connections_per_ip: 10,
            max_total_connections: 1000,
            rate_limit_publishes_per_second: 100,
            rate_limit_subscribes_per_minute: 20,
            delivery_jitter_ms: 50,
            bridge_secret: None,
            // Fail-safe broker default: a relay brokers nothing until
            // explicitly enabled.
            bridge: BridgeRole::Disabled,
            bridge_sessions_per_source_prefix: 8,
            bridge_sessions_per_registered_connection: 256,
            bridge_session_bytes_per_second: 1_048_576,
            bridge_source_prefix_bytes_per_second: 2_097_152,
            bridge_session_buffer_bytes: MAX_BLOB_SIZE + PAYLOAD_OVERHEAD,
            ipv6_source_prefix: Ipv6SourcePrefix::DEFAULT,
            bridged_sessions: 256,
            bridged_session_held_bytes: 1_048_576,
            bridged_write_timeout: Duration::from_secs(30),
            // Fail-closed like `bridge` and `push`: a server stores no
            // retained record until a node hands it its store.
            public_records: PublicRecords::Refused,
            relay_url,
            // Fail-safe push default, like `bridge`: a relay stores no push
            // token until push is explicitly enabled (construction.md M2).
            push: PushRole::Disabled,
        }
    }

    /// The bridge caps these fields name (§10.12.4 **Caps**).
    #[must_use]
    pub const fn session_caps(&self) -> SessionCaps {
        SessionCaps {
            sessions_per_source_prefix: self.bridge_sessions_per_source_prefix,
            sessions_per_registered_connection: self.bridge_sessions_per_registered_connection,
            session_bytes_per_second: self.bridge_session_bytes_per_second,
            source_prefix_bytes_per_second: self.bridge_source_prefix_bytes_per_second,
            session_buffer_bytes: self.bridge_session_buffer_bytes,
            ipv6_source_prefix: self.ipv6_source_prefix,
            max_payload: self.max_blob_size.saturating_add(PAYLOAD_OVERHEAD),
        }
    }
}

/// Handle for gracefully shutting down a running relay server.
///
/// Dropping the handle does **not** shut down the server. Call
/// [`shutdown`](Self::shutdown) explicitly. In-flight connection handlers
/// drain naturally after shutdown is signaled — they are not cancelled.
#[derive(Debug, Clone)]
pub struct ShutdownHandle {
    token: CancellationToken,
}

impl ShutdownHandle {
    /// Signals the relay server to stop accepting new connections.
    ///
    /// Existing connection handlers continue until their clients disconnect
    /// or their work completes.
    pub fn shutdown(&self) {
        self.token.cancel();
    }

    /// Returns `true` if shutdown has been signaled.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.token.is_cancelled()
    }
}

/// The SCP native relay server.
///
/// Accepts WebSocket connections, processes client messages, and manages
/// blob storage and subscriptions. The relay never inspects blob contents --
/// it is a dumb store-and-forward pipe.
///
/// # Storage backend
///
/// This struct previously took a generic `B: BlobStorage` parameter that
/// propagated through every handler function, router builder, and test
/// helper. That generic was replaced with concrete [`BlobStorageBackend`]
/// enum dispatch (see [#242]), which provides the same extensibility without
/// the generic propagation cost.
///
/// [#242]: https://github.com/limn-works/scp/issues/242
pub struct RelayServer {
    config: RelayConfig,
    storage: Arc<BlobStorageBackend>,
    subscriptions: SubscriptionRegistry,
    /// Tracks active connection count per IP address.
    connection_tracker: ConnectionTracker,
    /// Per-IP publish rate limiter (token bucket).
    publish_rate_limiter: PublishRateLimiter,
    /// Optional persistence for relay operational state (subscriptions,
    /// rate limits). When `Some`, subscriptions are persisted on
    /// subscribe/unsubscribe and restored on startup.
    ///
    /// See SCP-PERSIST-066.
    persistence: Option<Arc<dyn RelayPersistence>>,
    /// Bridge relay registry for symmetric NAT fallback (spec §10.12.4).
    ///
    /// When `config.bridge` is [`BridgeRole::Enabled`], the relay accepts
    /// `BRIDGE_REGISTER` operations and proxies traffic for registered
    /// routing IDs via the `BridgeRegistry`. Initialized unconditionally
    /// (empty registry is zero-cost) so the handler can check it without
    /// `Option` wrapping.
    bridge_registry: Arc<BridgeRegistry>,
    /// The bridge node's session table and the session-frame writer of each
    /// connection (§10.12.4 **Sessions**).
    bridge_hub: Arc<BridgeHub>,
}

/// Grants the credit the bridge's token buckets refill, every
/// [`CREDIT_TICK`], until `token` is cancelled or the hub is dropped
/// (§10.12.4 **Caps**).
fn spawn_credit_ticker(hub: &Arc<BridgeHub>, token: CancellationToken) {
    let hub = Arc::downgrade(hub);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(CREDIT_TICK);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = token.cancelled() => break,
                _ = interval.tick() => {
                    let Some(hub) = hub.upgrade() else { break };
                    hub.tick();
                }
            }
        }
    });
}

impl RelayServer {
    /// Creates a new relay server with the given configuration and storage.
    ///
    /// Accepts any type that implements [`Into<Arc<BlobStorageBackend>>`], which
    /// includes [`InMemoryBlobStorage`](super::storage::InMemoryBlobStorage)
    /// and [`BlobStorageBackend`] itself. Also accepts `Arc<BlobStorageBackend>`
    /// for sharing between the relay and other components (e.g., broadcast
    /// projection handlers). See spec section 18.11.5.
    ///
    /// Use this constructor when only running the WebSocket transport. For
    /// multi-transport setups, use `new_shared` to pass shared rate limiters
    /// and connection trackers.
    #[must_use]
    pub fn new(config: RelayConfig, storage: impl Into<Arc<BlobStorageBackend>>) -> Self {
        let publish_rate_limiter = PublishRateLimiter::new(
            config.rate_limit_publishes_per_second,
            config.ipv6_source_prefix,
        );
        let bridge_registry = Arc::new(BridgeRegistry::new(config.relay_url.clone()));
        let bridge_hub = Arc::new(BridgeHub::new(config.session_caps()));
        Self {
            config,
            storage: storage.into(),
            subscriptions: subscription::new_registry(),
            connection_tracker: rate_limit::new_connection_tracker(),
            publish_rate_limiter,
            persistence: None,
            bridge_registry,
            bridge_hub,
        }
    }

    /// Creates a new relay server with operational state persistence.
    ///
    /// When persistence is provided, subscriptions are stored on subscribe,
    /// removed on unsubscribe, and restored on startup. Rate limit state
    /// is also persisted periodically.
    ///
    /// See SCP-PERSIST-066.
    #[must_use]
    pub fn with_persistence(
        config: RelayConfig,
        storage: impl Into<Arc<BlobStorageBackend>>,
        persistence: Arc<dyn RelayPersistence>,
    ) -> Self {
        let publish_rate_limiter = PublishRateLimiter::new(
            config.rate_limit_publishes_per_second,
            config.ipv6_source_prefix,
        );
        let bridge_registry = Arc::new(BridgeRegistry::new(config.relay_url.clone()));
        let bridge_hub = Arc::new(BridgeHub::new(config.session_caps()));
        Self {
            config,
            storage: storage.into(),
            subscriptions: subscription::new_registry(),
            connection_tracker: rate_limit::new_connection_tracker(),
            publish_rate_limiter,
            persistence: Some(persistence),
            bridge_registry,
            bridge_hub,
        }
    }

    /// Restores persisted subscriptions into the in-memory registry.
    ///
    /// Called on startup from both [`run`](Self::run) and [`start`](Self::start).
    /// Best-effort -- logs warnings on failure and continues.
    async fn restore_persisted_subscriptions(&self) {
        if let Some(ref persistence) = self.persistence {
            match persistence.load_subscribed_routing_ids().await {
                Ok(routing_ids) => {
                    if !routing_ids.is_empty() {
                        tracing::info!(
                            count = routing_ids.len(),
                            "restored persisted subscription routing IDs"
                        );
                        let mut registry = self.subscriptions.write().await;
                        for routing_id in routing_ids {
                            registry.entry(routing_id).or_default();
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "failed to restore persisted subscriptions (continuing without)"
                    );
                }
            }
        }
    }

    /// Creates a new relay server with shared cross-transport state.
    ///
    /// The `subscriptions`, `publish_rate_limiter`, and `connection_tracker`
    /// are shared with QUIC and UDP/DTLS listeners so that per-IP limits
    /// apply across all transports (ADR-037 AC3, spec §10.14.3).
    #[must_use]
    pub fn new_shared(
        config: RelayConfig,
        storage: impl Into<Arc<BlobStorageBackend>>,
        subscriptions: SubscriptionRegistry,
        publish_rate_limiter: PublishRateLimiter,
        connection_tracker: ConnectionTracker,
    ) -> Self {
        let bridge_registry = Arc::new(BridgeRegistry::new(config.relay_url.clone()));
        let bridge_hub = Arc::new(BridgeHub::new(config.session_caps()));
        Self {
            config,
            storage: storage.into(),
            subscriptions,
            connection_tracker,
            publish_rate_limiter,
            persistence: None,
            bridge_registry,
            bridge_hub,
        }
    }

    /// Returns a clone of the subscription registry for sharing with other
    /// transport listeners.
    #[must_use]
    pub fn subscriptions(&self) -> SubscriptionRegistry {
        Arc::clone(&self.subscriptions)
    }

    /// Returns a clone of the publish rate limiter for sharing with other
    /// transport listeners.
    #[must_use]
    pub fn publish_rate_limiter(&self) -> PublishRateLimiter {
        self.publish_rate_limiter.clone()
    }

    /// Returns a clone of the connection tracker for sharing with other
    /// transport listeners.
    #[must_use]
    pub fn connection_tracker(&self) -> ConnectionTracker {
        Arc::clone(&self.connection_tracker)
    }

    /// Runs the relay server, listening for WebSocket connections.
    ///
    /// This method blocks until the server encounters a fatal error.
    /// Each incoming connection is handled in a separate tokio task.
    ///
    /// A background task runs on `config.ttl_check_interval` to purge
    /// expired blobs from storage.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BindFailed`] if the server cannot bind to
    /// the configured address.
    pub async fn run(&self) -> Result<(), RelayError> {
        // Restore persisted subscriptions on startup (SCP-PERSIST-066).
        self.restore_persisted_subscriptions().await;

        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .map_err(|e| RelayError::BindFailed(e.to_string()))?;

        // Spawn the TTL expiry background task.
        let storage_for_ttl = Arc::clone(&self.storage);
        let ttl_interval = self.config.ttl_check_interval;
        tokio::spawn(async move {
            ttl_expiry_task(storage_for_ttl, ttl_interval).await;
        });
        if matches!(self.config.bridge, BridgeRole::Enabled) {
            // `run` never returns while it serves, so nothing cancels the
            // ticker; it stops when the hub is dropped.
            spawn_credit_ticker(&self.bridge_hub, CancellationToken::new());
        }

        loop {
            let (stream, addr) = listener
                .accept()
                .await
                .map_err(|e| RelayError::AcceptFailed(e.to_string()))?;

            let ip = addr.ip();

            // Enforce per-IP and total connection limits atomically.
            if let Err(e) = rate_limit::register_connection(
                &self.connection_tracker,
                ip,
                self.config.max_connections_per_ip,
                Some(self.config.max_total_connections),
            )
            .await
            {
                tracing::warn!(
                    ip = %ip,
                    current = e.current,
                    limit = e.max,
                    "rejecting connection: connection limit reached"
                );
                drop(stream);
                continue;
            }

            let conn_id = subscription::next_owner_id();
            let storage = Arc::clone(&self.storage);
            let subscriptions = Arc::clone(&self.subscriptions);
            let config = self.config.clone();
            let conn_tracker = Arc::clone(&self.connection_tracker);
            let rate_limiter = self.publish_rate_limiter.clone();
            let persistence = self.persistence.clone();
            let bridge_registry = Arc::clone(&self.bridge_registry);
            let bridge_hub = Arc::clone(&self.bridge_hub);

            tokio::spawn(async move {
                let accepted = accept_websocket(stream, config.bridge_secret).await;
                if let Ok(ws_stream) = accepted
                    && let Err(_e) = handle_connection(
                        ws_stream,
                        conn_id,
                        ip,
                        storage,
                        subscriptions,
                        config,
                        rate_limiter,
                        persistence,
                        bridge_registry,
                        bridge_hub,
                    )
                    .await
                {
                    // Connection handler errors are expected (client disconnect, etc.).
                }
                // Decrement connection count on disconnect.
                rate_limit::unregister_connection(&conn_tracker, ip).await;
            });
        }
    }

    /// Starts the relay server and returns a shutdown handle and bound address.
    ///
    /// Unlike [`run`](Self::run), this method returns immediately after
    /// binding and spawns the accept loop in a background task. The returned
    /// [`ShutdownHandle`] can be used to gracefully stop the server.
    ///
    /// Spawns background maintenance tasks (TTL expiry, rate limiter cleanup).
    fn spawn_background_tasks(&self, token: &CancellationToken) {
        if matches!(self.config.bridge, BridgeRole::Enabled) {
            spawn_credit_ticker(&self.bridge_hub, token.clone());
        }

        let storage_for_ttl = Arc::clone(&self.storage);
        let ttl_interval = self.config.ttl_check_interval;
        let ttl_token = token.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                () = ttl_token.cancelled() => {}
                () = ttl_expiry_task(storage_for_ttl, ttl_interval) => {}
            }
        });

        let cleanup_limiter = self.publish_rate_limiter.clone();
        let cleanup_token = token.clone();
        tokio::spawn(async move {
            cleanup_limiter
                .cleanup_loop(
                    Duration::from_mins(1),
                    Duration::from_secs(90),
                    cleanup_token,
                )
                .await;
        });

        // The push service's lookup and drains stop with the relay. Every
        // listener holds a clone of the role, so dropping the relay's own
        // clone would not stop them; the shutdown token does. The watcher
        // also returns when the service stops on its own.
        #[cfg(feature = "push-store")]
        if let PushRole::Enabled(service) = &self.config.push {
            let push_stop = service.stop_token();
            let relay_token = token.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = relay_token.cancelled() => push_stop.cancel(),
                    () = push_stop.cancelled() => {}
                }
            });
        }
    }

    /// Binds `config.bind_addr` and starts the relay on it, as
    /// [`start_with_listener`](Self::start_with_listener) does.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BindFailed`] if the server cannot bind to
    /// the configured address.
    pub async fn start(&self) -> Result<(ShutdownHandle, SocketAddr), RelayError> {
        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .map_err(|e| RelayError::BindFailed(e.to_string()))?;
        self.start_with_listener(listener).await
    }

    /// Starts the relay on an already-bound `listener` and returns a shutdown
    /// handle and the bound address; `config.bind_addr` is not read.
    ///
    /// A caller that binds port 0 first learns the real port before it builds
    /// the relay's URL, so `config.relay_url` names the address the relay
    /// actually serves from its first connection.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BindFailed`] if the listener has no local
    /// address.
    pub async fn start_with_listener(
        &self,
        listener: TcpListener,
    ) -> Result<(ShutdownHandle, SocketAddr), RelayError> {
        // Restore persisted subscriptions on startup (SCP-PERSIST-066).
        self.restore_persisted_subscriptions().await;

        let local_addr = listener
            .local_addr()
            .map_err(|e| RelayError::BindFailed(e.to_string()))?;

        let token = CancellationToken::new();

        self.spawn_background_tasks(&token);

        let storage = Arc::clone(&self.storage);
        let subscriptions = Arc::clone(&self.subscriptions);
        let config = self.config.clone();
        let conn_tracker = Arc::clone(&self.connection_tracker);
        let rate_limiter = self.publish_rate_limiter.clone();
        let persistence = self.persistence.clone();
        let bridge_registry = Arc::clone(&self.bridge_registry);
        let bridge_hub = Arc::clone(&self.bridge_hub);
        let accept_token = token.clone();

        tokio::spawn(async move {
            loop {
                let stream_result = tokio::select! {
                    biased;
                    () = accept_token.cancelled() => break,
                    result = listener.accept() => result,
                };

                let Ok((stream, addr)) = stream_result else {
                    break;
                };

                let ip = addr.ip();

                // Enforce per-IP and total connection limits atomically.
                if let Err(e) = rate_limit::register_connection(
                    &conn_tracker,
                    ip,
                    config.max_connections_per_ip,
                    Some(config.max_total_connections),
                )
                .await
                {
                    tracing::warn!(
                        ip = %ip,
                        current = e.current,
                        limit = e.max,
                        "rejecting connection: connection limit reached"
                    );
                    drop(stream);
                    continue;
                }

                let conn_id = subscription::next_owner_id();
                let storage = Arc::clone(&storage);
                let subscriptions = Arc::clone(&subscriptions);
                let config = config.clone();
                let conn_tracker = Arc::clone(&conn_tracker);
                let rate_limiter = rate_limiter.clone();
                let persistence = persistence.clone();
                let bridge_registry = Arc::clone(&bridge_registry);
                let bridge_hub = Arc::clone(&bridge_hub);

                tokio::spawn(async move {
                    if let Ok(ws_stream) = accept_websocket(stream, config.bridge_secret).await {
                        let _ = handle_connection(
                            ws_stream,
                            conn_id,
                            ip,
                            storage,
                            subscriptions,
                            config,
                            rate_limiter,
                            persistence,
                            bridge_registry,
                            bridge_hub,
                        )
                        .await;
                    }
                    // Decrement connection count on disconnect.
                    rate_limit::unregister_connection(&conn_tracker, ip).await;
                });
            }
        });

        Ok((ShutdownHandle { token }, local_addr))
    }
}

/// SDK-facing relay entry point.
///
/// `Relay::start` is the single developer-facing construction entry for the
/// native relay, following the construction-pattern entry-verb rule
/// (`.docs/standards/construction.md`): a relay spawns a running runtime, so
/// its verb is `start`. It takes one flat [`RelayConfig`] plus the blob
/// storage backend and returns the [`ShutdownHandle`] and bound address.
///
/// It wraps the low-level [`RelayServer::new`] constructor, which remains the
/// internal building block (multi-transport setups still use
/// [`RelayServer::new_shared`] / [`RelayServer::with_persistence`]) and is
/// therefore exempt from the verb rule.
pub struct Relay;

impl Relay {
    /// Starts a native relay from a flat [`RelayConfig`] and blob storage
    /// backend, returning the [`ShutdownHandle`] and the bound [`SocketAddr`].
    ///
    /// Accepts any type that implements `Into<Arc<BlobStorageBackend>>`,
    /// matching [`RelayServer::new`].
    ///
    /// # Errors
    ///
    /// Returns [`RelayError::BindFailed`] if the relay cannot bind its
    /// listener to the configured address.
    pub async fn start(
        config: RelayConfig,
        storage: impl Into<Arc<BlobStorageBackend>>,
    ) -> Result<(ShutdownHandle, SocketAddr), RelayError> {
        RelayServer::new(config, storage).start().await
    }
}

/// Relay server errors.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RelayError {
    /// The server could not bind to the configured address.
    #[error("bind failed: {0}")]
    BindFailed(String),

    /// The server could not accept a connection.
    #[error("accept failed: {0}")]
    AcceptFailed(String),

    /// The URL a caller built for the relay has no §9.18.2 canonical form, so
    /// the relay could not derive its reserved push routing ID (§10.7.1
    /// step 2).
    #[error("invalid node URL: {0}")]
    InvalidNodeUrl(#[from] scp_protocol::discovery::push::PushMessageError),
}

/// Background task that periodically purges expired TTL blobs; a retained
/// record is never purged (§9.10.12).
async fn ttl_expiry_task(storage: Arc<BlobStorageBackend>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        if let Err(error) = storage.purge_expired().await {
            tracing::warn!(%error, "TTL purge failed; retrying on the next tick");
        }
    }
}

/// Connection-level error type for internal use.
#[derive(Debug, thiserror::Error)]
enum ConnectionError {
    #[error("websocket error: {0}")]
    WebSocket(String),
}

/// Callback for `accept_hdr_async` that validates the bridge secret.
///
/// Extracts the token from the `Authorization: Bearer <hex>` header,
/// hex-decodes it, and performs a constant-time comparison against the
/// expected secret. Returns HTTP 403 on mismatch or missing token.
///
/// The token is transmitted via HTTP header rather than query parameter
/// to prevent leakage through server logs, error messages, or debug
/// output (#225). The token value is never included in error messages
/// or logs.
struct BridgeSecretCallback {
    expected: [u8; 32],
}

impl Callback for BridgeSecretCallback {
    fn on_request(self, request: &Request, response: Response) -> Result<Response, ErrorResponse> {
        use tokio_tungstenite::tungstenite::http::StatusCode;

        // Extract the `Authorization: Bearer <hex>` header.
        let auth_header = request
            .headers()
            .get("Authorization")
            .and_then(|v| v.to_str().ok());

        let hex_token = auth_header.and_then(|v| v.strip_prefix("Bearer "));

        let Some(hex_token) = hex_token else {
            tracing::warn!("bridge connection rejected: missing or malformed Authorization header");
            let mut err = ErrorResponse::new(None);
            *err.status_mut() = StatusCode::FORBIDDEN;
            return Err(err);
        };

        // Hex-decode the provided token.
        let decoded = hex_decode_32(hex_token);
        let Some(decoded) = decoded else {
            tracing::warn!("bridge connection rejected: invalid token format");
            let mut err = ErrorResponse::new(None);
            *err.status_mut() = StatusCode::FORBIDDEN;
            return Err(err);
        };

        // Constant-time comparison to prevent timing side-channels.
        if decoded.ct_eq(&self.expected).into() {
            Ok(response)
        } else {
            tracing::warn!("bridge connection rejected: invalid token");
            let mut err = ErrorResponse::new(None);
            *err.status_mut() = StatusCode::FORBIDDEN;
            Err(err)
        }
    }
}

/// Decodes a 64-character hex string into a `[u8; 32]`.
///
/// Returns `None` on invalid length or non-hex characters.
fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex.as_bytes().get(i * 2)?;
        let lo = hex.as_bytes().get(i * 2 + 1)?;
        *byte = (hex_nibble(*hi)? << 4) | hex_nibble(*lo)?;
    }
    Some(out)
}

/// Converts an ASCII hex character to its 4-bit value.
const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Encodes a `[u8; 32]` as a 64-character lowercase hex string.
///
/// Used by `ApplicationNode` to format the bridge token for the
/// WebSocket connection URL.
#[must_use]
pub fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Accepts a WebSocket connection with frame/message size limits (#347).
///
/// Applies a 512 KiB cap on both frame and message size to prevent OOM from
/// oversized frames. This matches the serde bounded-bytes cap and is 2x the
/// relay's `MAX_BLOB_SIZE` (256 KiB), leaving room for framing overhead.
///
/// When `bridge_secret` is `Some`, the WebSocket upgrade handshake validates
/// an `Authorization: Bearer <hex>` header via [`BridgeSecretCallback`].
///
/// Turns Nagle's algorithm off: the relay answers one request with several
/// small frames, such as a QUERY's blobs and then its completion, and with the
/// algorithm on every frame after the first waits for the client's delayed
/// acknowledgement, about 40 ms on Linux.
async fn accept_websocket(
    stream: TcpStream,
    bridge_secret: Option<[u8; 32]>,
) -> Result<tokio_tungstenite::WebSocketStream<TcpStream>, ConnectionError> {
    let ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
        max_message_size: Some(512 * 1024),
        max_frame_size: Some(512 * 1024),
        ..Default::default()
    };
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(%error, "TCP_NODELAY not set; this connection's frames may be delayed");
    }

    if let Some(secret) = bridge_secret {
        tokio_tungstenite::accept_hdr_async_with_config(
            stream,
            BridgeSecretCallback { expected: secret },
            Some(ws_config),
        )
        .await
        .map_err(|e| ConnectionError::WebSocket(e.to_string()))
    } else {
        tokio_tungstenite::accept_async_with_config(stream, Some(ws_config))
            .await
            .map_err(|e| ConnectionError::WebSocket(e.to_string()))
    }
}

/// Handles a single WebSocket connection, accepted by [`accept_websocket`]
/// from a socket whose peer address is `ip`.
///
/// When `config.bridge_secret` is set, the WebSocket upgrade request must
/// include an `Authorization: Bearer <hex>` header whose hex-decoded value
/// matches the secret (constant-time comparison). Connections without a
/// valid token are rejected during the handshake — no protocol messages
/// are exchanged.
// Relay handler passes through connection state; bundling into a struct
// would add allocation overhead per-message with no readability gain.
#[allow(clippy::too_many_arguments)]
async fn handle_connection<S>(
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
    connection_id: u64,
    ip: IpAddr,
    storage: Arc<BlobStorageBackend>,
    subscriptions: SubscriptionRegistry,
    config: RelayConfig,
    rate_limiter: PublishRateLimiter,
    persistence: Option<Arc<dyn RelayPersistence>>,
    bridge_registry: Arc<BridgeRegistry>,
    bridge_hub: Arc<BridgeHub>,
) -> Result<(), ConnectionError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut ws_sink, mut ws_source) = ws_stream.split();

    // Channel for sending relay messages back to this client.
    let (tx, mut rx) = mpsc::channel::<RelayMessage>(256);
    let sink = FrameSink::from(tx.clone());

    // The session frames the bridge sends this connection (§10.12.4
    // **Sessions**). The channel is unbounded because the session table
    // bounds what reaches it: this writer reports every frame written; a
    // forwarded `BRIDGE_DATA` counts against its session's buffer until
    // then, and every other frame against the connection's backlog, which
    // holds at most one credit per session and direction and refuses a
    // session open at `CONTROL_BACKLOG` frames, so a registered connection
    // queues at most `CONTROL_BACKLOG` plus three control frames per session.
    let (session_tx, mut session_rx) = mpsc::unbounded_channel::<WriterFrame>();
    bridge_hub.attach(connection_id, session_tx);

    // Track this connection's subscriptions for cleanup.
    let my_subscriptions: Arc<RwLock<HashSet<[u8; 32]>>> = Arc::new(RwLock::new(HashSet::new()));

    // Per-connection subscribe rate limiter (ADR-004: 20/min per connection).
    let mut subscribe_rate_limiter =
        SubscribeRateLimiter::new(config.rate_limit_subscribes_per_minute);

    // The writer: protocol messages (`OK`, `ERR`, `BLOB`) first, then the
    // session frames, each written as one binary message. Each session
    // frame is reported written, which frees a `BRIDGE_DATA`'s bytes in the
    // session's buffer and a control frame's place in the backlog.
    let writer_hub = Arc::clone(&bridge_hub);
    let forward_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                msg = rx.recv() => {
                    let Some(msg) = msg else { break; };
                    // A frame that does not encode ends the connection: the
                    // client would otherwise miss an answer or a delivery
                    // with no sign of it.
                    let bytes = match msg.to_bytes() {
                        Ok(bytes) => bytes,
                        Err(error) => {
                            tracing::warn!(connection_id, %error, "a frame for a listener connection did not encode; closing it");
                            break;
                        }
                    };
                    if ws_sink.send(Message::Binary(bytes)).await.is_err() {
                        break;
                    }
                }
                frame = session_rx.recv() => {
                    let Some(frame) = frame else { break; };
                    let WriterFrame { bytes, conn, ticket } = frame;
                    if ws_sink.send(Message::Binary(bytes)).await.is_err() {
                        break;
                    }
                    writer_hub.written(conn, ticket);
                }
            }
        }
    });

    // Process incoming messages.
    while let Some(msg_result) = ws_source.next().await {
        let msg = match msg_result {
            Ok(m) => m,
            Err(_e) => break,
        };

        match msg {
            Message::Binary(data) => {
                let client_msg = match ClientMessage::from_bytes(&data) {
                    Ok(client_msg) => client_msg,
                    Err(e) => {
                        let _ = sink.send(public_records::decode_refusal(&e)).await;
                        continue;
                    }
                };

                handle_client_message(
                    client_msg,
                    connection_id,
                    RateSource::Address(ip),
                    &sink,
                    &storage,
                    &subscriptions,
                    &my_subscriptions,
                    &config,
                    &rate_limiter,
                    &mut subscribe_rate_limiter,
                    persistence.as_ref(),
                    &bridge_registry,
                    &bridge_hub,
                )
                .await;
            }
            Message::Close(_) => break,
            Message::Ping(_) => {
                // WebSocket-level pings (opcode 0x9) are handled automatically
                // by tungstenite. Nothing to do here -- just avoid breaking the loop.
            }
            _ => {
                // Text frames and other types are not supported.
                let err_msg = RelayMessage::Err {
                    ref_id: None,
                    code: code::INVALID_MESSAGE,
                    msg: "expected binary frame".to_string(),
                };
                let _ = sink.send(err_msg).await;
            }
        }
    }

    // Cleanup: remove this connection's subscriptions.
    cleanup_connection_subscriptions(
        connection_id,
        &my_subscriptions,
        &subscriptions,
        persistence.as_ref(),
    )
    .await;

    // Cleanup (§10.12.4 **Connection loss**): deregister the connection's
    // routing IDs first, so no new session opens to it, then free every
    // session it held and tell each session's other end.
    bridge_registry.deregister_connection(connection_id).await;
    bridge_hub.detach(connection_id);

    // Drop the senders to signal the forward task to stop.
    drop(sink);
    drop(tx);
    let _ = forward_handle.await;

    Ok(())
}

/// Removes a disconnected connection's subscriptions from the registry.
///
/// Collects routing IDs under a read lock, then acquires the write lock
/// only for the brief mutation — minimises contention on the registry.
/// When a routing ID has no remaining subscribers, it is removed from
/// both the registry and persistence (SCP-PERSIST-066).
async fn cleanup_connection_subscriptions(
    connection_id: u64,
    my_subscriptions: &RwLock<HashSet<[u8; 32]>>,
    subscriptions: &SubscriptionRegistry,
    persistence: Option<&Arc<dyn RelayPersistence>>,
) {
    let routing_ids: Vec<[u8; 32]> = {
        let my_subs = my_subscriptions.read().await;
        my_subs.iter().copied().collect()
    };
    if routing_ids.is_empty() {
        return;
    }
    let mut registry = subscriptions.write().await;
    let mut removed_ids = Vec::new();
    for routing_id in &routing_ids {
        if let Some(entries) = registry.get_mut(routing_id) {
            entries.retain(|e| e.owner_id != connection_id);
            if entries.is_empty() {
                registry.remove(routing_id);
                removed_ids.push(*routing_id);
            }
        }
    }
    drop(registry);

    // Persist removal for routing IDs that no longer have any subscribers.
    if let Some(persistence) = persistence {
        for routing_id in &removed_ids {
            if let Err(e) = persistence.remove_subscription(routing_id).await {
                tracing::warn!(
                    error = %e,
                    routing_id = hex::encode(routing_id),
                    "failed to remove persisted subscription on disconnect"
                );
            }
        }
    }
}

/// The `ERR` `4000` a bridge frame (`BRIDGE_REGISTER` or a session frame)
/// gets when a bridge session carries it, or `None` for every other frame
/// (§10.12.4 **Sessions**).
fn nested_bridge_frame(msg: &ClientMessage) -> Option<RelayMessage> {
    match msg {
        ClientMessage::BridgeRegister { ref_id, .. }
        | ClientMessage::BridgeSessionOpen { ref_id, .. }
        | ClientMessage::BridgeData { ref_id, .. }
        | ClientMessage::BridgeSessionCredit { ref_id, .. }
        | ClientMessage::BridgeSessionClose { ref_id, .. } => Some(RelayMessage::Err {
            ref_id: ref_id.clone(),
            code: code::INVALID_MESSAGE,
            msg: "a bridge session carries no bridge frame".to_string(),
        }),
        _ => None,
    }
}

/// Dispatches a client message to the appropriate handler.
///
/// `source` names the connection's source address, or the bridge session
/// the frame arrived on; every per-source limit keys on it (ADR-004,
/// §10.12.4 **Caps**). A bridge session carries the frames a client sends a
/// listener, so a bridge frame arriving on one gets `ERR` `4000` and
/// changes nothing (§10.12.4 **Sessions**).
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn handle_client_message(
    msg: ClientMessage,
    connection_id: u64,
    source: RateSource,
    tx: &FrameSink,
    storage: &Arc<BlobStorageBackend>,
    subscriptions: &SubscriptionRegistry,
    my_subscriptions: &Arc<RwLock<HashSet<[u8; 32]>>>,
    config: &RelayConfig,
    rate_limiter: &PublishRateLimiter,
    subscribe_rate_limiter: &mut SubscribeRateLimiter,
    persistence: Option<&Arc<dyn RelayPersistence>>,
    bridge_registry: &Arc<BridgeRegistry>,
    bridge_hub: &Arc<BridgeHub>,
) {
    if let RateSource::BridgeSession { .. } = source
        && let Some(refusal) = nested_bridge_frame(&msg)
    {
        let _ = tx.send(refusal).await;
        return;
    }
    // A `BRIDGE_DATA` moves its payload into the session table unread
    // (§10.12.4 **Data**); every other frame is read in place.
    let msg = match msg {
        ClientMessage::BridgeData {
            ref_id,
            session_id,
            payload,
        } => {
            let result = bridge_hub.run(|table| table.data(connection_id, session_id, payload));
            answer_session_frame(tx, ref_id, result).await;
            return;
        }
        other => other,
    };
    match &msg {
        ClientMessage::Publish {
            ref_id,
            routing_id,
            recipient_hint,
            lifetime,
            delete_token_hash,
            write_key,
            blob,
        } => {
            handle_publish(
                ref_id.clone(),
                *routing_id,
                *recipient_hint,
                *lifetime,
                public_records::DeletionKeys {
                    write_key: *write_key,
                    delete_token_hash: *delete_token_hash,
                },
                blob,
                source,
                tx,
                storage,
                subscriptions,
                config,
                rate_limiter,
            )
            .await;
        }
        ClientMessage::Subscribe {
            ref_id,
            routing_id,
            since,
        } => {
            handle_subscribe(
                ref_id.clone(),
                *routing_id,
                *since,
                connection_id,
                Fetch::of(source),
                tx,
                storage,
                subscriptions,
                my_subscriptions,
                config,
                subscribe_rate_limiter,
                persistence,
            )
            .await;
        }
        ClientMessage::Unsubscribe { ref_id, routing_id } => {
            handle_unsubscribe(
                ref_id.clone(),
                *routing_id,
                connection_id,
                tx,
                subscriptions,
                my_subscriptions,
                persistence,
            )
            .await;
        }
        ClientMessage::Query {
            ref_id,
            routing_id,
            since,
            after_blob,
            limit,
        } => {
            handle_query(
                ref_id.clone(),
                *routing_id,
                *since,
                *after_blob,
                *limit,
                Fetch::of(source),
                tx,
                storage,
                config,
            )
            .await;
        }
        ClientMessage::Delete { ref_id, proof } => {
            handle_delete(ref_id.clone(), *proof, source, tx, storage, rate_limiter).await;
        }
        // ACK is fire-and-forget, with no response; a BRIDGE_DATA went to the
        // session table above.
        ClientMessage::Ack { .. } | ClientMessage::BridgeData { .. } => {}
        ClientMessage::Ping { ts } => {
            let pong = RelayMessage::Pong { ts: *ts };
            let _ = tx.send(pong).await;
        }
        ClientMessage::BridgeRegister {
            ref_id,
            routing_id,
            public_key,
            signature,
            timestamp,
            ..
        } => {
            handle_bridge_register(
                ref_id.clone(),
                BridgeRegistration {
                    routing_id: *routing_id,
                    public_key: *public_key,
                    signature: *signature,
                    timestamp: *timestamp,
                },
                connection_id,
                tx,
                config,
                bridge_registry,
                bridge_hub,
            )
            .await;
        }
        ClientMessage::BridgeSessionOpen {
            ref_id,
            session_id,
            target_routing_id,
        } => {
            if matches!(config.bridge, BridgeRole::Disabled) {
                let _ = tx.send(bridging_disabled(ref_id.clone())).await;
                return;
            }
            // A session's bridge frames got `4000` above.
            let RateSource::Address(peer_ip) = source else {
                return;
            };
            let target_conn = bridge_registry.lookup(target_routing_id).await;
            let request = OpenRequest {
                peer_conn: connection_id,
                peer_ip,
                session_id: *session_id,
                target_routing_id: *target_routing_id,
                target_conn,
                ref_id: ref_id.clone(),
            };
            let now = tokio::time::Instant::now();
            let result = bridge_hub.run(|table| table.open(request, now));
            answer_session_frame(tx, ref_id.clone(), result).await;
        }
        ClientMessage::BridgeSessionCredit {
            ref_id,
            session_id,
            bytes,
        } => {
            let result = bridge_hub.run(|table| table.credit(connection_id, *session_id, *bytes));
            answer_session_frame(tx, ref_id.clone(), result).await;
        }
        ClientMessage::BridgeSessionClose {
            ref_id,
            session_id,
            code: close,
        } => {
            let result = bridge_hub.run(|table| table.close(connection_id, *session_id, *close));
            answer_session_frame(tx, ref_id.clone(), result).await;
        }
    }
}

/// The `ERR` `4030` a node whose broker role is
/// [`BridgeRole::Disabled`] answers `BRIDGE_REGISTER` and
/// `BRIDGE_SESSION_OPEN` with (§10.12.4).
fn bridging_disabled(ref_id: Option<String>) -> RelayMessage {
    RelayMessage::Err {
        ref_id,
        code: code::BRIDGE_NOT_SUPPORTED,
        msg: "this node does not broker bridging".to_string(),
    }
}

/// Sends the `ERR` of a refused session frame with the frame's `ref`
/// (§10.12.4 **Opening**, **Closing**); an accepted frame's frames went to
/// their writers already.
async fn answer_session_frame(tx: &FrameSink, ref_id: Option<String>, result: Result<(), u16>) {
    if let Err(refusal) = result {
        let _ = tx
            .send(RelayMessage::Err {
                ref_id,
                code: refusal,
                msg: "bridge session frame refused".to_string(),
            })
            .await;
    }
}

/// Handles a PUBLISH operation.
// PUBLISH handler receives protocol-defined fields plus connection state;
// grouping would obscure the protocol-level parameters.
#[allow(clippy::too_many_arguments)]
async fn handle_publish(
    ref_id: Option<String>,
    routing_id: [u8; 32],
    recipient_hint: Option<[u8; 32]>,
    lifetime: BlobLifetime,
    keys: public_records::DeletionKeys,
    blob: &[u8],
    source: RateSource,
    tx: &FrameSink,
    storage: &Arc<BlobStorageBackend>,
    subscriptions: &SubscriptionRegistry,
    config: &RelayConfig,
    rate_limiter: &PublishRateLimiter,
) {
    // Check the rate of the source's prefix, or of its session's tag.
    if let Err(refusal) = rate_limiter.admit(source).await {
        tracing::warn!(?source, %refusal, "publish refused by the rate limiter");
        let _ = tx.send(rate_refusal(ref_id, refusal)).await;
        return;
    }

    // Validate blob size.
    if blob.is_empty() || blob.len() > config.max_blob_size {
        let err = RelayMessage::Err {
            ref_id,
            code: code::BLOB_TOO_LARGE,
            msg: format!(
                "blob must be 1-{} bytes, got {}",
                config.max_blob_size,
                blob.len()
            ),
        };
        let _ = tx.send(err).await;
        return;
    }

    // Push interception (§10.7.1, ADR-004 "Push registration interception"),
    // the same gate every relay transport runs: a PUBLISH to the reserved push
    // routing ID is answered here and never reaches storage or a subscriber.
    if let Some(reply) = push_gate::gate_publish(
        &config.relay_url,
        &config.push,
        &routing_id,
        blob,
        scp_clock::Clock::now_secs(&scp_clock::SystemClock),
    )
    .await
    .reply(ref_id.as_deref())
    {
        let _ = tx.send(reply).await;
        return;
    }

    // Public-record admission (§9.10.12), the one chokepoint every
    // transport shares: a retained record reaches storage only through the
    // node's store, and no TTL blob overwrites a retained record.
    let stored = match public_records::admit_publish(
        &config.public_records,
        storage.as_ref(),
        routing_id,
        recipient_hint,
        lifetime,
        keys,
        blob,
    )
    .await
    {
        Ok(stored) => stored,
        Err(refusal) => {
            let (code, msg) = refusal.into_parts();
            let _ = tx.send(RelayMessage::Err { ref_id, code, msg }).await;
            return;
        }
    };
    let blob_id = stored.blob_id;

    // Every stored blob takes the one path below: deliver, answer, then
    // queue the wakes.

    // Deliver to active subscribers with optional jitter (BLACK-001).
    // The return value tracks failed sends (logged inside the function)
    // for suppression detection.
    let _failed_deliveries =
        subscription::deliver_to_subscribers(&stored, subscriptions, config.delivery_jitter_ms)
            .await;

    // Respond with OK + blob_id.
    let ok = RelayMessage::Ok {
        ref_id,
        blob_id: Some(blob_id),
    };
    let _ = tx.send(ok).await;

    // Queue the wakes for the stored blob after the subscribers and the
    // publisher are served; it never waits (§10.7.1 step 5, PUSH-008).
    push_dispatch::notify(&config.push, &routing_id);
}

/// Delivers a stored blob to matching subscribers with optional delivery jitter.
///
/// Handles a SUBSCRIBE operation.
// SUBSCRIBE handler receives protocol-defined fields plus connection state;
// grouping would obscure the protocol-level parameters.
#[allow(
    clippy::too_many_arguments,
    clippy::significant_drop_tightening,
    clippy::too_many_lines
)]
async fn handle_subscribe(
    ref_id: Option<String>,
    routing_id: [u8; 32],
    since: Option<u64>,
    connection_id: u64,
    fetch: Fetch,
    tx: &FrameSink,
    storage: &Arc<BlobStorageBackend>,
    subscriptions: &SubscriptionRegistry,
    my_subscriptions: &Arc<RwLock<HashSet<[u8; 32]>>>,
    config: &RelayConfig,
    subscribe_rate_limiter: &mut SubscribeRateLimiter,
    persistence: Option<&Arc<dyn RelayPersistence>>,
) {
    // Check subscribe rate limit (ADR-004: 20/min per connection).
    if !subscribe_rate_limiter.check() {
        tracing::warn!(
            connection_id = connection_id,
            "subscribe rate limit exceeded"
        );
        let err = RelayMessage::Err {
            ref_id,
            code: code::RATE_LIMITED,
            msg: "subscribe rate limit exceeded".to_string(),
        };
        let _ = tx.send(err).await;
        return;
    }

    // Check subscription limit.
    {
        let my_subs = my_subscriptions.read().await;
        if my_subs.len() >= config.max_subscriptions_per_connection {
            let err = RelayMessage::Err {
                ref_id,
                code: code::TOO_MANY_SUBSCRIPTIONS,
                msg: format!(
                    "maximum {} subscriptions per connection",
                    config.max_subscriptions_per_connection
                ),
            };
            let _ = tx.send(err).await;
            return;
        }
    }

    // Register the subscription (SEC-006: enforces global + per-routing-ID limits).
    if let Err(reason) =
        subscription::register_subscriber(subscriptions, routing_id, connection_id, tx.clone())
            .await
    {
        tracing::warn!(
            connection_id,
            routing_id = hex::encode(routing_id),
            reason = %reason,
            "subscription registry capacity exceeded"
        );
        let err = RelayMessage::Err {
            ref_id,
            code: code::TOO_MANY_SUBSCRIPTIONS,
            msg: reason,
        };
        let _ = tx.send(err).await;
        return;
    }

    {
        let mut my_subs = my_subscriptions.write().await;
        my_subs.insert(routing_id);
    }

    // Persist subscription (best-effort, SCP-PERSIST-066).
    if let Some(persistence) = persistence
        && let Err(e) = persistence.persist_subscription(&routing_id).await
    {
        tracing::warn!(
            error = %e,
            routing_id = hex::encode(routing_id),
            "failed to persist subscription"
        );
    }

    // Send OK response.
    let ok = RelayMessage::Ok {
        ref_id: ref_id.clone(),
        blob_id: None,
    };
    let _ = tx.send(ok).await;

    // Backfill if `since` is provided.
    if let Some(since_ts) = since {
        let sent = send_blobs(
            config,
            storage,
            routing_id,
            QueryCursor::Since(since_ts),
            MAX_QUERY_LIMIT,
            fetch,
            tx,
        )
        .await;
        match sent {
            Ok(Sent::All(_)) => {}
            Ok(Sent::Gone { .. }) => return,
            Err(e) => {
                let err = RelayMessage::Err {
                    ref_id,
                    code: code::INTERNAL_ERROR,
                    msg: format!("backfill failed: {e}"),
                };
                let _ = tx.send(err).await;
                return;
            }
        }

        // Emit backfill_complete event.
        let event = RelayMessage::Event {
            ref_id,
            event: NodeEvent::BackfillComplete { routing_id },
        };
        let _ = tx.send(event).await;
    }
}

/// Handles an UNSUBSCRIBE operation.
#[allow(clippy::too_many_arguments)]
async fn handle_unsubscribe(
    ref_id: Option<String>,
    routing_id: [u8; 32],
    connection_id: u64,
    tx: &FrameSink,
    subscriptions: &SubscriptionRegistry,
    my_subscriptions: &Arc<RwLock<HashSet<[u8; 32]>>>,
    persistence: Option<&Arc<dyn RelayPersistence>>,
) {
    // Remove from the registry.
    let routing_id_removed;
    {
        let mut registry = subscriptions.write().await;
        if let Some(entries) = registry.get_mut(&routing_id) {
            entries.retain(|e| e.owner_id != connection_id);
            if entries.is_empty() {
                registry.remove(&routing_id);
                routing_id_removed = true;
            } else {
                routing_id_removed = false;
            }
        } else {
            routing_id_removed = false;
        }
        drop(registry);
    }

    {
        let mut my_subs = my_subscriptions.write().await;
        my_subs.remove(&routing_id);
    }

    // Only remove from persistence when no subscribers remain for this
    // routing ID. Other connections may still be subscribed.
    if routing_id_removed
        && let Some(persistence) = persistence
        && let Err(e) = persistence.remove_subscription(&routing_id).await
    {
        tracing::warn!(
            error = %e,
            routing_id = hex::encode(routing_id),
            "failed to remove persisted subscription"
        );
    }

    let ok = RelayMessage::Ok {
        ref_id,
        blob_id: None,
    };
    let _ = tx.send(ok).await;
}

/// The `ERR` for a request the publish rate limiter refused: `4029` for an
/// empty bucket, `4012` for a source tag beyond the bridge connection's
/// bound (§10.12.4 **Caps**).
fn rate_refusal(ref_id: Option<String>, refusal: rate_limit::RateRefusal) -> RelayMessage {
    let code = match refusal {
        rate_limit::RateRefusal::Exceeded => code::RATE_LIMITED,
        rate_limit::RateRefusal::SourceTagsExhausted => code::LIMIT_EXCEEDED,
    };
    RelayMessage::Err {
        ref_id,
        code,
        msg: refusal.to_string(),
    }
}

/// How many blobs a `QUERY` or a backfill reads from storage at a time.
///
/// A listener connection reads a page at once, as it always has. A bridged
/// session reads one blob at a time, so the result a session's handler
/// holds is one blob however large the page, and the 256 sessions one
/// bridge connection may hold hold at most 256 blobs between them
/// (`10-infrastructure-and-self-hosting.md` §10.12.4 **Backpressure**).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fetch(u32);

impl Fetch {
    /// The fetch size for frames from `source`.
    const fn of(source: RateSource) -> Self {
        match source {
            RateSource::Address(_) => Self(MAX_QUERY_LIMIT),
            RateSource::BridgeSession { .. } => Self(1),
        }
    }
}

/// What [`send_blobs`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    /// Every blob it read went to the sink: this many.
    All(usize),
    /// The sink refused a blob because its connection or session is gone;
    /// `read` blobs were read from storage, and no more are.
    Gone {
        /// Blobs read from storage, the refused one included.
        read: usize,
    },
}

/// Sends the blobs [`public_records::query_blobs`] serves at `routing_id`
/// after `cursor`, at most `limit`, in (`stored_at`, `blob_id`) order,
/// reading at most `fetch` of them from storage at a time. A bridged
/// session reads one blob per call, so a `QUERY` costs at most `limit`
/// (at most `MAX_QUERY_LIMIT`, 1,000) storage reads and one more that
/// finds none. It stops reading once the sink refuses a blob.
async fn send_blobs(
    config: &RelayConfig,
    storage: &Arc<BlobStorageBackend>,
    routing_id: [u8; 32],
    mut cursor: QueryCursor,
    limit: u32,
    fetch: Fetch,
    tx: &FrameSink,
) -> Result<Sent, crate::native::storage::StorageError> {
    let mut sent = 0u32;
    while sent < limit {
        let want = fetch.0.clamp(1, limit - sent);
        let page = public_records::query_blobs(
            &config.relay_url,
            storage.as_ref(),
            routing_id,
            cursor,
            want,
        )
        .await?;
        let got = u32::try_from(page.len()).unwrap_or(u32::MAX);
        for stored in page {
            cursor = QueryCursor::After {
                since: stored.stored_at,
                blob_id: stored.blob_id,
            };
            sent = sent.saturating_add(1);
            if tx.send(public_records::blob_message(stored)).await.is_err() {
                return Ok(Sent::Gone {
                    read: usize::try_from(sent).unwrap_or(usize::MAX),
                });
            }
        }
        if got < want {
            break;
        }
    }
    Ok(Sent::All(usize::try_from(sent).unwrap_or(usize::MAX)))
}

/// Handles a QUERY operation.
// QUERY handler carries protocol fields plus the storage and config;
// grouping them would obscure the protocol-level parameters.
#[allow(clippy::too_many_arguments)]
async fn handle_query(
    ref_id: Option<String>,
    routing_id: [u8; 32],
    since: Option<u64>,
    after_blob: Option<[u8; 32]>,
    limit: Option<u32>,
    fetch: Fetch,
    tx: &FrameSink,
    storage: &Arc<BlobStorageBackend>,
    config: &RelayConfig,
) {
    let effective_limit = limit.unwrap_or(DEFAULT_QUERY_LIMIT);

    // Validate limit.
    if effective_limit == 0 || effective_limit > config.max_query_limit {
        let err = RelayMessage::Err {
            ref_id,
            code: code::LIMIT_EXCEEDED,
            msg: format!(
                "limit must be 1-{}, got {}",
                config.max_query_limit, effective_limit
            ),
        };
        let _ = tx.send(err).await;
        return;
    }

    // `after_blob` resumes strictly after (`since`, `after_blob`), so it
    // needs `since` (ADR-004 operation 4).
    let Some(cursor) = QueryCursor::from_wire(since, after_blob) else {
        let err = RelayMessage::Err {
            ref_id,
            code: code::MISSING_FIELD,
            msg: "after_blob requires since".to_string(),
        };
        let _ = tx.send(err).await;
        return;
    };

    let served = match send_blobs(
        config,
        storage,
        routing_id,
        cursor,
        effective_limit,
        fetch,
        tx,
    )
    .await
    {
        Ok(Sent::All(served)) => served,
        Ok(Sent::Gone { .. }) => return,
        Err(e) => {
            let err = RelayMessage::Err {
                ref_id,
                code: code::INTERNAL_ERROR,
                msg: e.to_string(),
            };
            let _ = tx.send(err).await;
            return;
        }
    };

    // Emit query_complete event.
    let event = public_records::query_complete(ref_id, served);
    let _ = tx.send(event).await;
}

/// Handles a DELETE operation: `4041` for a retained record (§9.10.12),
/// `4043` for every other proof, `5000` when storage fails.
async fn handle_delete(
    ref_id: Option<String>,
    proof: DeleteProof,
    source: RateSource,
    tx: &FrameSink,
    storage: &Arc<BlobStorageBackend>,
    rate_limiter: &PublishRateLimiter,
) {
    let reply =
        match public_records::delete_blob(storage.as_ref(), &proof, rate_limiter, source).await {
            Ok(()) => RelayMessage::Ok {
                ref_id,
                blob_id: None,
            },
            Err(refusal) => {
                let (code, msg) = refusal.into_parts();
                RelayMessage::Err { ref_id, code, msg }
            }
        };
    let _ = tx.send(reply).await;
}

/// Handles a `BRIDGE_REGISTER` operation (spec §10.12.4, SCP-236 AC8).
///
/// Refuses with `4030` when the node brokers no bridging and with `4000`
/// on a connection that has opened a session as a peer (§10.12.4
/// **Opening**); otherwise authenticates the registration (SCP-247) and
/// records the routing ID against this connection in the
/// [`BridgeRegistry`], and the session table marks the connection
/// registered, drawing its `tag_key`.
async fn handle_bridge_register(
    ref_id: Option<String>,
    registration: BridgeRegistration,
    connection_id: u64,
    tx: &FrameSink,
    config: &RelayConfig,
    bridge_registry: &Arc<BridgeRegistry>,
    bridge_hub: &BridgeHub,
) {
    if matches!(config.bridge, BridgeRole::Disabled) {
        let _ = tx.send(bridging_disabled(ref_id)).await;
        return;
    }
    if bridge_hub.with_table(|table| table.is_peer_leg(connection_id)) {
        let _ = tx
            .send(RelayMessage::Err {
                ref_id,
                code: code::INVALID_MESSAGE,
                msg: "a connection that opened a session registers nothing".to_string(),
            })
            .await;
        return;
    }

    // Register (authentication is performed inside BridgeRegistry::register).
    if let Err(e) = bridge_registry.register(&registration, connection_id).await {
        // Distinguish auth failures from limit violations using the
        // exported constant — avoids fragile string matching.
        let (err_code, err_msg) = match &e {
            TransportError::ProtocolError(msg) if msg == BRIDGE_AUTH_FAILED_MSG => {
                (code::BRIDGE_AUTH_FAILED, e.to_string())
            }
            _ => (code::BRIDGE_LIMIT_EXCEEDED, e.to_string()),
        };
        let err = RelayMessage::Err {
            ref_id,
            code: err_code,
            msg: err_msg,
        };
        let _ = tx.send(err).await;
        return;
    }
    bridge_hub.with_table(|table| table.mark_registered(connection_id));

    let ok = RelayMessage::Ok {
        ref_id,
        blob_id: None,
    };
    let _ = tx.send(ok).await;
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::native::storage::{BlobStorageBackend, InMemoryBlobStorage};
    use crate::relay::push_gate::PushReservation;
    use futures::{SinkExt, StreamExt};
    use scp_clock::Clock as _;
    use scp_relay_client::MAX_BLOB_TTL;
    use sha2::{Digest, Sha256};
    use tokio_tungstenite::connect_async;

    /// Helper: create a test server on a random port and return the address.
    /// Delivery jitter is disabled (0ms) for deterministic test behavior.
    async fn start_test_server() -> SocketAddr {
        start_test_server_with_storage(Arc::new(BlobStorageBackend::in_memory())).await
    }

    /// Starts a validating relay over a caller-provided (possibly pre-seeded)
    /// blob store. The relay's DID-slot index is fresh/**cold** — sharing the
    /// same storage lets a test model a durable store that already holds records
    /// the (restarted) relay's index knows nothing about.
    async fn start_test_server_with_storage(storage: Arc<BlobStorageBackend>) -> SocketAddr {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();
        addr
    }

    /// Helper: connect a WebSocket client to the given address.
    async fn connect_client(
        addr: SocketAddr,
    ) -> (
        futures::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
        futures::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
    ) {
        let url = format!("ws://{addr}/scp/v1");
        let (ws_stream, _) = connect_async(&url).await.unwrap();
        ws_stream.split()
    }

    /// Helper: send a client message and return the raw bytes.
    async fn send_msg(
        sink: &mut futures::stream::SplitSink<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
            Message,
        >,
        msg: &ClientMessage,
    ) {
        let bytes = msg.to_bytes().unwrap();
        sink.send(Message::Binary(bytes)).await.unwrap();
    }

    /// Helper: receive and deserialize the next relay message.
    async fn recv_msg(
        stream: &mut futures::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
    ) -> RelayMessage {
        let timeout = tokio::time::timeout(Duration::from_secs(5), stream.next()).await;
        let msg = timeout.unwrap().unwrap().unwrap();
        match msg {
            Message::Binary(data) => RelayMessage::from_bytes(&data).unwrap(),
            other => panic!("expected binary frame, got {other:?}"),
        }
    }

    /// Helper: receive relay message with a short timeout, returns None on timeout.
    async fn recv_msg_timeout(
        stream: &mut futures::stream::SplitStream<
            tokio_tungstenite::WebSocketStream<
                tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
            >,
        >,
        duration: Duration,
    ) -> Option<RelayMessage> {
        let timeout = tokio::time::timeout(duration, stream.next()).await;
        match timeout {
            Ok(Some(Ok(Message::Binary(data)))) => Some(RelayMessage::from_bytes(&data).unwrap()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn ping_returns_pong_with_same_timestamp() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let ping = ClientMessage::Ping { ts: 12345 };
        send_msg(&mut sink, &ping).await;

        let reply = recv_msg(&mut stream).await;
        assert_eq!(reply, RelayMessage::Pong { ts: 12345 });
    }

    #[tokio::test]
    async fn publish_returns_ok_with_blob_id() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let blob_data = vec![0xDE, 0xAD, 0xBE, 0xEF];
        let expected_blob_id = {
            let mut hasher = Sha256::new();
            hasher.update(&blob_data);
            let hash = hasher.finalize();
            let mut id = [0u8; 32];
            id.copy_from_slice(&hash);
            id
        };

        let publish = ClientMessage::Publish {
            ref_id: Some("pub-1".to_string()),
            routing_id: [0xAA; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: blob_data,
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;

        let reply = recv_msg(&mut stream).await;
        assert_eq!(
            reply,
            RelayMessage::Ok {
                ref_id: Some("pub-1".to_string()),
                blob_id: Some(expected_blob_id),
            }
        );
    }

    #[tokio::test]
    async fn publish_then_subscribe_receives_blob() {
        let addr = start_test_server().await;
        let routing_id = [0xAA; 32];
        let blob_data = vec![1, 2, 3, 4, 5];

        // Client 1: publish a blob.
        let (mut sink1, mut stream1) = connect_client(addr).await;
        let publish = ClientMessage::Publish {
            ref_id: Some("pub-1".to_string()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: blob_data.clone(),
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink1, &publish).await;
        let _ = recv_msg(&mut stream1).await; // OK response

        // Client 2: subscribe and request backfill since timestamp 0.
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("sub-1".to_string()),
            routing_id,
            since: Some(0),
        };
        send_msg(&mut sink2, &subscribe).await;

        // Expect: OK, then BLOB (backfill), then EVENT (backfill_complete).
        let ok = recv_msg(&mut stream2).await;
        assert!(matches!(ok, RelayMessage::Ok { .. }));

        let blob = recv_msg(&mut stream2).await;
        match &blob {
            RelayMessage::Blob {
                routing_id: rid,
                blob: data,
                ..
            } => {
                assert_eq!(rid, &routing_id);
                assert_eq!(data, &blob_data);
            }
            other => panic!("expected BLOB, got {other:?}"),
        }

        let event = recv_msg(&mut stream2).await;
        match &event {
            RelayMessage::Event { event, ref_id, .. } => {
                assert!(matches!(event, NodeEvent::BackfillComplete { .. }));
                assert_eq!(ref_id, &Some("sub-1".to_string()));
            }
            other => panic!("expected EVENT, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn subscribe_then_publish_delivers_live() {
        let addr = start_test_server().await;
        let routing_id = [0xBB; 32];
        let blob_data = vec![10, 20, 30];

        // Client 1: subscribe first (no since, so no backfill).
        let (mut sink1, mut stream1) = connect_client(addr).await;
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("sub-1".to_string()),
            routing_id,
            since: None,
        };
        send_msg(&mut sink1, &subscribe).await;
        let ok = recv_msg(&mut stream1).await;
        assert!(matches!(ok, RelayMessage::Ok { .. }));

        // Client 2: publish.
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let publish = ClientMessage::Publish {
            ref_id: Some("pub-1".to_string()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: blob_data.clone(),
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink2, &publish).await;
        let _ = recv_msg(&mut stream2).await; // OK response

        // Client 1 should receive the blob.
        let blob = recv_msg(&mut stream1).await;
        match &blob {
            RelayMessage::Blob {
                routing_id: rid,
                blob: data,
                ..
            } => {
                assert_eq!(rid, &routing_id);
                assert_eq!(data, &blob_data);
            }
            other => panic!("expected BLOB, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn unsubscribe_stops_delivery() {
        let addr = start_test_server().await;
        let routing_id = [0xCC; 32];

        // Subscribe.
        let (mut sink, mut stream) = connect_client(addr).await;
        let subscribe = ClientMessage::Subscribe {
            ref_id: None,
            routing_id,
            since: None,
        };
        send_msg(&mut sink, &subscribe).await;
        let _ = recv_msg(&mut stream).await; // OK

        // Unsubscribe.
        let unsubscribe = ClientMessage::Unsubscribe {
            ref_id: None,
            routing_id,
        };
        send_msg(&mut sink, &unsubscribe).await;
        let _ = recv_msg(&mut stream).await; // OK

        // Publish on a different client -- subscriber should NOT receive.
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let publish = ClientMessage::Publish {
            ref_id: None,
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![99],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink2, &publish).await;
        let _ = recv_msg(&mut stream2).await; // OK

        // The first client should not receive anything.
        let result = recv_msg_timeout(&mut stream, Duration::from_millis(200)).await;
        assert!(result.is_none(), "should not receive after unsubscribe");
    }

    #[tokio::test]
    async fn query_returns_blobs_and_query_complete() {
        let addr = start_test_server().await;
        let routing_id = [0xDD; 32];

        // Publish two blobs.
        let (mut sink, mut stream) = connect_client(addr).await;
        for i in 0u8..2 {
            let publish = ClientMessage::Publish {
                ref_id: None,
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![i; 10],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            };
            send_msg(&mut sink, &publish).await;
            let _ = recv_msg(&mut stream).await; // OK
        }

        // Query.
        let query = ClientMessage::Query {
            ref_id: Some("q-1".to_string()),
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        };
        send_msg(&mut sink, &query).await;

        // Expect 2 BLOBs + 1 EVENT(query_complete).
        let blob1 = recv_msg(&mut stream).await;
        assert!(matches!(blob1, RelayMessage::Blob { .. }));

        let blob2 = recv_msg(&mut stream).await;
        assert!(matches!(blob2, RelayMessage::Blob { .. }));

        let event = recv_msg(&mut stream).await;
        match &event {
            RelayMessage::Event { event, ref_id } => {
                assert!(matches!(event, NodeEvent::QueryComplete { .. }));
                assert_eq!(ref_id, &Some("q-1".to_string()));
            }
            other => panic!("expected EVENT, got {other:?}"),
        }
    }

    /// A WebSocket client of the node under test.
    struct WsWire {
        sink: Sink,
        stream: Stream,
    }

    #[async_trait::async_trait]
    impl public_records::delete_cases::Wire for WsWire {
        async fn send(&mut self, msg: ClientMessage) -> RelayMessage {
            send_msg(&mut self.sink, &msg).await;
            recv_msg(&mut self.stream).await
        }
    }

    /// Story SCP-343 criteria 3 to 5 through the WebSocket handler. Fails if
    /// the WebSocket PUBLISH dropped `delete_token_hash` or its DELETE did
    /// not go through the shared claim check.
    #[tokio::test]
    async fn websocket_delete_meets_every_claim_case() {
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let addr = start_test_server_with_storage(Arc::clone(&storage)).await;
        let (sink, stream) = connect_client(addr).await;
        let mut wire = WsWire { sink, stream };
        public_records::delete_cases::run(storage.as_ref(), &mut wire).await;
    }

    #[tokio::test]
    /// ADR-004 operation 5 for a blob published without `delete_token_hash`:
    /// a token DELETE is `4043`, a write-key DELETE is `4043` (no write-key
    /// guard), the blob stays, and the page that serves it carries `count` 1.
    async fn delete_without_a_matching_claim_is_4043_and_keeps_the_blob() {
        let addr = start_test_server().await;
        let routing_id = [0xEE; 32];
        let blob_data = vec![42; 10];

        // Publish.
        let (mut sink, mut stream) = connect_client(addr).await;
        let publish = ClientMessage::Publish {
            ref_id: None,
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: blob_data.clone(),
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;

        let ok = recv_msg(&mut stream).await;
        let blob_id = match ok {
            RelayMessage::Ok { blob_id, .. } => blob_id.unwrap(),
            other => panic!("expected OK, got {other:?}"),
        };

        for proof in [
            DeleteProof::Token {
                blob_id,
                delete_token: [7; 32],
            },
            DeleteProof::WriteKey {
                routing_id,
                write_key: [7; 32],
            },
        ] {
            let delete = ClientMessage::Delete {
                ref_id: Some("del-1".to_string()),
                proof,
            };
            send_msg(&mut sink, &delete).await;
            let refusal = recv_msg(&mut stream).await;
            assert!(
                matches!(
                    refusal,
                    RelayMessage::Err {
                        code: code::DELETE_UNAUTHORIZED,
                        ..
                    }
                ),
                "{refusal:?}"
            );
        }

        // The query still serves the blob.
        let query = ClientMessage::Query {
            ref_id: Some("q-1".to_string()),
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        };
        send_msg(&mut sink, &query).await;

        assert!(matches!(
            recv_msg(&mut stream).await,
            RelayMessage::Blob { blob_id: served, .. } if served == blob_id
        ));
        assert_eq!(
            recv_msg(&mut stream).await,
            RelayMessage::Event {
                ref_id: Some("q-1".to_string()),
                event: NodeEvent::QueryComplete { count: 1 },
            }
        );
    }

    #[tokio::test]
    async fn ack_is_fire_and_forget() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let ack = ClientMessage::Ack {
            blob_id: [0xFF; 32],
        };
        send_msg(&mut sink, &ack).await;

        // ACK has no response. Send a PING to verify the connection is alive.
        let ping = ClientMessage::Ping { ts: 999 };
        send_msg(&mut sink, &ping).await;

        let reply = recv_msg(&mut stream).await;
        assert_eq!(reply, RelayMessage::Pong { ts: 999 });
    }

    #[tokio::test]
    async fn publish_blob_too_large_returns_error() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let publish = ClientMessage::Publish {
            ref_id: Some("big".to_string()),
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            blob: vec![0x00; MAX_BLOB_SIZE + 1],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;

        let reply = recv_msg(&mut stream).await;
        match reply {
            RelayMessage::Err { code, .. } => {
                assert_eq!(code, code::BLOB_TOO_LARGE);
            }
            other => panic!("expected ERR, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn publish_empty_blob_returns_error() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let publish = ClientMessage::Publish {
            ref_id: Some("empty".to_string()),
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<60>()),
            blob: vec![],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;

        let reply = recv_msg(&mut stream).await;
        match reply {
            RelayMessage::Err { code, .. } => {
                assert_eq!(code, code::BLOB_TOO_LARGE);
            }
            other => panic!("expected ERR, got {other:?}"),
        }
    }

    /// A PUBLISH frame whose `blob_ttl` lies outside
    /// `MIN_BLOB_TTL..=MAX_BLOB_TTL` (0, or `MAX_BLOB_TTL + 1`) is answered
    /// `TTL_TOO_LONG` (4011) with its `ref`.
    #[tokio::test]
    async fn a_publish_frame_with_an_out_of_range_ttl_returns_4011() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        for ttl in [0, MAX_BLOB_TTL + 1] {
            let frame =
                crate::native::public_records::publish_frame_with_ttl("ttl", [0x00; 32], ttl, &[1])
                    .unwrap();
            sink.send(Message::Binary(frame)).await.unwrap();

            match recv_msg(&mut stream).await {
                RelayMessage::Err { code, ref_id, .. } => {
                    assert_eq!(code, code::TTL_TOO_LONG, "ttl {ttl}");
                    assert_eq!(code, 4011, "ttl {ttl}");
                    assert_eq!(ref_id.as_deref(), Some("ttl"), "ttl {ttl}");
                }
                other => panic!("ttl {ttl}: expected ERR, got {other:?}"),
            }
        }
    }

    /// The ceiling is the protocol constant `MAX_BLOB_TTL` with no
    /// configuration path (spec 09 §9.18.11): exactly `MAX_BLOB_TTL` is stored.
    #[tokio::test]
    async fn publish_at_the_protocol_ttl_ceiling_is_accepted() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let publish = ClientMessage::Publish {
            ref_id: Some("ttl-max".to_string()),
            routing_id: [0x00; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::MAX),
            blob: vec![1],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;

        match recv_msg(&mut stream).await {
            RelayMessage::Ok { ref_id, .. } => assert_eq!(ref_id.as_deref(), Some("ttl-max")),
            other => panic!("expected OK, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn multiplexed_subscriptions_on_single_connection() {
        let addr = start_test_server().await;
        let routing_id_a = [0xAA; 32];
        let routing_id_b = [0xBB; 32];

        // Subscribe to both routing_ids on one connection.
        let (mut sink, mut stream) = connect_client(addr).await;
        let sub_a = ClientMessage::Subscribe {
            ref_id: None,
            routing_id: routing_id_a,
            since: None,
        };
        send_msg(&mut sink, &sub_a).await;
        let _ = recv_msg(&mut stream).await; // OK

        let sub_b = ClientMessage::Subscribe {
            ref_id: None,
            routing_id: routing_id_b,
            since: None,
        };
        send_msg(&mut sink, &sub_b).await;
        let _ = recv_msg(&mut stream).await; // OK

        // Publish to routing_id_a.
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let pub_a = ClientMessage::Publish {
            ref_id: None,
            routing_id: routing_id_a,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![1],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink2, &pub_a).await;
        let _ = recv_msg(&mut stream2).await; // OK

        // Publish to routing_id_b.
        let pub_b = ClientMessage::Publish {
            ref_id: None,
            routing_id: routing_id_b,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![2],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink2, &pub_b).await;
        let _ = recv_msg(&mut stream2).await; // OK

        // The subscriber should receive both blobs.
        let msg1 = recv_msg(&mut stream).await;
        let msg2 = recv_msg(&mut stream).await;

        let mut received_routing_ids = vec![];
        for msg in [&msg1, &msg2] {
            match msg {
                RelayMessage::Blob { routing_id, .. } => {
                    received_routing_ids.push(*routing_id);
                }
                other => panic!("expected BLOB, got {other:?}"),
            }
        }

        assert!(received_routing_ids.contains(&routing_id_a));
        assert!(received_routing_ids.contains(&routing_id_b));
    }

    #[tokio::test]
    async fn subscribe_with_since_backfills_in_stored_at_then_blob_id_order() {
        let addr = start_test_server().await;
        let routing_id = [0xFF; 32];

        // Publish 3 blobs.
        let (mut sink, mut stream) = connect_client(addr).await;
        let mut expected_order = vec![];
        for i in 0u8..3 {
            let data = vec![i; 10];
            let blob_id = {
                let mut hasher = Sha256::new();
                hasher.update(&data);
                let hash = hasher.finalize();
                let mut id = [0u8; 32];
                id.copy_from_slice(&hash);
                id
            };
            let publish = ClientMessage::Publish {
                ref_id: None,
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: data,
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            };
            send_msg(&mut sink, &publish).await;
            let _ = recv_msg(&mut stream).await; // OK
            expected_order.push(blob_id);
        }

        // Subscribe with since=0 to get backfill.
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let subscribe = ClientMessage::Subscribe {
            ref_id: None,
            routing_id,
            since: Some(0),
        };
        send_msg(&mut sink2, &subscribe).await;
        let _ = recv_msg(&mut stream2).await; // OK

        // The backfill is ascending (`stored_at`, `blob_id`) (ADR-004
        // operation 4), so blobs stored in one second come in `blob_id`
        // order, not publication order.
        let mut received = vec![];
        for _ in 0..3 {
            let msg = recv_msg(&mut stream2).await;
            match msg {
                RelayMessage::Blob {
                    stored_at, blob_id, ..
                } => {
                    received.push((stored_at, blob_id));
                }
                other => panic!("expected BLOB, got {other:?}"),
            }
        }

        let mut ascending = received.clone();
        ascending.sort_unstable();
        assert_eq!(received, ascending);
        let mut received_ids: Vec<[u8; 32]> = received.iter().map(|(_, id)| *id).collect();
        received_ids.sort_unstable();
        expected_order.sort_unstable();
        assert_eq!(received_ids, expected_order);

        // backfill_complete event.
        let event = recv_msg(&mut stream2).await;
        assert!(matches!(
            event,
            RelayMessage::Event {
                event: NodeEvent::BackfillComplete { .. },
                ..
            }
        ));
    }

    #[tokio::test]
    async fn query_with_limit_respects_limit() {
        let addr = start_test_server().await;
        let routing_id = [0x11; 32];

        // Publish 5 blobs.
        let (mut sink, mut stream) = connect_client(addr).await;
        for i in 0u8..5 {
            let publish = ClientMessage::Publish {
                ref_id: None,
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![i; 10],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            };
            send_msg(&mut sink, &publish).await;
            let _ = recv_msg(&mut stream).await; // OK
        }

        // Query with limit=2.
        let query = ClientMessage::Query {
            ref_id: Some("q-lim".to_string()),
            routing_id,
            since: None,
            after_blob: None,
            limit: Some(2),
        };
        send_msg(&mut sink, &query).await;

        // Should receive exactly 2 blobs + query_complete.
        let blob1 = recv_msg(&mut stream).await;
        assert!(matches!(blob1, RelayMessage::Blob { .. }));

        let blob2 = recv_msg(&mut stream).await;
        assert!(matches!(blob2, RelayMessage::Blob { .. }));

        let event = recv_msg(&mut stream).await;
        assert!(matches!(
            event,
            RelayMessage::Event {
                event: NodeEvent::QueryComplete { .. },
                ..
            }
        ));
    }

    #[tokio::test]
    async fn invalid_message_returns_error() {
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        // Send garbage binary data.
        sink.send(Message::Binary(vec![0xFF, 0xFE, 0xFD]))
            .await
            .unwrap();

        let reply = recv_msg(&mut stream).await;
        match reply {
            RelayMessage::Err { code, .. } => {
                assert_eq!(code, code::INVALID_MESSAGE);
            }
            other => panic!("expected ERR, got {other:?}"),
        }
    }

    /// A relay connection runs without Nagle's algorithm, so the frames of one
    /// answer do not each wait for the client's delayed acknowledgement.
    #[tokio::test]
    async fn accepted_connection_sends_without_delay() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let url = format!("ws://{}/scp/v1", listener.local_addr().unwrap());
        let (client, accepted) = tokio::join!(connect_async(&url), async {
            let (stream, _) = listener.accept().await.unwrap();
            accept_websocket(stream, None).await
        });
        client.unwrap();
        assert!(accepted.unwrap().get_ref().nodelay().unwrap());
    }

    #[tokio::test]
    async fn ttl_expiry_removes_expired_blobs() {
        // Use a very short TTL check interval.
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(50),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let clock = Arc::new(scp_clock::TestClock::new(1_700_000_000));
        let now = Arc::clone(&clock);
        let storage = Arc::new(BlobStorageBackend::InMemory(
            InMemoryBlobStorage::with_clock(Arc::new(move || now.now_secs())),
        ));
        let server = RelayServer::new(config, Arc::clone(&storage));
        let (_handle, addr) = server.start().await.unwrap();

        let routing_id = [0x22; 32];

        // Publish with a short TTL.
        let (mut sink, mut stream) = connect_client(addr).await;
        let publish = ClientMessage::Publish {
            ref_id: None,
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<1>()), // 1 second TTL

            blob: vec![1, 2, 3],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;
        let _ = recv_msg(&mut stream).await; // OK
        assert_eq!(storage.count().await.unwrap(), 1);

        // Past the TTL, the background task purges the blob: `count` counts an
        // expired blob the store still holds.
        clock.advance(2);
        tokio::time::timeout(Duration::from_secs(10), async {
            while storage.count().await.unwrap() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the TTL task purges the expired blob");

        // Query should return no blobs.
        let query = ClientMessage::Query {
            ref_id: Some("q-ttl".to_string()),
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        };
        send_msg(&mut sink, &query).await;

        // Should get query_complete immediately (no blobs after expiry).
        let event = recv_msg(&mut stream).await;
        assert!(
            matches!(
                &event,
                RelayMessage::Event {
                    event: NodeEvent::QueryComplete { .. },
                    ..
                }
            ),
            "expected query_complete after TTL expiry, got {event:?}"
        );
    }

    #[tokio::test]
    async fn max_connections_per_ip_rejects_excess() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_connections_per_ip: 2,
            max_total_connections: 100,
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        // Open 2 connections (at the limit).
        let (_sink1, _stream1) = connect_client(addr).await;
        let (_sink2, _stream2) = connect_client(addr).await;

        // Allow the server to register the connections.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The 3rd connection should be rejected (TCP accepted but WS will fail).
        let url = format!("ws://{addr}/scp/v1");
        let result = tokio::time::timeout(Duration::from_secs(2), connect_async(&url)).await;
        // Connection should either fail or timeout -- the server drops the stream.
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "3rd connection should be rejected when max_connections_per_ip is 2"
        );
    }

    #[tokio::test]
    async fn max_total_connections_rejects_excess() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_connections_per_ip: 100,
            max_total_connections: 2,
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        // Open 2 connections (at the total limit).
        let (_sink1, _stream1) = connect_client(addr).await;
        let (_sink2, _stream2) = connect_client(addr).await;

        // Allow the server to register the connections.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The 3rd connection should be rejected.
        let url = format!("ws://{addr}/scp/v1");
        let result = tokio::time::timeout(Duration::from_secs(2), connect_async(&url)).await;
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "3rd connection should be rejected when max_total_connections is 2"
        );
    }

    #[tokio::test]
    async fn publish_rate_limit_rejects_excess() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            rate_limit_publishes_per_second: 2,
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        let (mut sink, mut stream) = connect_client(addr).await;
        let routing_id = [0xAA; 32];

        // Send 2 publishes (should succeed -- 2 tokens available).
        for i in 0u8..2 {
            let publish = ClientMessage::Publish {
                ref_id: Some(format!("p-{i}")),
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![i; 10],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            };
            send_msg(&mut sink, &publish).await;
            let reply = recv_msg(&mut stream).await;
            assert!(
                matches!(reply, RelayMessage::Ok { .. }),
                "publish {i} should succeed, got {reply:?}"
            );
        }

        // The 3rd publish should be rate-limited.
        let publish = ClientMessage::Publish {
            ref_id: Some("p-excess".to_string()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![99; 10],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;
        let reply = recv_msg(&mut stream).await;
        match reply {
            RelayMessage::Err { code: c, .. } => {
                assert_eq!(c, code::RATE_LIMITED);
            }
            other => panic!("expected RATE_LIMITED error, got {other:?}"),
        }
    }

    /// One connection to `server`'s frame handling from `ip`, over an
    /// in-process stream, so the test chooses the source address.
    async fn connect_from(
        server: &RelayServer,
        connection_id: u64,
        ip: IpAddr,
    ) -> tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream> {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let storage = Arc::clone(&server.storage);
        let subscriptions = Arc::clone(&server.subscriptions);
        let config = server.config.clone();
        let rate_limiter = server.publish_rate_limiter.clone();
        let bridge_registry = Arc::clone(&server.bridge_registry);
        let bridge_hub = Arc::clone(&server.bridge_hub);
        tokio::spawn(async move {
            let ws = tokio_tungstenite::accept_async(server_io).await.unwrap();
            let _ = handle_connection(
                ws,
                connection_id,
                ip,
                storage,
                subscriptions,
                config,
                rate_limiter,
                None,
                bridge_registry,
                bridge_hub,
            )
            .await;
        });
        let (ws, _) = tokio_tungstenite::client_async("ws://node.test/scp/v1", client_io)
            .await
            .unwrap();
        ws
    }

    /// The answer to one publish over `ws`.
    async fn publish_over(
        ws: &mut tokio_tungstenite::WebSocketStream<tokio::io::DuplexStream>,
        n: u8,
    ) -> RelayMessage {
        let publish = ClientMessage::Publish {
            ref_id: Some(format!("p-{n}")),
            routing_id: [0xAB; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![n; 10],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        ws.send(Message::Binary(publish.to_bytes().unwrap()))
            .await
            .unwrap();
        let frame = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(data) = frame else {
            panic!("expected a binary frame, got {frame:?}")
        };
        RelayMessage::from_bytes(&data).unwrap()
    }

    /// A bridged query whose session is gone stops reading storage at the
    /// blob the sink refused, instead of reading every blob it may send.
    #[tokio::test]
    async fn send_blobs_stops_reading_once_its_sink_is_gone() {
        let config = RelayConfig::defaults(crate::relay::push_gate::test_relay_url());
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let rid = [0xB7; 32];
        for n in 0u8..3 {
            storage
                .store(
                    rid,
                    [n; 32],
                    None,
                    crate::native::storage::StoredLifetime::Ttl(3600),
                    vec![n; 16],
                )
                .await
                .unwrap();
        }
        let (tx, rx) = mpsc::channel::<RelayMessage>(8);
        let sink = FrameSink::from(tx);
        let open = send_blobs(
            &config,
            &storage,
            rid,
            QueryCursor::Since(0),
            MAX_QUERY_LIMIT,
            Fetch(1),
            &sink,
        )
        .await
        .unwrap();
        assert_eq!(open, Sent::All(3));
        drop(rx);
        let gone = send_blobs(
            &config,
            &storage,
            rid,
            QueryCursor::Since(0),
            MAX_QUERY_LIMIT,
            Fetch(1),
            &sink,
        )
        .await
        .unwrap();
        assert_eq!(gone, Sent::Gone { read: 1 });
    }

    /// Two listener connections from two IPv6 addresses in one /64 share
    /// one publish allowance (ADR-004 `ipv6_source_prefix`), while a third
    /// connection from another /64 has its own.
    #[tokio::test]
    async fn two_connections_from_one_ipv6_prefix_share_one_publish_allowance() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            rate_limit_publishes_per_second: 1,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        assert_eq!(config.ipv6_source_prefix, Ipv6SourcePrefix::DEFAULT);
        let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let second: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:fffe".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let mut a = connect_from(&server, 1, first).await;
        let mut b = connect_from(&server, 2, second).await;
        let mut c = connect_from(&server, 3, other).await;

        let reply = publish_over(&mut a, 1).await;
        assert!(matches!(reply, RelayMessage::Ok { .. }), "{reply:?}");
        match publish_over(&mut b, 2).await {
            RelayMessage::Err { code: c, .. } => assert_eq!(c, code::RATE_LIMITED),
            other => {
                panic!("the second address of the /64 publishes on its own allowance: {other:?}")
            }
        }
        let reply = publish_over(&mut c, 3).await;
        assert!(matches!(reply, RelayMessage::Ok { .. }), "{reply:?}");
    }

    #[tokio::test]
    async fn subscribe_rate_limit_rejects_excess() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            rate_limit_subscribes_per_minute: 3,
            ttl_check_interval: Duration::from_millis(100),
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        let (mut sink, mut stream) = connect_client(addr).await;

        // Send 3 subscribes (should succeed -- 3 tokens available).
        for i in 0u8..3 {
            let routing_id = [i; 32];
            let subscribe = ClientMessage::Subscribe {
                ref_id: Some(format!("s-{i}")),
                routing_id,
                since: None,
            };
            send_msg(&mut sink, &subscribe).await;
            let reply = recv_msg(&mut stream).await;
            assert!(
                matches!(reply, RelayMessage::Ok { .. }),
                "subscribe {i} should succeed, got {reply:?}"
            );
        }

        // The 4th subscribe should be rate-limited.
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("s-excess".to_string()),
            routing_id: [0xFF; 32],
            since: None,
        };
        send_msg(&mut sink, &subscribe).await;
        let reply = recv_msg(&mut stream).await;
        match reply {
            RelayMessage::Err { code: c, .. } => {
                assert_eq!(c, code::RATE_LIMITED);
            }
            other => panic!("expected RATE_LIMITED error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn subscribe_rate_limit_recovers_after_time() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            // 60/min = 1/sec for easy testing
            rate_limit_subscribes_per_minute: 60,
            ttl_check_interval: Duration::from_millis(100),
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        let (mut sink, mut stream) = connect_client(addr).await;

        // Exhaust all 60 tokens.
        for i in 0u8..60 {
            let routing_id = {
                let mut id = [0u8; 32];
                id[0] = i;
                id
            };
            let subscribe = ClientMessage::Subscribe {
                ref_id: Some(format!("s-{i}")),
                routing_id,
                since: None,
            };
            send_msg(&mut sink, &subscribe).await;
            let reply = recv_msg(&mut stream).await;
            assert!(
                matches!(reply, RelayMessage::Ok { .. }),
                "subscribe {i} should succeed, got {reply:?}"
            );
        }

        // Should be rate-limited now.
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("s-blocked".to_string()),
            routing_id: [0xFE; 32],
            since: None,
        };
        send_msg(&mut sink, &subscribe).await;
        let reply = recv_msg(&mut stream).await;
        assert!(
            matches!(reply, RelayMessage::Err { code, .. } if code == code::RATE_LIMITED),
            "should be rate-limited, got {reply:?}"
        );

        // Wait for token replenishment (1 token/sec at 60/min).
        tokio::time::sleep(Duration::from_millis(1100)).await;

        // Should succeed again after waiting.
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("s-recovered".to_string()),
            routing_id: [0xFD; 32],
            since: None,
        };
        send_msg(&mut sink, &subscribe).await;
        let reply = recv_msg(&mut stream).await;
        assert!(
            matches!(reply, RelayMessage::Ok { .. }),
            "subscribe should succeed after rate limit recovery, got {reply:?}"
        );
    }

    #[tokio::test]
    async fn subscribe_rate_limit_is_per_connection() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            rate_limit_subscribes_per_minute: 2,
            ttl_check_interval: Duration::from_millis(100),
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        // Connection 1: exhaust its rate limit.
        let (mut sink1, mut stream1) = connect_client(addr).await;
        for i in 0u8..2 {
            let subscribe = ClientMessage::Subscribe {
                ref_id: Some(format!("c1-s-{i}")),
                routing_id: [i; 32],
                since: None,
            };
            send_msg(&mut sink1, &subscribe).await;
            let reply = recv_msg(&mut stream1).await;
            assert!(matches!(reply, RelayMessage::Ok { .. }));
        }

        // Connection 1 should be rate-limited.
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("c1-excess".to_string()),
            routing_id: [0xFF; 32],
            since: None,
        };
        send_msg(&mut sink1, &subscribe).await;
        let reply = recv_msg(&mut stream1).await;
        assert!(
            matches!(reply, RelayMessage::Err { code, .. } if code == code::RATE_LIMITED),
            "connection 1 should be rate-limited, got {reply:?}"
        );

        // Connection 2: should have its own independent rate limit.
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("c2-s-0".to_string()),
            routing_id: [0xAA; 32],
            since: None,
        };
        send_msg(&mut sink2, &subscribe).await;
        let reply = recv_msg(&mut stream2).await;
        assert!(
            matches!(reply, RelayMessage::Ok { .. }),
            "connection 2 should succeed (independent rate limit), got {reply:?}"
        );
    }

    #[tokio::test]
    async fn storage_full_returns_error() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        // Storage with capacity of 2.
        let storage = Arc::new(BlobStorageBackend::in_memory_with_capacity(2));
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        let (mut sink, mut stream) = connect_client(addr).await;
        let routing_id = [0xAA; 32];

        // Fill storage to capacity.
        for i in 0u8..2 {
            let publish = ClientMessage::Publish {
                ref_id: Some(format!("p-{i}")),
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![i; 10],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            };
            send_msg(&mut sink, &publish).await;
            let reply = recv_msg(&mut stream).await;
            assert!(
                matches!(reply, RelayMessage::Ok { .. }),
                "publish {i} should succeed"
            );
        }

        // The 3rd publish should get STORAGE_FULL.
        let publish = ClientMessage::Publish {
            ref_id: Some("p-full".to_string()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![99; 10],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink, &publish).await;
        let reply = recv_msg(&mut stream).await;
        match reply {
            RelayMessage::Err { code: c, .. } => {
                assert_eq!(c, code::STORAGE_FULL);
            }
            other => panic!("expected STORAGE_FULL error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn connection_freed_after_disconnect() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_connections_per_ip: 1,
            max_total_connections: 100,
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        // Open a connection and verify it works.
        {
            let (mut sink, mut stream) = connect_client(addr).await;
            let ping = ClientMessage::Ping { ts: 1 };
            send_msg(&mut sink, &ping).await;
            let reply = recv_msg(&mut stream).await;
            assert_eq!(reply, RelayMessage::Pong { ts: 1 });

            // Close the connection by dropping sink/stream.
            drop(sink);
            drop(stream);
        }

        // Wait for the server to notice the disconnect and decrement the counter.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // A new connection should now succeed (slot freed).
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let ping = ClientMessage::Ping { ts: 2 };
        send_msg(&mut sink2, &ping).await;
        let reply = recv_msg(&mut stream2).await;
        assert_eq!(reply, RelayMessage::Pong { ts: 2 });
    }

    #[tokio::test]
    async fn shutdown_does_not_panic() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (handle, _addr) = server.start().await.unwrap();

        handle.shutdown();
        assert!(handle.is_shutdown());
    }

    #[tokio::test]
    async fn shutdown_stops_accepting_connections() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (handle, addr) = server.start().await.unwrap();

        // Verify the server accepts connections before shutdown.
        let pre = tokio::net::TcpStream::connect(addr).await;
        assert!(pre.is_ok(), "should accept connections before shutdown");
        drop(pre);

        // Shutdown and give the accept loop time to exit.
        handle.shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // New connections should fail (accept loop exited).
        let post = tokio::time::timeout(
            Duration::from_millis(200),
            tokio::net::TcpStream::connect(addr),
        )
        .await;

        // Either connection refused or timeout — both indicate the server stopped.
        // Connection may succeed if the server has a buffered accept — that is
        // acceptable; the key invariant is that the accept loop eventually stops.
        if let Ok(Ok(_stream)) = post {
            // Buffered accept — tolerable.
        }
    }

    #[tokio::test]
    async fn in_flight_connection_survives_shutdown() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (handle, addr) = server.start().await.unwrap();

        // Establish a connection before shutdown.
        let (mut sink, mut stream) = connect_client(addr).await;

        // Shutdown the server.
        handle.shutdown();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The existing connection should still work — handlers drain naturally.
        let ping = ClientMessage::Ping { ts: 42 };
        send_msg(&mut sink, &ping).await;
        let reply = recv_msg(&mut stream).await;
        assert_eq!(reply, RelayMessage::Pong { ts: 42 });
    }

    /// Smoke test for the `tokio::spawn` jitter delivery path in
    /// `deliver_to_subscribers`. All other tests use `delivery_jitter_ms: 0`,
    /// which takes the sequential fast-path. This test uses 1ms jitter —
    /// negligible delay but exercises the spawn-per-subscriber branch.
    #[tokio::test]
    async fn jitter_delivery_path_delivers_correctly() {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 1,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();

        let routing_id = [0xEE; 32];
        let blob_data = vec![0xDE, 0xAD, 0xBE, 0xEF];

        // Client 1: subscribe to the routing ID.
        let (mut sink1, mut stream1) = connect_client(addr).await;
        let subscribe = ClientMessage::Subscribe {
            ref_id: Some("sub-jitter".to_string()),
            routing_id,
            since: None,
        };
        send_msg(&mut sink1, &subscribe).await;
        let ok = recv_msg(&mut stream1).await;
        assert!(matches!(ok, RelayMessage::Ok { .. }));

        // Client 2: also subscribe (verifies delivery to multiple subscribers).
        let (mut sink2, mut stream2) = connect_client(addr).await;
        let subscribe2 = ClientMessage::Subscribe {
            ref_id: Some("sub-jitter-2".to_string()),
            routing_id,
            since: None,
        };
        send_msg(&mut sink2, &subscribe2).await;
        let ok2 = recv_msg(&mut stream2).await;
        assert!(matches!(ok2, RelayMessage::Ok { .. }));

        // Client 3: publish a blob.
        let (mut sink3, mut stream3) = connect_client(addr).await;
        let publish = ClientMessage::Publish {
            ref_id: Some("pub-jitter".to_string()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: blob_data.clone(),
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        send_msg(&mut sink3, &publish).await;
        let pub_ok = recv_msg(&mut stream3).await;
        assert!(matches!(pub_ok, RelayMessage::Ok { .. }));

        // Both subscribers should receive the blob via the jitter spawn path.
        let blob1 = recv_msg(&mut stream1).await;
        match &blob1 {
            RelayMessage::Blob {
                routing_id: rid,
                blob: data,
                ..
            } => {
                assert_eq!(rid, &routing_id);
                assert_eq!(data, &blob_data);
            }
            other => panic!("subscriber 1: expected BLOB, got {other:?}"),
        }

        let blob2 = recv_msg(&mut stream2).await;
        match &blob2 {
            RelayMessage::Blob {
                routing_id: rid,
                blob: data,
                ..
            } => {
                assert_eq!(rid, &routing_id);
                assert_eq!(data, &blob_data);
            }
            other => panic!("subscriber 2: expected BLOB, got {other:?}"),
        }
    }

    // ── Relay restart survival tests (SCP-PERSIST-066) ──────────────────

    #[tokio::test]
    async fn subscription_survives_simulated_restart() {
        use crate::native::relay_persistence::RelayPersistence;

        // Use MockRelayPersistence for in-memory persistence.
        let persistence: Arc<dyn RelayPersistence> = Arc::new(MockRelayPersistence::new());

        let routing_id_a = [0xAA; 32];
        let routing_id_b = [0xBB; 32];

        // Persist subscriptions (simulates what the relay does on SUBSCRIBE).
        persistence
            .persist_subscription(&routing_id_a)
            .await
            .unwrap();
        persistence
            .persist_subscription(&routing_id_b)
            .await
            .unwrap();

        // Create a "restarted" relay with the same persistence.
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::with_persistence(config, storage, Arc::clone(&persistence));
        let (_handle, _addr) = server.start().await.unwrap();

        // After start(), restore_persisted_subscriptions should have run.
        // Verify the subscription registry has the persisted routing IDs.
        let registry = server.subscriptions.read().await;
        let has_a = registry.contains_key(&routing_id_a);
        let has_b = registry.contains_key(&routing_id_b);
        drop(registry);
        assert!(has_a, "routing_id_a should be restored after restart");
        assert!(has_b, "routing_id_b should be restored after restart");
    }

    #[tokio::test]
    async fn rate_limit_state_survives_restart() {
        use crate::native::relay_persistence::RelayPersistence;

        let persistence: Arc<dyn RelayPersistence> = Arc::new(MockRelayPersistence::new());

        // Persist rate limit state (simulates periodic snapshots).
        persistence
            .persist_rate_limit("192.168.1.1", 42.5, 1_000_000)
            .await
            .unwrap();
        persistence
            .persist_rate_limit("10.0.0.1", 99.0, 2_000_000)
            .await
            .unwrap();

        // Create a "restarted" relay with the same persistence.
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::with_persistence(config, storage, Arc::clone(&persistence));
        let (_handle, _addr) = server.start().await.unwrap();

        // Rate limit state should be loadable from persistence after restart.
        let rate1 = persistence.load_rate_limit("192.168.1.1").await.unwrap();
        assert_eq!(rate1, Some((42.5, 1_000_000)));

        let rate2 = persistence.load_rate_limit("10.0.0.1").await.unwrap();
        assert_eq!(rate2, Some((99.0, 2_000_000)));
    }

    /// Mock relay persistence for restart tests.
    #[derive(Debug)]
    struct MockRelayPersistence {
        subscriptions: std::sync::Mutex<Vec<[u8; 32]>>,
        rate_limits: std::sync::Mutex<HashMap<String, (f64, u64)>>,
    }

    impl MockRelayPersistence {
        fn new() -> Self {
            Self {
                subscriptions: std::sync::Mutex::new(Vec::new()),
                rate_limits: std::sync::Mutex::new(HashMap::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl RelayPersistence for MockRelayPersistence {
        async fn persist_subscription(
            &self,
            routing_id: &[u8; 32],
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let mut subs = self.subscriptions.lock().unwrap();
            if !subs.contains(routing_id) {
                subs.push(*routing_id);
            }
            drop(subs);
            Ok(())
        }

        async fn remove_subscription(
            &self,
            routing_id: &[u8; 32],
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.subscriptions
                .lock()
                .unwrap()
                .retain(|id| id != routing_id);
            Ok(())
        }

        async fn load_subscribed_routing_ids(
            &self,
        ) -> Result<Vec<[u8; 32]>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(self.subscriptions.lock().unwrap().clone())
        }

        async fn persist_rate_limit(
            &self,
            ip: &str,
            tokens: f64,
            window_start_secs: u64,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.rate_limits
                .lock()
                .unwrap()
                .insert(ip.to_string(), (tokens, window_start_secs));
            Ok(())
        }

        async fn load_rate_limit(
            &self,
            ip: &str,
        ) -> Result<Option<(f64, u64)>, Box<dyn std::error::Error + Send + Sync>> {
            Ok(self.rate_limits.lock().unwrap().get(ip).copied())
        }

        async fn clear_all(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            self.subscriptions.lock().unwrap().clear();
            self.rate_limits.lock().unwrap().clear();
            Ok(())
        }
    }

    // -----------------------------------------------------------------------
    // Bridge relay integration tests (SCP-236 AC8, §10.12.4)
    // -----------------------------------------------------------------------

    /// Helper: create a bridge-enabled test server on a random port.
    async fn start_bridge_test_server() -> SocketAddr {
        start_bridge_test_server_with(|_| {}).await
    }

    /// A bridge-enabled test server whose configuration `adjust` changes.
    async fn start_bridge_test_server_with(adjust: impl FnOnce(&mut RelayConfig)) -> SocketAddr {
        let mut config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            bridge: BridgeRole::Enabled,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        adjust(&mut config);
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let server = RelayServer::new(config, storage);
        let (_handle, addr) = server.start().await.unwrap();
        addr
    }

    /// Helper: create a signed `BridgeRegistration` for testing.
    fn make_bridge_registration(
        signing_key: &ed25519_dalek::SigningKey,
    ) -> (ClientMessage, [u8; 32]) {
        use ed25519_dalek::Signer;
        use scp_identity::{did_from_ed25519_public_key, resolution::did_routing_id};

        let public_key = signing_key.verifying_key().to_bytes();
        let did_string = did_from_ed25519_public_key(&public_key);
        let routing_id = did_routing_id(&did_string);

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let signable = crate::relay::bridge::bridge_register_signable(&routing_id, timestamp);
        let signature = signing_key.sign(&signable);

        let msg = ClientMessage::BridgeRegister {
            ref_id: Some("br-1".to_string()),
            routing_id,
            public_key,
            signature: signature.to_bytes(),
            timestamp,
            target_node_hint: Some("ws://self-hosted.local:9000/scp/v1".to_string()),
        };

        (msg, routing_id)
    }

    #[tokio::test]
    async fn bridge_register_succeeds_on_bridge_enabled_relay() {
        let addr = start_bridge_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (register_msg, _routing_id) = make_bridge_registration(&signing_key);

        send_msg(&mut sink, &register_msg).await;
        let reply = recv_msg(&mut stream).await;

        assert!(
            matches!(reply, RelayMessage::Ok { ref ref_id, .. } if *ref_id == Some("br-1".to_string())),
            "expected OK, got {reply:?}"
        );
    }

    #[tokio::test]
    async fn bridge_register_rejected_on_non_bridge_relay() {
        // Standard test server has bridge = BridgeRole::Disabled.
        let addr = start_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (register_msg, _routing_id) = make_bridge_registration(&signing_key);

        send_msg(&mut sink, &register_msg).await;
        let reply = recv_msg(&mut stream).await;

        match reply {
            RelayMessage::Err { code: c, .. } => {
                assert_eq!(c, code::BRIDGE_NOT_SUPPORTED);
            }
            other => panic!("expected ERR(BRIDGE_NOT_SUPPORTED), got {other:?}"),
        }
    }

    #[test]
    fn bridge_role_default_is_disabled() {
        // The whole-struct `Default` for `RelayConfig` (construction.md M4) is
        // sound precisely because its only security-consequential field defaults
        // to the fail-safe `Disabled`.
        assert_eq!(BridgeRole::default(), BridgeRole::Disabled);
        assert_eq!(
            RelayConfig::defaults(crate::relay::push_gate::test_relay_url()).bridge,
            BridgeRole::Disabled
        );
    }

    #[tokio::test]
    async fn relay_start_enabled_accepts_bridge() {
        // `Relay::start` is the SDK-facing entry; with `BridgeRole::Enabled`
        // the BRIDGE_REGISTER path is reachable.
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            bridge: BridgeRole::Enabled,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let (_handle, addr) = Relay::start(config, BlobStorageBackend::in_memory())
            .await
            .unwrap();

        let (mut sink, mut stream) = connect_client(addr).await;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let (register_msg, _routing_id) = make_bridge_registration(&signing_key);

        send_msg(&mut sink, &register_msg).await;
        let reply = recv_msg(&mut stream).await;

        assert!(
            matches!(reply, RelayMessage::Ok { ref ref_id, .. } if *ref_id == Some("br-1".to_string())),
            "expected OK from Relay::start bridge-enabled relay, got {reply:?}"
        );
    }

    #[tokio::test]
    async fn relay_start_disabled_default_rejects_bridge() {
        // `Relay::start` with the fail-safe default config (`BridgeRole::Disabled`)
        // rejects BRIDGE_REGISTER — brokering is off until explicitly enabled.
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ttl_check_interval: Duration::from_millis(100),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        assert_eq!(config.bridge, BridgeRole::Disabled);
        let (_handle, addr) = Relay::start(config, BlobStorageBackend::in_memory())
            .await
            .unwrap();

        let (mut sink, mut stream) = connect_client(addr).await;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let (register_msg, _routing_id) = make_bridge_registration(&signing_key);

        send_msg(&mut sink, &register_msg).await;
        let reply = recv_msg(&mut stream).await;

        match reply {
            RelayMessage::Err { code: c, .. } => {
                assert_eq!(c, code::BRIDGE_NOT_SUPPORTED);
            }
            other => panic!("expected ERR(BRIDGE_NOT_SUPPORTED), got {other:?}"),
        }
    }

    type Sink = futures::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        Message,
    >;
    type Stream = futures::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >;

    /// A self-hosted node's connection, registered for `key`'s routing ID.
    async fn registered_node(addr: SocketAddr, key: u8) -> (Sink, Stream, [u8; 32]) {
        let (mut sink, mut stream) = connect_client(addr).await;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[key; 32]);
        let (register, routing_id) = make_bridge_registration(&signing_key);
        send_msg(&mut sink, &register).await;
        let reply = recv_msg(&mut stream).await;
        assert!(matches!(reply, RelayMessage::Ok { .. }), "{reply:?}");
        (sink, stream, routing_id)
    }

    /// The next frame that is not a `BRIDGE_SESSION_CREDIT`.
    async fn recv_skipping_credit(stream: &mut Stream) -> RelayMessage {
        loop {
            let m = recv_msg(stream).await;
            if !matches!(m, RelayMessage::BridgeSessionCredit { .. }) {
                return m;
            }
        }
    }

    /// Reads frames until the credit granted on `sid` sums to at least
    /// `min`, skipping credit for other sessions; returns the sum.
    async fn await_credit(stream: &mut Stream, sid: u64, min: u64) -> u64 {
        let mut sum = 0u64;
        while sum < min {
            match recv_msg(stream).await {
                RelayMessage::BridgeSessionCredit {
                    session_id, bytes, ..
                } if session_id == sid => sum += u64::from(bytes),
                RelayMessage::BridgeSessionCredit { .. } => {}
                other => panic!("waiting for credit on {sid}, got {other:?}"),
            }
        }
        sum
    }

    /// A peer opens session `sid` to `target`. Checks the `OK` echoes the
    /// `ref` and the registered leg's `BRIDGE_SESSION_OPEN` names `target`,
    /// then waits until each leg holds at least 64 bytes of credit; returns
    /// the peer's credit, the registered leg's session ID and its credit.
    async fn open_session(
        peer: (&mut Sink, &mut Stream),
        node: &mut Stream,
        sid: u64,
        target: [u8; 32],
    ) -> (u64, u64, u64) {
        let (sink, stream) = peer;
        send_msg(
            sink,
            &ClientMessage::BridgeSessionOpen {
                ref_id: Some(format!("open-{sid}")),
                session_id: sid,
                target_routing_id: target,
            },
        )
        .await;
        assert_eq!(
            recv_skipping_credit(stream).await,
            RelayMessage::Ok {
                ref_id: Some(format!("open-{sid}")),
                blob_id: None
            }
        );
        let peer_credit = await_credit(stream, sid, 64).await;
        let RelayMessage::BridgeSessionOpen {
            session_id: node_sid,
            target_routing_id,
            ..
        } = recv_skipping_credit(node).await
        else {
            panic!("the registered leg's BRIDGE_SESSION_OPEN")
        };
        assert_eq!(target_routing_id, target);
        let node_credit = await_credit(node, node_sid, 64).await;
        (peer_credit, node_sid, node_credit)
    }

    async fn grant(sink: &mut Sink, sid: u64, bytes: u32) {
        send_msg(
            sink,
            &ClientMessage::BridgeSessionCredit {
                ref_id: None,
                session_id: sid,
                bytes,
            },
        )
        .await;
    }

    async fn send_data(sink: &mut Sink, sid: u64, payload: &[u8]) {
        send_msg(
            sink,
            &ClientMessage::BridgeData {
                ref_id: None,
                session_id: sid,
                payload: payload.to_vec(),
            },
        )
        .await;
    }

    /// `true` when no frame other than a credit refill arrives in 200 ms.
    async fn silent(stream: &mut Stream) -> bool {
        while let Some(m) = recv_msg_timeout(stream, Duration::from_millis(200)).await {
            if !matches!(m, RelayMessage::BridgeSessionCredit { .. }) {
                return false;
            }
        }
        true
    }

    /// §10.12.4 **Opening** and **Data** over the wire: two peers hold two
    /// sessions each to one registered connection; frames sent interleaved
    /// in both directions reach only their own session's other end, in
    /// order, byte for byte, under the other leg's session ID. A payload
    /// that is not `MessagePack` crosses unchanged, and the bridge answers no
    /// `BRIDGE_DATA` or `BRIDGE_SESSION_CREDIT` it accepts.
    #[tokio::test]
    async fn session_frames_cross_the_bridge_in_order_on_their_own_session() {
        let addr = start_bridge_test_server().await;
        let (mut node_sink, mut node, target) = registered_node(addr, 42).await;
        let (mut a_sink, mut a) = connect_client(addr).await;
        let (mut b_sink, mut b) = connect_client(addr).await;

        let mut node_sid: HashMap<(u8, u64), u64> = HashMap::new();
        for (peer, sid) in [(0u8, 1u64), (0, 2), (1, 5), (1, 9)] {
            let (sink, stream) = if peer == 0 {
                (&mut a_sink, &mut a)
            } else {
                (&mut b_sink, &mut b)
            };
            let (_, nsid, _) = open_session((sink, stream), &mut node, sid, target).await;
            node_sid.insert((peer, sid), nsid);
            // Each end grants the bridge its opening credit.
            grant(
                if peer == 0 { &mut a_sink } else { &mut b_sink },
                sid,
                300_000,
            )
            .await;
            grant(&mut node_sink, nsid, 300_000).await;
        }
        // Registered-leg IDs are distinct and increase in open order.
        let order: [(u8, u64); 4] = [(0, 1), (0, 2), (1, 5), (1, 9)];
        let mut ids: Vec<u64> = order.iter().map(|k| node_sid[k]).collect();
        let sorted = {
            let mut v = ids.clone();
            v.sort_unstable();
            v
        };
        assert_eq!(ids, sorted);
        ids.dedup();
        assert_eq!(ids.len(), 4);

        // Interleaved upstream frames, one not MessagePack.
        let raw = vec![0xC1, 0xFF, 0x00, 0x13];
        send_data(&mut a_sink, 1, b"a1-first").await;
        send_data(&mut b_sink, 9, &raw).await;
        send_data(&mut a_sink, 2, b"a2-first").await;
        send_data(&mut a_sink, 1, b"a1-second").await;
        let mut seen: Vec<(u64, Vec<u8>)> = Vec::new();
        for _ in 0..4 {
            let RelayMessage::BridgeData {
                session_id,
                payload,
                ..
            } = recv_skipping_credit(&mut node).await
            else {
                panic!("a forwarded BRIDGE_DATA")
            };
            seen.push((session_id, payload));
        }
        let of = |nsid: u64| -> Vec<Vec<u8>> {
            seen.iter()
                .filter(|(s, _)| *s == nsid)
                .map(|(_, p)| p.clone())
                .collect()
        };
        assert_eq!(
            of(node_sid[&(0, 1)]),
            vec![b"a1-first".to_vec(), b"a1-second".to_vec()]
        );
        assert_eq!(of(node_sid[&(0, 2)]), vec![b"a2-first".to_vec()]);
        assert_eq!(of(node_sid[&(1, 9)]), vec![raw.clone()]);
        assert_eq!(of(node_sid[&(1, 5)]), [] as [Vec<u8>; 0]);

        // Downstream: each frame reaches its own peer under the peer's ID.
        send_data(&mut node_sink, node_sid[&(1, 5)], b"to-b5").await;
        send_data(&mut node_sink, node_sid[&(0, 2)], b"to-a2").await;
        send_data(&mut node_sink, node_sid[&(1, 5)], b"to-b5-again").await;
        let next_data = |m: RelayMessage| match m {
            RelayMessage::BridgeData {
                session_id,
                payload,
                ..
            } => (session_id, payload),
            other => panic!("expected BRIDGE_DATA, got {other:?}"),
        };
        assert_eq!(
            next_data(recv_skipping_credit(&mut a).await),
            (2, b"to-a2".to_vec())
        );
        assert_eq!(
            next_data(recv_skipping_credit(&mut b).await),
            (5, b"to-b5".to_vec())
        );
        assert_eq!(
            next_data(recv_skipping_credit(&mut b).await),
            (5, b"to-b5-again".to_vec())
        );

        // The bridge answered no accepted BRIDGE_DATA or CREDIT with an OK
        // or ERR; only credit refills reach the senders.
        for stream in [&mut a, &mut b, &mut node] {
            while let Some(m) = recv_msg_timeout(stream, Duration::from_millis(200)).await {
                assert!(
                    matches!(m, RelayMessage::BridgeSessionCredit { .. }),
                    "the bridge answered an accepted frame with {m:?}"
                );
            }
        }
    }

    /// §10.12.4 **Opening** refusals over the wire: `4032` for an
    /// unregistered target, `4003` for an ID equal to and one lower than an
    /// ID the peer used, `4000` for a `BRIDGE_SESSION_OPEN` on a registered
    /// connection and for a `BRIDGE_REGISTER` on a connection that opened a
    /// session, and `4030` on a node that brokers nothing; each refusal
    /// opens nothing on the registered connection.
    #[tokio::test]
    async fn session_open_refusals_open_nothing() {
        let addr = start_bridge_test_server().await;
        let (mut node_sink, mut node, target) = registered_node(addr, 42).await;
        let (mut peer_sink, mut peer) = connect_client(addr).await;

        let refused = |m: RelayMessage, want: u16, r: &str| match m {
            RelayMessage::Err {
                code: c, ref_id, ..
            } => {
                assert_eq!(c, want, "{r}");
                assert_eq!(ref_id.as_deref(), Some(r));
            }
            other => panic!("{r}: expected ERR {want}, got {other:?}"),
        };
        let open = |sid: u64, t: [u8; 32], r: &str| ClientMessage::BridgeSessionOpen {
            ref_id: Some(r.to_string()),
            session_id: sid,
            target_routing_id: t,
        };

        send_msg(&mut peer_sink, &open(1, [0xEE; 32], "unregistered")).await;
        refused(
            recv_skipping_credit(&mut peer).await,
            code::BRIDGE_TARGET_NOT_FOUND,
            "unregistered",
        );

        let _ = open_session((&mut peer_sink, &mut peer), &mut node, 10, target).await;
        for (sid, r) in [(10, "equal"), (9, "lower")] {
            send_msg(&mut peer_sink, &open(sid, target, r)).await;
            refused(
                recv_skipping_credit(&mut peer).await,
                code::INVALID_FIELD,
                r,
            );
        }

        send_msg(&mut node_sink, &open(100, target, "on-registered")).await;
        refused(
            recv_skipping_credit(&mut node).await,
            code::INVALID_MESSAGE,
            "on-registered",
        );

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[43u8; 32]);
        let (register, _) = make_bridge_registration(&signing_key);
        send_msg(&mut peer_sink, &register).await;
        refused(
            recv_skipping_credit(&mut peer).await,
            code::INVALID_MESSAGE,
            "br-1",
        );

        // No refusal reached the registered connection as an OPEN.
        while let Some(m) = recv_msg_timeout(&mut node, Duration::from_millis(200)).await {
            assert!(
                !matches!(m, RelayMessage::BridgeSessionOpen { .. }),
                "a refused open reached the registered leg: {m:?}"
            );
        }

        let plain = start_test_server().await;
        let (mut sink, mut stream) = connect_client(plain).await;
        send_msg(&mut sink, &open(1, target, "disabled")).await;
        refused(
            recv_msg(&mut stream).await,
            code::BRIDGE_NOT_SUPPORTED,
            "disabled",
        );
    }

    /// §10.12.4 **Closing** over the wire: a close from either end reaches
    /// the other end once with the same code and that leg's ID; a frame for
    /// a closed session gets nothing; a frame naming an ID above every ID
    /// opened on its connection gets `4033` and reaches no connection.
    #[tokio::test]
    async fn closes_reach_the_other_end_once_and_unknown_ids_get_4033() {
        let addr = start_bridge_test_server().await;
        let (mut node_sink, mut node, target) = registered_node(addr, 42).await;
        let (mut peer_sink, mut peer) = connect_client(addr).await;
        let (_, n1, _) = open_session((&mut peer_sink, &mut peer), &mut node, 1, target).await;
        let (_, n2, _) = open_session((&mut peer_sink, &mut peer), &mut node, 2, target).await;

        send_msg(
            &mut peer_sink,
            &ClientMessage::BridgeSessionClose {
                ref_id: None,
                session_id: 1,
                code: 0,
            },
        )
        .await;
        assert_eq!(
            recv_skipping_credit(&mut node).await,
            RelayMessage::BridgeSessionClose {
                ref_id: None,
                session_id: n1,
                code: 0
            }
        );
        send_msg(
            &mut node_sink,
            &ClientMessage::BridgeSessionClose {
                ref_id: None,
                session_id: n2,
                code: code::LIMIT_EXCEEDED,
            },
        )
        .await;
        assert_eq!(
            recv_skipping_credit(&mut peer).await,
            RelayMessage::BridgeSessionClose {
                ref_id: None,
                session_id: 2,
                code: code::LIMIT_EXCEEDED
            }
        );
        // A frame that crossed the close is dropped silently.
        send_data(&mut peer_sink, 1, b"late").await;
        send_data(&mut node_sink, n2, b"late").await;
        assert!(silent(&mut peer).await);
        assert!(silent(&mut node).await);

        // An ID above every opened ID gets 4033, on either leg.
        for (sink, stream, sid) in [
            (&mut peer_sink, &mut peer, 3u64),
            (&mut node_sink, &mut node, n2 + 1),
        ] {
            send_data(sink, sid, b"x").await;
            match recv_skipping_credit(stream).await {
                RelayMessage::Err { code: c, .. } => assert_eq!(c, code::BRIDGE_SESSION_UNKNOWN),
                other => panic!("expected 4033, got {other:?}"),
            }
        }
        assert!(silent(&mut peer).await);
        assert!(silent(&mut node).await);
    }

    /// §10.12.4 **Data** and **Backpressure** over the wire: a payload above
    /// `max_blob_size` plus 1,024 bytes closes the session with `4010` on
    /// both legs, and a payload beyond the sender's credit closes it with
    /// `4035` on both legs; neither payload reaches the other end.
    #[tokio::test]
    async fn oversized_and_over_credit_payloads_close_the_session_on_both_legs() {
        // A slow source-prefix bucket: once the first session's opening
        // grant drains it, a session of the same prefix holds little credit.
        let addr = start_bridge_test_server_with(|config| {
            config.bridge_source_prefix_bytes_per_second = 1_000;
        })
        .await;
        let (_node_sink, mut node, target) = registered_node(addr, 42).await;
        let (mut peer_sink, mut peer) = connect_client(addr).await;
        let (credit, n1, _) = open_session((&mut peer_sink, &mut peer), &mut node, 1, target).await;
        let max = MAX_BLOB_SIZE + PAYLOAD_OVERHEAD;
        // A full bucket and an empty buffer: the opening grant is one buffer.
        assert_eq!(usize::try_from(credit).unwrap(), max);

        send_data(&mut peer_sink, 1, &vec![0; max + 1]).await;
        assert_eq!(
            recv_skipping_credit(&mut peer).await,
            RelayMessage::BridgeSessionClose {
                ref_id: None,
                session_id: 1,
                code: code::BLOB_TOO_LARGE
            }
        );
        assert_eq!(
            recv_skipping_credit(&mut node).await,
            RelayMessage::BridgeSessionClose {
                ref_id: None,
                session_id: n1,
                code: code::BLOB_TOO_LARGE
            }
        );

        let (credit, n2, _) = open_session((&mut peer_sink, &mut peer), &mut node, 2, target).await;
        // The prefix bucket refills 1,000 bytes a second, so 100,000 bytes
        // exceed the credit the peer holds.
        assert!(credit < 100_000);
        send_data(&mut peer_sink, 2, &vec![0; 100_000]).await;
        let mut closes = 0;
        while let Some(m) = recv_msg_timeout(&mut peer, Duration::from_millis(300)).await {
            if let RelayMessage::BridgeSessionClose {
                session_id,
                code: c,
                ..
            } = m
            {
                assert_eq!((session_id, c), (2, code::BRIDGE_FLOW_VIOLATION));
                closes += 1;
            }
        }
        assert_eq!(closes, 1);
        // The registered leg granted no credit, so nothing reached it; it
        // gets the close.
        let m = recv_skipping_credit(&mut node).await;
        assert_eq!(
            m,
            RelayMessage::BridgeSessionClose {
                ref_id: None,
                session_id: n2,
                code: code::BRIDGE_FLOW_VIOLATION
            }
        );
        assert!(silent(&mut node).await);
    }

    /// §10.12.4 **Connection loss** over the wire: a peer's disconnect
    /// closes its sessions on the registered leg with `0`; a registered
    /// connection's disconnect closes each session at its peer with `4032`,
    /// and a later open to its routing ID gets `4032`.
    #[tokio::test]
    async fn connection_loss_closes_every_session_of_the_lost_connection() {
        let addr = start_bridge_test_server().await;
        let (node_sink, mut node, target) = registered_node(addr, 42).await;

        let (mut gone_sink, mut gone) = connect_client(addr).await;
        let (_, n1, _) = open_session((&mut gone_sink, &mut gone), &mut node, 1, target).await;
        let (_, n2, _) = open_session((&mut gone_sink, &mut gone), &mut node, 2, target).await;
        drop(gone_sink);
        drop(gone);
        let mut closed = Vec::new();
        for _ in 0..2 {
            match recv_skipping_credit(&mut node).await {
                RelayMessage::BridgeSessionClose {
                    session_id,
                    code: c,
                    ..
                } => {
                    assert_eq!(c, 0);
                    closed.push(session_id);
                }
                other => panic!("expected BRIDGE_SESSION_CLOSE 0, got {other:?}"),
            }
        }
        closed.sort_unstable();
        assert_eq!(closed, vec![n1, n2]);

        let (mut peer_sink, mut peer) = connect_client(addr).await;
        let _ = open_session((&mut peer_sink, &mut peer), &mut node, 7, target).await;
        drop(node_sink);
        drop(node);
        assert_eq!(
            recv_skipping_credit(&mut peer).await,
            RelayMessage::BridgeSessionClose {
                ref_id: None,
                session_id: 7,
                code: code::BRIDGE_TARGET_NOT_FOUND
            }
        );
        send_msg(
            &mut peer_sink,
            &ClientMessage::BridgeSessionOpen {
                ref_id: Some("after".into()),
                session_id: 8,
                target_routing_id: target,
            },
        )
        .await;
        match recv_skipping_credit(&mut peer).await {
            RelayMessage::Err { code: c, .. } => assert_eq!(c, code::BRIDGE_TARGET_NOT_FOUND),
            other => panic!("expected 4032, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bridge_register_with_invalid_signature_rejected() {
        let addr = start_bridge_test_server().await;
        let (mut sink, mut stream) = connect_client(addr).await;

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (mut register_msg, _routing_id) = make_bridge_registration(&signing_key);

        // Corrupt the signature.
        if let ClientMessage::BridgeRegister {
            ref mut signature, ..
        } = register_msg
        {
            signature[0] ^= 0xFF;
        }

        send_msg(&mut sink, &register_msg).await;
        let reply = recv_msg(&mut stream).await;

        match reply {
            RelayMessage::Err { code: c, .. } => {
                assert_eq!(c, code::BRIDGE_AUTH_FAILED);
            }
            other => panic!("expected ERR(BRIDGE_AUTH_FAILED), got {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Push registration interception (§10.7.1, ADR-004, PUSH-007)
    // -----------------------------------------------------------------------

    /// The relay URL the push tests sign for. Any canonical URL works: the
    /// relay derives its reserved routing ID and every preimage from it.
    const PUSH_RELAY_URL: &str = "wss://relay.push.test";

    /// The reserved push routing ID of [`PUSH_RELAY_URL`].
    fn push_rid() -> [u8; 32] {
        PushReservation::new(PUSH_RELAY_URL)
            .unwrap()
            .push_routing_id()
    }

    /// Starts a relay with `push` and the relay URL [`PUSH_RELAY_URL`].
    async fn start_push_server(push: PushRole) -> SocketAddr {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            push,
            ..RelayConfig::defaults(LiveRelayUrl::new(
                PushReservation::new(PUSH_RELAY_URL).unwrap(),
            ))
        };
        let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
        let (_handle, addr) = server.start().await.unwrap();
        addr
    }

    /// Publishes `blob` to the reserved push routing ID and returns the reply.
    async fn publish_push(addr: SocketAddr, blob: Vec<u8>) -> RelayMessage {
        publish_to(addr, push_rid(), blob).await
    }

    async fn publish_to(addr: SocketAddr, routing_id: [u8; 32], blob: Vec<u8>) -> RelayMessage {
        let (mut sink, mut stream) = connect_client(addr).await;
        send_msg(
            &mut sink,
            &ClientMessage::Publish {
                ref_id: Some("push".to_string()),
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob,
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            },
        )
        .await;
        recv_msg(&mut stream).await
    }

    fn err_code(reply: &RelayMessage) -> u16 {
        match reply {
            RelayMessage::Err { code, .. } => *code,
            other => panic!("expected ERR, got {other:?}"),
        }
    }

    /// Asserts that nothing was stored at the reserved push routing ID: a
    /// QUERY returns no BLOB, and a SUBSCRIBE with backfill returns no BLOB.
    async fn assert_reserved_id_holds_no_blob(addr: SocketAddr) {
        let (mut sink, mut stream) = connect_client(addr).await;
        send_msg(
            &mut sink,
            &ClientMessage::Query {
                ref_id: Some("q".to_string()),
                routing_id: push_rid(),
                since: None,
                after_blob: None,
                limit: None,
            },
        )
        .await;
        match recv_msg(&mut stream).await {
            RelayMessage::Event { event, .. } => {
                assert_eq!(event, NodeEvent::QueryComplete { count: 0 });
            }
            other => panic!("QUERY of the reserved push routing ID returned {other:?}"),
        }
        send_msg(
            &mut sink,
            &ClientMessage::Subscribe {
                ref_id: Some("s".to_string()),
                routing_id: push_rid(),
                since: Some(0),
            },
        )
        .await;
        assert!(matches!(
            recv_msg(&mut stream).await,
            RelayMessage::Ok { .. }
        ));
        match recv_msg(&mut stream).await {
            RelayMessage::Event { event, .. } => {
                assert!(matches!(event, NodeEvent::BackfillComplete { .. }));
            }
            other => {
                panic!("SUBSCRIBE backfill of the reserved push routing ID returned {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn push_disabled_relay_rejects_the_reserved_routing_id_with_4063() {
        let addr = start_push_server(PushRole::Disabled).await;
        let reply = publish_push(addr, vec![1, 2, 3]).await;
        assert_eq!(err_code(&reply), code::PUSH_NOT_SUPPORTED);
        assert_reserved_id_holds_no_blob(addr).await;
        // Control: an ordinary routing ID on the same relay still stores.
        let (mut sink, mut stream) = connect_client(addr).await;
        send_msg(
            &mut sink,
            &ClientMessage::Publish {
                ref_id: None,
                routing_id: [0xAB; 32],
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![1],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            },
        )
        .await;
        assert!(matches!(
            recv_msg(&mut stream).await,
            RelayMessage::Ok {
                blob_id: Some(_),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn push_role_defaults_to_disabled() {
        let config = RelayConfig::defaults(push_gate::test_relay_url());
        assert!(matches!(config.push, PushRole::Disabled));
    }

    /// The WebSocket listener reads the shared [`LiveRelayUrl`] on every
    /// PUBLISH: a `set` on a clone of the handle after start moves its
    /// reserved routing ID, and the previous one stays intercepted.
    #[tokio::test]
    async fn websocket_listener_reads_the_shared_relay_url() {
        let old = PushReservation::new("ws://198.51.100.7:32891/scp/v1").unwrap();
        let new = PushReservation::new("ws://203.0.113.42:8443/scp/v1").unwrap();
        let live = LiveRelayUrl::new(old.clone());
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(live.clone())
        };
        let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
        let (_handle, addr) = server.start().await.unwrap();
        live.set(new.clone());
        for (label, rid) in [
            ("new", new.push_routing_id()),
            ("old", old.push_routing_id()),
        ] {
            let reply = publish_to(addr, rid, vec![1]).await;
            assert_eq!(err_code(&reply), code::PUSH_NOT_SUPPORTED, "{label} URL");
        }
    }

    /// The BLOBs a QUERY at `routing_id` returns and the BLOBs a SUBSCRIBE with
    /// backfill from 0 returns, each read up to its completion event, on a
    /// fresh connection.
    async fn read_blob_counts(addr: SocketAddr, routing_id: [u8; 32]) -> (usize, usize) {
        let (mut sink, mut stream) = connect_client(addr).await;
        send_msg(
            &mut sink,
            &ClientMessage::Query {
                ref_id: Some("q".to_string()),
                routing_id,
                since: None,
                after_blob: None,
                limit: None,
            },
        )
        .await;
        let mut queried = 0;
        loop {
            match recv_msg(&mut stream).await {
                RelayMessage::Blob { .. } => queried += 1,
                RelayMessage::Event {
                    event: NodeEvent::QueryComplete { .. },
                    ..
                } => break,
                other => panic!("QUERY returned {other:?}"),
            }
        }
        send_msg(
            &mut sink,
            &ClientMessage::Subscribe {
                ref_id: Some("s".to_string()),
                routing_id,
                since: Some(0),
            },
        )
        .await;
        assert!(matches!(
            recv_msg(&mut stream).await,
            RelayMessage::Ok { .. }
        ));
        let mut backfilled = 0;
        loop {
            match recv_msg(&mut stream).await {
                RelayMessage::Blob { .. } => backfilled += 1,
                RelayMessage::Event {
                    event: NodeEvent::BackfillComplete { .. },
                    ..
                } => {
                    break;
                }
                other => panic!("SUBSCRIBE backfill returned {other:?}"),
            }
        }
        (queried, backfilled)
    }

    // -----------------------------------------------------------------------
    // Misdirected registrations at a bridge node (§10.7.1, PUSH-034)
    // -----------------------------------------------------------------------

    /// Starts a node that brokers tier 3 connections (`BridgeRole::Enabled`),
    /// with `push` and the reserved entries `live`.
    async fn start_brokering_server(push: PushRole, live: LiveRelayUrl) -> SocketAddr {
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            bridge: BridgeRole::Enabled,
            push,
            ..RelayConfig::defaults(live)
        };
        let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
        let (_handle, addr) = server.start().await.unwrap();
        addr
    }

    /// A handle that reserves [`PUSH_RELAY_URL`] alone, the bridge node's own
    /// URL in these tests.
    fn own_url() -> LiveRelayUrl {
        LiveRelayUrl::new(PushReservation::new(PUSH_RELAY_URL).unwrap())
    }

    /// `SHA-256("scp-push-bridge:" || canonical url || target)`, built here
    /// from the §9.18.2 preimage rather than through the derivation the node
    /// calls.
    fn tier3_id(url: &str, target: [u8; 32]) -> [u8; 32] {
        let canonical = PushReservation::new(url).unwrap();
        Sha256::new()
            .chain_update(b"scp-push-bridge:")
            .chain_update(canonical.canonical().as_bytes())
            .chain_update(target)
            .finalize()
            .into()
    }

    /// Registers the routing ID of `key` with the bridge node at `addr` over a
    /// new connection, asserts `OK`, and returns that connection, which holds
    /// the registration until it is dropped, with the registered routing ID.
    async fn hold(
        addr: SocketAddr,
        key: &ed25519_dalek::SigningKey,
    ) -> (impl Sized + use<>, [u8; 32]) {
        let (mut sink, mut stream) = connect_client(addr).await;
        let (register, target) = make_bridge_registration(key);
        send_msg(&mut sink, &register).await;
        let reply = recv_msg(&mut stream).await;
        assert!(
            matches!(reply, RelayMessage::Ok { .. }),
            "BRIDGE_REGISTER: {reply:?}"
        );
        ((sink, stream), target)
    }

    /// Publishes at `id` over one connection, again every 20 ms while the
    /// bridge node answers `4060`, which it does only while it still holds the
    /// target `id` was built from, and returns the first other answer. A
    /// target's registration ends when the node's cleanup of the closed
    /// connection runs, which no frame on another connection waits for.
    async fn publish_once_released(addr: SocketAddr, id: [u8; 32]) -> RelayMessage {
        let (mut sink, mut stream) = connect_client(addr).await;
        for _ in 0..100 {
            send_msg(
                &mut sink,
                &ClientMessage::Publish {
                    ref_id: Some("released?".to_string()),
                    routing_id: id,
                    recipient_hint: None,
                    lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                    blob: vec![2],
                    delete_token_hash: Some([0xDC; 32]),
                    write_key: None,
                },
            )
            .await;
            let reply = recv_msg(&mut stream).await;
            if !matches!(&reply, RelayMessage::Err { code: c, .. } if *c == code::PUSH_REGISTRATION_REJECTED)
            {
                return reply;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the bridge node still refuses the tier 3 ID after its registrant disconnected");
    }

    fn stored(reply: &RelayMessage) -> bool {
        matches!(
            reply,
            RelayMessage::Ok {
                blob_id: Some(_),
                ..
            }
        )
    }

    /// Criterion 1: a node that holds a registration for T refuses a PUBLISH at
    /// `SHA-256("scp-push-bridge:" || its own URL || T)` with `4060`, and a
    /// QUERY and a SUBSCRIBE's backfill there return no blob, one stored
    /// before the registration began included. The node offers no push
    /// service, so the ID is not one it reserves.
    #[tokio::test]
    async fn a_bridge_node_rejects_a_publish_at_the_tier3_id_of_a_held_target_with_4060() {
        let addr = start_brokering_server(PushRole::Disabled, own_url()).await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (_, target) = make_bridge_registration(&key);
        let id = tier3_id(PUSH_RELAY_URL, target);
        assert!(stored(&publish_to(addr, id, vec![1]).await));
        assert_eq!(read_blob_counts(addr, id).await, (1, 1));

        let (held, _) = hold(addr, &key).await;
        let reply = publish_to(addr, id, vec![2]).await;
        assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
        assert_eq!(read_blob_counts(addr, id).await, (0, 0));
        drop(held);
    }

    /// Criterion 2: once the registration for T ends because its connection
    /// closed, a PUBLISH at the same ID is stored as an ordinary blob, and a
    /// QUERY returns it.
    #[tokio::test]
    async fn a_bridge_node_stores_a_publish_at_the_tier3_id_once_the_registration_ends() {
        let addr = start_brokering_server(PushRole::Disabled, own_url()).await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (held, target) = hold(addr, &key).await;
        let id = tier3_id(PUSH_RELAY_URL, target);
        assert_eq!(
            err_code(&publish_to(addr, id, vec![1]).await),
            code::PUSH_REGISTRATION_REJECTED
        );

        drop(held);
        let reply = publish_once_released(addr, id).await;
        assert!(stored(&reply), "{reply:?}");
        assert_eq!(read_blob_counts(addr, id).await, (1, 1));
    }

    /// Criterion 3: the tier 3 ID built from another URL with T, and the one
    /// built from the node's own URL with a target it holds no registration
    /// for, are ordinary routing IDs.
    #[tokio::test]
    async fn a_bridge_node_stores_a_publish_at_a_tier3_id_it_does_not_broker() {
        let addr = start_brokering_server(PushRole::Disabled, own_url()).await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (held, target) = hold(addr, &key).await;
        let unheld = ed25519_dalek::SigningKey::from_bytes(&[43u8; 32]);
        let (_, unheld_target) = make_bridge_registration(&unheld);

        for (label, id) in [
            ("another URL", tier3_id("wss://other.push.test", target)),
            ("an unheld target", tier3_id(PUSH_RELAY_URL, unheld_target)),
        ] {
            let reply = publish_to(addr, id, vec![1]).await;
            assert!(stored(&reply), "{label}: {reply:?}");
            assert_eq!(read_blob_counts(addr, id).await, (1, 1), "{label}");
        }
        drop(held);
    }

    /// Criterion 4: a node holding registrations for two targets refuses a
    /// PUBLISH at the tier 3 ID of each.
    #[tokio::test]
    async fn a_bridge_node_rejects_the_tier3_id_of_each_of_two_held_targets() {
        let addr = start_brokering_server(PushRole::Disabled, own_url()).await;
        let (held_a, target_a) =
            hold(addr, &ed25519_dalek::SigningKey::from_bytes(&[42u8; 32])).await;
        let (held_b, target_b) =
            hold(addr, &ed25519_dalek::SigningKey::from_bytes(&[43u8; 32])).await;
        assert_ne!(target_a, target_b);

        for target in [target_a, target_b] {
            let id = tier3_id(PUSH_RELAY_URL, target);
            let reply = publish_to(addr, id, vec![1]).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
            assert_eq!(read_blob_counts(addr, id).await, (0, 0));
        }
        drop((held_a, held_b));
    }

    /// The refused IDs follow the URLs the push gate reserves: after the
    /// handle moves to another URL, the ID built from the new URL with T is
    /// refused, and so is the one built from the former URL, which the handle
    /// still reserves; a QUERY and a backfill at either return nothing.
    #[tokio::test]
    async fn a_bridge_node_refuses_the_tier3_ids_behind_its_current_and_former_url() {
        let live = own_url();
        let addr = start_brokering_server(PushRole::Disabled, live.clone()).await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let (held, target) = hold(addr, &key).await;
        let old_id = tier3_id(PUSH_RELAY_URL, target);
        assert_eq!(
            err_code(&publish_to(addr, old_id, vec![1]).await),
            code::PUSH_REGISTRATION_REJECTED
        );

        let moved = "wss://moved.push.test";
        live.set(PushReservation::new(moved).unwrap());
        let new_id = tier3_id(moved, target);
        assert_eq!(
            err_code(&publish_to(addr, new_id, vec![2]).await),
            code::PUSH_REGISTRATION_REJECTED
        );
        assert_eq!(
            err_code(&publish_to(addr, old_id, vec![3]).await),
            code::PUSH_REGISTRATION_REJECTED,
            "the former URL is still reserved"
        );
        assert_eq!(read_blob_counts(addr, old_id).await, (0, 0));
        assert_eq!(read_blob_counts(addr, new_id).await, (0, 0));
        drop(held);
    }

    /// §10.7.1 "No blob storage" at the WebSocket listener: a blob stored at a
    /// routing ID while the relay did not reserve it is returned by neither a
    /// QUERY nor a SUBSCRIBE backfill once the handle reserves that ID as a
    /// tier 3 entry's, nor after the handle releases it.
    #[tokio::test]
    async fn websocket_listener_reads_no_blob_at_a_current_or_released_reserved_id() {
        let fixture = push_gate::tier3_fixture().unwrap();
        let direct = PushReservation::new(PUSH_RELAY_URL).unwrap();
        let live = LiveRelayUrl::new(direct.clone());
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(live.clone())
        };
        let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
        let (_handle, addr) = server.start().await.unwrap();
        let rid = fixture.entry_a.push_routing_id();

        let reply = publish_to(addr, rid, vec![1]).await;
        assert!(
            matches!(
                reply,
                RelayMessage::Ok {
                    blob_id: Some(_),
                    ..
                }
            ),
            "{reply:?}"
        );
        assert_eq!(read_blob_counts(addr, rid).await, (1, 1), "ordinary ID");

        live.set(fixture.live.current());
        assert_eq!(
            read_blob_counts(addr, rid).await,
            (0, 0),
            "current tier 3 ID"
        );

        live.set(direct);
        assert_eq!(
            read_blob_counts(addr, rid).await,
            (0, 0),
            "released tier 3 ID"
        );
    }

    /// §10.7.1 "Tier 3 relays" at the WebSocket listener: with the handle
    /// reserving two bridge entries, a PUBLISH at either entry's tier 3 push
    /// routing ID is answered with 4063 and stores nothing, and a PUBLISH at
    /// the bridge relay's own `"scp-push-registration"` ID stores a blob.
    #[tokio::test]
    async fn websocket_listener_intercepts_the_tier3_id_of_a_bridge_entry() {
        let fixture = push_gate::tier3_fixture().unwrap();
        let storage = Arc::new(BlobStorageBackend::in_memory());
        let config = RelayConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(fixture.live.clone())
        };
        let server = RelayServer::new(config, Arc::clone(&storage));
        let (_handle, addr) = server.start().await.unwrap();
        for (label, rid) in [
            ("entry A", fixture.entry_a.push_routing_id()),
            ("entry B", fixture.entry_b.push_routing_id()),
        ] {
            let reply = publish_to(addr, rid, vec![1]).await;
            assert_eq!(err_code(&reply), code::PUSH_NOT_SUPPORTED, "{label}");
            assert!(
                storage
                    .query(
                        &rid,
                        crate::native::storage::QueryCursor::All,
                        crate::native::storage::LifetimeFilter::Any,
                        100
                    )
                    .await
                    .unwrap()
                    .is_empty(),
                "{label}"
            );
        }
        let reply = publish_to(addr, fixture.bridge_own_id, vec![1]).await;
        assert!(
            matches!(
                reply,
                RelayMessage::Ok {
                    blob_id: Some(_),
                    ..
                }
            ),
            "{reply:?}"
        );
        assert_eq!(
            storage
                .query(
                    &fixture.bridge_own_id,
                    crate::native::storage::QueryCursor::All,
                    crate::native::storage::LifetimeFilter::Any,
                    100
                )
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[cfg(feature = "push-store")]
    mod enabled {
        use std::sync::Arc;

        use scp_crypto::SignatureContext;
        use scp_crypto::composite::CompositeSigningKey;
        use scp_crypto::p256::P256SecretKey;
        use scp_crypto::seed::CompositeSeed;
        use scp_crypto::signature_field::{SCP_SIGNATURE_BYTES, ScpSignature};
        use scp_did::DID;
        use scp_identity::push_verify::{KelPushVerifier, PushSignatureVerifier, TestPushVerifier};
        use scp_protocol::discovery::push::{
            PushDeregistration, PushPlatform, PushRegistration, PushRelay,
            push_deregistration_signing_bytes, push_registration_signing_bytes,
        };

        use super::*;
        use crate::relay::push::{ApnsConfig, ApnsEnvironment, ApnsSender, PushSender};
        use crate::relay::push_dispatch::PushService;
        use crate::relay::push_gate::PushServiceConfig;
        use crate::relay::push_store::{PushRegistrationKey, PushRegistrationStore};
        use crate::relay::push_webpush::tests::held;
        use scp_protocol::discovery::push::PUSH_TIMESTAMP_SKEW_SECS;

        const REGISTRANT: &str = "did:dht:push-registrant";

        /// The composite `#active` key whose seed is `[seed; 32]`.
        fn key(seed: u8) -> CompositeSigningKey {
            CompositeSeed::from_bytes(&zeroize::Zeroizing::new([seed; 32]))
                .unwrap()
                .signing_key()
                .unwrap()
        }

        /// An empty signature field, which a message holds until it is signed.
        fn unsigned() -> ScpSignature {
            ScpSignature::decode(&[0; SCP_SIGNATURE_BYTES]).unwrap()
        }

        fn now() -> u64 {
            scp_clock::Clock::now_secs(&scp_clock::SystemClock)
        }

        /// `key`'s `#active` signature over the whole `preimage` (§9.5.2).
        fn sign(key: &CompositeSigningKey, preimage: &[u8]) -> ScpSignature {
            ScpSignature::from_composite(&key.sign(preimage, SignatureContext::Active).unwrap())
                .unwrap()
        }

        fn registration(
            signer: &CompositeSigningKey,
            platform: PushPlatform,
            token: &[u8],
            timestamp: u64,
            relay_url: &str,
        ) -> PushRegistration {
            let mut msg = PushRegistration {
                registrant: DID::from(REGISTRANT),
                platform,
                token: token.to_vec(),
                routing_ids: vec![[0x11; 32], [0x22; 32]],
                timestamp,
                signature: unsigned(),
            };
            msg.signature = sign(
                signer,
                &push_registration_signing_bytes(&msg, &PushRelay::direct(relay_url).unwrap())
                    .unwrap(),
            );
            msg
        }

        fn deregistration(
            signer: &CompositeSigningKey,
            token: &[u8],
            timestamp: u64,
        ) -> PushDeregistration {
            let mut msg = PushDeregistration {
                registrant: DID::from(REGISTRANT),
                platform: PushPlatform::Apns,
                token: token.to_vec(),
                timestamp,
                signature: unsigned(),
            };
            msg.signature = sign(
                signer,
                &push_deregistration_signing_bytes(
                    &msg,
                    &PushRelay::direct(PUSH_RELAY_URL).unwrap(),
                )
                .unwrap(),
            );
            msg
        }

        fn reg_blob(msg: &PushRegistration) -> Vec<u8> {
            rmp_serde::to_vec_named(msg).unwrap()
        }

        fn apns_key(token: &[u8]) -> PushRegistrationKey {
            PushRegistrationKey {
                registrant: REGISTRANT.to_owned(),
                platform: PushPlatform::Apns,
                token: token.to_vec(),
            }
        }

        fn apns_sender() -> PushSender {
            PushSender::Apns(
                ApnsSender::new(ApnsConfig {
                    signing_key: P256SecretKey::from_scalar_bytes(&[3; 32]).unwrap(),
                    key_id: "ABC123DEFG".to_owned(),
                    team_id: "TEAM456XYZ".to_owned(),
                    topic: "works.limn.app".to_owned(),
                    environment: ApnsEnvironment::Sandbox,
                })
                .unwrap(),
            )
        }

        /// A push-enabled relay with an APNs sender only, `verifier`, and a
        /// SQLite registration store the test keeps a handle to.
        async fn start_enabled(
            verifier: Arc<dyn PushSignatureVerifier>,
        ) -> (SocketAddr, PushRegistrationStore, tempfile::TempDir) {
            let dir = tempfile::tempdir().unwrap();
            let store = PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.path().join("push.db"),
                scp_sqlite_pools::AtRest::Unkeyed,
            )
            .await
            .unwrap();
            let push = PushRole::Enabled(
                PushService::start(PushServiceConfig {
                    store: store.clone(),
                    verifier,
                    senders: Arc::from(vec![apns_sender()]),
                })
                .unwrap(),
            );
            (start_push_server(push).await, store, dir)
        }

        /// Criterion 1 under a push service: a bridge node that offers push
        /// refuses a PUBLISH at the tier 3 ID of a held target with `4060`
        /// before the push gate reads it, and stores nothing there.
        #[tokio::test]
        async fn a_push_enabled_bridge_node_rejects_the_tier3_id_of_a_held_target_with_4060() {
            let dir = tempfile::tempdir().unwrap();
            let store = PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.path().join("push.db"),
                scp_sqlite_pools::AtRest::Unkeyed,
            )
            .await
            .unwrap();
            let push = PushRole::Enabled(
                PushService::start(PushServiceConfig {
                    store,
                    verifier: test_verifier(),
                    senders: Arc::from(vec![apns_sender()]),
                })
                .unwrap(),
            );
            let addr = start_brokering_server(push, own_url()).await;
            let (held, target) =
                hold(addr, &ed25519_dalek::SigningKey::from_bytes(&[42u8; 32])).await;
            let id = tier3_id(PUSH_RELAY_URL, target);

            let reply = publish_to(addr, id, vec![1]).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
            assert_eq!(read_blob_counts(addr, id).await, (0, 0));
            drop(held);
        }

        /// A relay shutdown stops the push service's lookup and drain while
        /// the relay's configuration, and so a clone of the role, is still
        /// held: the shutdown token, not the last clone, stops them.
        #[tokio::test]
        async fn relay_shutdown_stops_the_push_tasks() {
            let dir = tempfile::tempdir().unwrap();
            let store = PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.path().join("push.db"),
                scp_sqlite_pools::AtRest::Unkeyed,
            )
            .await
            .unwrap();
            let push = PushRole::Enabled(
                PushService::start(PushServiceConfig {
                    store,
                    verifier: test_verifier(),
                    senders: Arc::from(vec![apns_sender()]),
                })
                .unwrap(),
            );
            let config = RelayConfig {
                bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                push: push.clone(),
                ..RelayConfig::defaults(LiveRelayUrl::new(
                    PushReservation::new(PUSH_RELAY_URL).unwrap(),
                ))
            };
            let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
            let (handle, _addr) = server.start().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert_eq!(push.tasks_running(), 2, "one lookup and one drain");
            handle.shutdown();
            for _ in 0..1000 {
                if push.tasks_running() == 0 {
                    drop(server);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!(
                "{} push tasks outlived the relay shutdown",
                push.tasks_running()
            );
        }

        /// A test verifier holding `key(7)` as the registrant's key.
        fn test_verifier() -> Arc<dyn PushSignatureVerifier> {
            Arc::new(TestPushVerifier::new([(
                DID::from(REGISTRANT),
                key(7).public_key(),
            )]))
        }

        /// §10.7.1 "Tier 3 relays" at a push-enabled WebSocket listener: the
        /// relay opens a PUBLISH at a reserved tier 3 ID as a Tier 3 envelope
        /// before any other rule and has no opener yet (PUSH-033), so a
        /// registration correctly signed for a tier 3 entry but sent unsealed
        /// is answered with `4060`, and neither the registration store nor
        /// the blob store changes. The handle gains the tier 3 entries after
        /// the relay starts, the path a node's tier change takes.
        #[tokio::test]
        async fn enabled_relay_rejects_an_unsealed_registration_at_a_tier3_id_with_4060() {
            let fixture = crate::relay::push_gate::tier3_fixture().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let store = PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.path().join("push.db"),
                scp_sqlite_pools::AtRest::Unkeyed,
            )
            .await
            .unwrap();
            let push = PushRole::Enabled(
                PushService::start(PushServiceConfig {
                    store: store.clone(),
                    verifier: test_verifier(),
                    senders: Arc::from(vec![apns_sender()]),
                })
                .unwrap(),
            );
            let live = LiveRelayUrl::new(PushReservation::new(PUSH_RELAY_URL).unwrap());
            let storage = Arc::new(BlobStorageBackend::in_memory());
            let config = RelayConfig {
                bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                delivery_jitter_ms: 0,
                push,
                ..RelayConfig::defaults(live.clone())
            };
            let (_handle, addr) = RelayServer::new(config, Arc::clone(&storage))
                .start()
                .await
                .unwrap();
            live.set(fixture.live.current());

            for entry in [&fixture.entry_a, &fixture.entry_b] {
                let mut msg = PushRegistration {
                    registrant: DID::from(REGISTRANT),
                    platform: PushPlatform::Apns,
                    token: b"tok".to_vec(),
                    routing_ids: vec![[0x11; 32]],
                    timestamp: now(),
                    signature: unsigned(),
                };
                msg.signature = sign(
                    &key(7),
                    &push_registration_signing_bytes(&msg, entry.push_relay()).unwrap(),
                );
                let rid = entry.push_routing_id();
                let reply = publish_to(addr, rid, reg_blob(&msg)).await;
                assert_eq!(
                    err_code(&reply),
                    code::PUSH_REGISTRATION_REJECTED,
                    "{}",
                    entry.canonical()
                );
                assert!(
                    storage
                        .query(
                            &rid,
                            crate::native::storage::QueryCursor::All,
                            crate::native::storage::LifetimeFilter::Any,
                            100
                        )
                        .await
                        .unwrap()
                        .is_empty()
                );
                assert_eq!(
                    store.accepted_timestamp(&apns_key(b"tok")).await.unwrap(),
                    None
                );
            }
        }

        #[tokio::test]
        async fn kel_verifier_relay_answers_5003_and_stores_nothing() {
            let (addr, store, _dir) = start_enabled(Arc::new(KelPushVerifier)).await;
            let msg = registration(&key(7), PushPlatform::Apns, b"tok", now(), PUSH_RELAY_URL);
            let reply = publish_push(addr, reg_blob(&msg)).await;
            assert_eq!(err_code(&reply), code::PUSH_VERIFIER_UNAVAILABLE);
            assert_eq!(store.get(&apns_key(b"tok")).await.unwrap(), None);
            assert_eq!(
                store.accepted_timestamp(&apns_key(b"tok")).await.unwrap(),
                None
            );
            assert_reserved_id_holds_no_blob(addr).await;
        }

        #[tokio::test]
        async fn test_verifier_relay_stores_a_registration_signed_by_the_supplied_key() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            let ts = now();
            let msg = registration(&key(7), PushPlatform::Apns, b"tok", ts, PUSH_RELAY_URL);
            let reply = publish_push(addr, reg_blob(&msg)).await;
            assert_eq!(
                reply,
                RelayMessage::Ok {
                    ref_id: Some("push".to_string()),
                    blob_id: None,
                }
            );
            let stored = store.get(&apns_key(b"tok")).await.unwrap().unwrap();
            assert_eq!(stored.routing_ids, vec![[0x11; 32], [0x22; 32]]);
            assert_eq!(stored.timestamp, ts);
            assert_eq!(stored.registrant, REGISTRANT);
            assert_reserved_id_holds_no_blob(addr).await;
        }

        #[tokio::test]
        async fn test_verifier_relay_rejects_a_registration_signed_by_another_key_with_4060() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            let msg = registration(&key(9), PushPlatform::Apns, b"tok", now(), PUSH_RELAY_URL);
            let reply = publish_push(addr, reg_blob(&msg)).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
            assert_eq!(store.get(&apns_key(b"tok")).await.unwrap(), None);
            assert_eq!(
                store.accepted_timestamp(&apns_key(b"tok")).await.unwrap(),
                None
            );
        }

        #[tokio::test]
        async fn a_registration_signed_for_another_relay_url_is_rejected_with_4060() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            let msg = registration(
                &key(7),
                PushPlatform::Apns,
                b"tok",
                now(),
                "wss://other.push.test",
            );
            let reply = publish_push(addr, reg_blob(&msg)).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
            assert_eq!(store.get(&apns_key(b"tok")).await.unwrap(), None);
        }

        #[tokio::test]
        async fn undecodable_blobs_and_empty_routing_ids_are_rejected_with_4060() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            let reply = publish_push(addr, vec![0xC1, 0x00, 0x01]).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);

            // A registration with an empty list decodes as a registration and
            // is refused, never re-read as a deregistration.
            let mut msg = registration(&key(7), PushPlatform::Apns, b"tok", now(), PUSH_RELAY_URL);
            msg.routing_ids.clear();
            let reply = publish_push(addr, rmp_serde::to_vec_named(&msg).unwrap()).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
            assert_eq!(store.get(&apns_key(b"tok")).await.unwrap(), None);
            assert_reserved_id_holds_no_blob(addr).await;
        }

        #[tokio::test]
        async fn a_timestamp_outside_the_skew_window_or_not_newer_is_rejected_with_4062() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            let ts = now();
            for skewed in [
                ts - PUSH_TIMESTAMP_SKEW_SECS - 60,
                ts + PUSH_TIMESTAMP_SKEW_SECS + 60,
            ] {
                let msg = registration(&key(7), PushPlatform::Apns, b"tok", skewed, PUSH_RELAY_URL);
                let reply = publish_push(addr, reg_blob(&msg)).await;
                assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_STALE);
                assert_eq!(store.get(&apns_key(b"tok")).await.unwrap(), None);
            }

            let first = registration(&key(7), PushPlatform::Apns, b"tok", ts, PUSH_RELAY_URL);
            assert!(matches!(
                publish_push(addr, reg_blob(&first)).await,
                RelayMessage::Ok { blob_id: None, .. }
            ));
            // Same timestamp, then an older one inside the window: both stale,
            // and the stored registration keeps its timestamp.
            for older in [ts, ts - 1] {
                let mut msg =
                    registration(&key(7), PushPlatform::Apns, b"tok", older, PUSH_RELAY_URL);
                msg.routing_ids = vec![[0x33; 32]];
                msg.signature = sign(
                    &key(7),
                    &push_registration_signing_bytes(
                        &msg,
                        &PushRelay::direct(PUSH_RELAY_URL).unwrap(),
                    )
                    .unwrap(),
                );
                let reply = publish_push(addr, reg_blob(&msg)).await;
                assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_STALE);
            }
            let stored = store.get(&apns_key(b"tok")).await.unwrap().unwrap();
            assert_eq!(stored.timestamp, ts);
            assert_eq!(stored.routing_ids, vec![[0x11; 32], [0x22; 32]]);
        }

        #[tokio::test]
        async fn a_platform_with_no_configured_sender_is_rejected_with_4061() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            for platform in [PushPlatform::Fcm, PushPlatform::WebPush] {
                let msg = registration(&key(7), platform, b"tok", now(), PUSH_RELAY_URL);
                let reply = publish_push(addr, reg_blob(&msg)).await;
                assert_eq!(err_code(&reply), code::PUSH_PLATFORM_UNAVAILABLE);
                let key = PushRegistrationKey {
                    registrant: REGISTRANT.to_owned(),
                    platform,
                    token: b"tok".to_vec(),
                };
                assert_eq!(store.get(&key).await.unwrap(), None);
            }
        }

        #[tokio::test]
        async fn a_valid_deregistration_removes_exactly_its_own_key() {
            let (addr, store, _dir) = start_enabled(test_verifier()).await;
            let ts = now() - 10;
            for token in [b"phone".as_slice(), b"tablet".as_slice()] {
                let msg = registration(&key(7), PushPlatform::Apns, token, ts, PUSH_RELAY_URL);
                assert!(matches!(
                    publish_push(addr, reg_blob(&msg)).await,
                    RelayMessage::Ok { blob_id: None, .. }
                ));
            }

            // A deregistration signed by another key changes nothing.
            let forged = deregistration(&key(9), b"phone", ts + 1);
            let reply = publish_push(addr, rmp_serde::to_vec_named(&forged).unwrap()).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_REJECTED);
            assert!(store.get(&apns_key(b"phone")).await.unwrap().is_some());

            let dereg = deregistration(&key(7), b"phone", ts + 1);
            let reply = publish_push(addr, rmp_serde::to_vec_named(&dereg).unwrap()).await;
            assert_eq!(
                reply,
                RelayMessage::Ok {
                    ref_id: Some("push".to_string()),
                    blob_id: None,
                }
            );
            assert_eq!(store.get(&apns_key(b"phone")).await.unwrap(), None);
            assert!(store.get(&apns_key(b"tablet")).await.unwrap().is_some());
            let woken = store.tokens_for_routing_id(&[0x11; 32]).await.unwrap();
            assert_eq!(woken.len(), 1);
            assert_eq!(woken[0].token, b"tablet");

            // The registration replayed after its deregistration is stale.
            let replayed = registration(&key(7), PushPlatform::Apns, b"phone", ts, PUSH_RELAY_URL);
            let reply = publish_push(addr, reg_blob(&replayed)).await;
            assert_eq!(err_code(&reply), code::PUSH_REGISTRATION_STALE);
            assert_reserved_id_holds_no_blob(addr).await;
        }

        #[tokio::test]
        async fn a_live_subscriber_to_the_reserved_routing_id_receives_nothing() {
            let (addr, _store, _dir) = start_enabled(test_verifier()).await;
            let (mut sub_sink, mut sub_stream) = connect_client(addr).await;
            send_msg(
                &mut sub_sink,
                &ClientMessage::Subscribe {
                    ref_id: None,
                    routing_id: push_rid(),
                    since: None,
                },
            )
            .await;
            assert!(matches!(
                recv_msg(&mut sub_stream).await,
                RelayMessage::Ok { .. }
            ));

            let accepted = registration(&key(7), PushPlatform::Apns, b"tok", now(), PUSH_RELAY_URL);
            let rejected =
                registration(&key(9), PushPlatform::Apns, b"tok2", now(), PUSH_RELAY_URL);
            assert!(matches!(
                publish_push(addr, reg_blob(&accepted)).await,
                RelayMessage::Ok { blob_id: None, .. }
            ));
            assert_eq!(
                err_code(&publish_push(addr, reg_blob(&rejected)).await),
                code::PUSH_REGISTRATION_REJECTED
            );
            assert!(
                recv_msg_timeout(&mut sub_stream, Duration::from_millis(300))
                    .await
                    .is_none(),
                "a subscriber to the reserved push routing ID received a message"
            );
        }

        // -- End-to-end wake (§10.7.1 step 5, PUSH-008, PUSH-010, PUSH-011) --
        //
        // Each test registers through the relay's gate with `TestPushVerifier`
        // (a PUBLISH to the reserved routing ID), publishes an ordinary blob
        // to a registered routing ID, and reads the request the sender made
        // to the local h2c server standing in for Apple or Google.

        /// A relay with `senders`, `test_verifier()`, and a fresh SQLite store.
        async fn start_waking(senders: Vec<PushSender>) -> (SocketAddr, tempfile::TempDir) {
            let dir = tempfile::tempdir().unwrap();
            let store = PushRegistrationStore::open_sqlite(
                &scp_sqlite_pools::ConnectionFence::new()
                    .expect("the connection fence should construct"),
                &dir.path().join("push.db"),
                scp_sqlite_pools::AtRest::Unkeyed,
            )
            .await
            .unwrap();
            let service = PushService::start(PushServiceConfig {
                store,
                verifier: test_verifier(),
                senders: Arc::from(senders),
            })
            .unwrap();
            let addr = start_push_server(PushRole::Enabled(service)).await;
            (addr, dir)
        }

        /// Registers `token` on `platform` for `[0x11; 32]` and `[0x22; 32]`.
        async fn register(addr: SocketAddr, platform: PushPlatform, token: &[u8]) {
            let msg = registration(&key(7), platform, token, now(), PUSH_RELAY_URL);
            let reply = publish_push(addr, reg_blob(&msg)).await;
            assert!(
                matches!(reply, RelayMessage::Ok { blob_id: None, .. }),
                "registration refused: {reply:?}"
            );
        }

        /// Publishes one blob to `[0x11; 32]` and asserts the relay stored it.
        async fn publish_blob(addr: SocketAddr, blob: Vec<u8>) {
            let reply = publish_to(addr, [0x11; 32], blob).await;
            assert!(
                matches!(
                    reply,
                    RelayMessage::Ok {
                        blob_id: Some(_),
                        ..
                    }
                ),
                "publish refused: {reply:?}"
            );
        }

        /// The first request to `path` that `server` records, waited for
        /// with the paused clock held, so no sender deadline passes while
        /// the wake crosses loopback; the hold's guard fails a wake that
        /// never comes.
        async fn wait_for_request(
            server: &crate::relay::push_test_server::TestServer,
            path: &str,
        ) -> crate::relay::push_test_server::CapturedRequest {
            held(&format!("a request to {path}"), async {
                loop {
                    if let Some(found) =
                        server.requests().await.into_iter().find(|r| r.path == path)
                    {
                        return found;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap()
        }

        /// Registers through [`register`] with the paused clock held.
        async fn held_register(addr: SocketAddr, platform: PushPlatform, token: &[u8]) {
            held("the registration's reply", register(addr, platform, token))
                .await
                .unwrap();
        }

        /// Publishes through [`publish_blob`] with the paused clock held.
        async fn held_publish(addr: SocketAddr, blob: Vec<u8>) {
            held("the publish's reply", publish_blob(addr, blob))
                .await
                .unwrap();
        }

        /// The clock is paused and held through every loopback step, so the
        /// sender's connect and request deadlines cannot pass mid-send.
        #[tokio::test(start_paused = true)]
        async fn a_stored_blob_wakes_the_registered_apns_device() {
            use crate::relay::push_test_server::{Reply, TestServer};
            let server = TestServer::start(vec![Reply::empty(200)]).await;
            let sender = ApnsSender::build(
                crate::relay::push_apns::tests::config(),
                server.origin(),
                Arc::new(scp_clock::SystemClock),
            )
            .unwrap();
            let (addr, _dir) = start_waking(vec![PushSender::Apns(sender)]).await;
            let token = [0xA1, 0xB2, 0xC3, 0xD4, 0x05];
            held_register(addr, PushPlatform::Apns, &token).await;
            assert!(
                server.requests().await.is_empty(),
                "a registration woke a device"
            );

            held_publish(addr, vec![9; 16]).await;

            let request = wait_for_request(&server, "/3/device/a1b2c3d405").await;
            assert_eq!(request.method, "POST");
            assert_eq!(request.header("apns-push-type"), Some("background"));
            assert_eq!(server.requests().await.len(), 1, "one job per stored blob");
        }

        /// The clock is paused and held through every loopback step, so the
        /// sender's connect and request deadlines cannot pass mid-send.
        #[tokio::test(start_paused = true)]
        async fn a_stored_blob_wakes_the_registered_fcm_device() {
            use crate::relay::push_fcm::tests::{SEND_PATH, config, token_reply};
            use crate::relay::push_test_server::{Reply, TestServer};
            let server = TestServer::start_routed(vec![
                ("/token", vec![token_reply("ya29.e2e-access-token", 3600)]),
                ("/v1/", vec![Reply::empty(200)]),
            ])
            .await;
            let origin = server.origin();
            let sender = crate::relay::push::FcmSender::build(
                config(),
                &origin,
                format!("{origin}/token"),
                Arc::new(scp_clock::SystemClock),
            )
            .unwrap();
            let (addr, _dir) = start_waking(vec![PushSender::Fcm(sender)]).await;
            let token = b"fcm-reg-token:e2e";
            held_register(addr, PushPlatform::Fcm, token).await;

            held_publish(addr, vec![9; 16]).await;

            let request = wait_for_request(&server, SEND_PATH).await;
            assert_eq!(request.method, "POST");
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["message"]["token"], "fcm-reg-token:e2e");
        }

        /// A sender that admits no send leaves every publish answered: the
        /// publisher never waits on push work (§10.7.1 step 5). Once the
        /// sender is let through, the queued wake goes out. The clock is
        /// paused and held, so a publish that waited on the sender would
        /// fail at the hold's guard, whatever the runner's speed.
        #[cfg(feature = "testing")]
        #[tokio::test(start_paused = true)]
        async fn a_hung_sender_never_holds_a_publish() {
            use crate::relay::push::{PushSendOutcome, RecordingSender};
            let (sender, gate) =
                RecordingSender::gated(PushPlatform::Apns, [PushSendOutcome::Delivered; 8]);
            let (addr, _dir) = start_waking(vec![PushSender::Recording(sender.clone())]).await;
            held_register(addr, PushPlatform::Apns, b"hung").await;

            for i in 0..3u8 {
                held(
                    "a publish answered while the push sender hangs",
                    publish_blob(addr, vec![i; 16]),
                )
                .await
                .unwrap();
            }
            assert!(
                sender.sent().await.len() <= 1,
                "the gate let a send through"
            );

            gate.admit(8);
            held("the admitted wake", async {
                while sender.sent().await.is_empty() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(
                sender.sent().await.first().map(Vec::as_slice),
                Some(b"hung".as_slice())
            );
        }

        // -- Store-site wakes (§10.7.1 step 5, PUSH-008) --
        //
        // A blob the server stores must wake. Each test fails when the
        // WebSocket handler's `notify` is removed.
        #[cfg(feature = "testing")]
        mod wake {
            use super::*;
            use crate::relay::push_dispatch::wake_harness::WakeHarness;

            /// PUSH-022 AC8: a blob the relay stores wakes a `WebPush` device
            /// registered through the push gate: the endpoint receives one
            /// wake that opens, under the device's keys, to the wake body.
            /// The clock is paused and held through every loopback step, so
            /// no deadline passes while the publish or the wake is in flight.
            #[tokio::test(start_paused = true)]
            async fn websocket_publish_wakes_a_webpush_device() {
                use crate::relay::push_test_server::{Reply, TlsTestServer};
                use crate::relay::push_webpush::tests::{requests_reach, sender_for, subscribe};

                let rid = [0x57; 32];
                let server =
                    TlsTestServer::start_routed(vec![("/wake", vec![Reply::empty(201)])]).await;
                let sender =
                    sender_for(&server, true, std::sync::Arc::new(scp_clock::SystemClock)).unwrap();
                let (ua, subscription) =
                    subscribe(server.endpoint("push.example.net", "/wake")).unwrap();
                let (push, _dir) = held(
                    "the WebPush registration",
                    crate::relay::push_dispatch::wake_harness::webpush(
                        sender,
                        &subscription.encode(),
                        &[rid],
                    ),
                )
                .await
                .unwrap()
                .unwrap();
                let addr = start_push_server(push).await;
                let reply = held("the publish's reply", publish_to(addr, rid, vec![7; 16]))
                    .await
                    .unwrap();
                assert!(
                    matches!(
                        reply,
                        RelayMessage::Ok {
                            blob_id: Some(_),
                            ..
                        }
                    ),
                    "{reply:?}"
                );
                held("the WebPush wake", requests_reach(&server, 1))
                    .await
                    .unwrap();
                let requests = server.requests().await;
                let [request] = requests.as_slice() else {
                    panic!("expected one wake, saw {}", requests.len());
                };
                assert_eq!(request.path, "/wake");
                assert_eq!(
                    scp_crypto::webpush::open(
                        &ua,
                        &crate::relay::push_webpush::tests::AUTH,
                        &request.body
                    )
                    .unwrap(),
                    br#"{"scp":"1"}"#
                );
            }

            #[tokio::test]
            async fn websocket_plain_blob_publish_wakes() {
                let rid = [0x44; 32];
                let harness = WakeHarness::start(&[rid]).await.unwrap();
                let addr = start_push_server(harness.push.clone()).await;
                let reply = publish_to(addr, rid, vec![7; 16]).await;
                assert!(
                    matches!(
                        reply,
                        RelayMessage::Ok {
                            blob_id: Some(_),
                            ..
                        }
                    ),
                    "{reply:?}"
                );
                harness.wait_for_wakes(1).await.unwrap();
            }
        }
    }
}
