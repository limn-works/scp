//! Relay-side UDP/DTLS listener for constrained devices.
//!
//! [`UdpDtlsListener`] binds a UDP socket, accepts DTLS sessions, and
//! dispatches incoming `MessagePack` datagrams (PUBLISH, QUERY, DELETE) to
//! the shared blob storage backend. No subscription state is maintained for
//! UDP clients -- constrained devices poll via QUERY (section 10.16.1 point 6).
//!
//! # DTLS Session Management
//!
//! The listener reads every datagram from its one socket and routes it by source
//! address: each client's datagrams go to a bounded queue that the client's DTLS
//! handshake, and then its session, reads. The kernel never chooses which socket
//! gets a client's datagram, so no datagram of one client reaches another's
//! handshake. Each handshake runs in its own task, so a client whose handshake
//! stalls delays no other client.
//!
//! The listener discards a datagram only for a reason [`DiscardReason`] names, and
//! keeps the latest [`MAX_DISCARD_RECORDS`] discards in a [`DiscardLog`].
//!
//! # Graceful Shutdown
//!
//! The listener respects a [`CancellationToken`] for cooperative shutdown.
//! When cancelled, the receive loop exits and stops routing datagrams: each
//! handshake and session reads the datagrams already queued for it and ends.
//!
//! See ADR-037 in `.docs/adrs/phase-2.md` for the transport binding design.
//! See SCP-262 in `.docs/prds/transport-expansion.json` for the story.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use openssl::ssl::{SslContext, SslMethod};
use rand::Rng;
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::dtls::{AsyncDtlsSession, RoutedDatagrams};
use crate::native::public_records;
use crate::native::server::RelayConfig;
use crate::native::storage::BlobStorage;
use crate::native::storage::QueryCursor;
use crate::relay::push_gate;
use crate::relay::rate_limit::{self, ConnectionTracker, PublishRateLimiter};
use scp_relay_client::{
    BlobLifetime, ClientMessage, DEFAULT_QUERY_LIMIT, DeleteProof, RelayMessage,
};

/// Configuration for the UDP/DTLS listener.
///
/// Controls the bind address, session management parameters, and rate
/// limiting. The listener shares a [`RelayConfig`] for blob size, TTL, and
/// query limit enforcement.
#[derive(Debug, Clone)]
pub struct UdpDtlsListenerConfig {
    /// Address to bind the UDP socket to.
    pub bind_addr: SocketAddr,

    /// Maximum concurrent DTLS sessions (default: 256).
    ///
    /// Constrained device relays typically handle fewer concurrent clients
    /// than WebSocket/QUIC relays, but must still bound memory usage.
    pub max_sessions: usize,

    /// Maximum concurrent sessions per IP address (default: 10).
    ///
    /// Prevents a single IP from exhausting the entire session table.
    /// Shares the cross-transport connection budget when a shared
    /// `ConnectionTracker` is provided.
    pub max_sessions_per_ip: usize,

    /// Session inactivity timeout (default: 300 seconds / 5 minutes).
    ///
    /// Sessions that have not sent a datagram within this duration are
    /// evicted to free memory. Constrained devices reconnect cheaply via
    /// DTLS session resumption (section 10.16.1 point 3).
    pub session_timeout: Duration,

    /// Maximum datagrams per second per IP address (default: 50).
    ///
    /// Lower than the WebSocket publish rate limit because UDP is
    /// connectionless and easier to spoof.
    pub rate_limit_per_ip: u32,

    /// Receive buffer size in bytes (default: 65535).
    ///
    /// Maximum UDP datagram size. Practical payloads are constrained by
    /// path MTU (~1200 bytes for most networks).
    pub recv_buffer_size: usize,

    /// Interval for session cleanup task (default: 30 seconds).
    pub cleanup_interval: Duration,

    /// Most handshakes in progress at once (default: 32). It must be at least 1 and
    /// less than `max_sessions`.
    ///
    /// A handshake starts before its source address is proven, so this cap bounds
    /// what forged addresses can hold: at most this many blocking threads in
    /// handshake and this many first flights sent to unproven addresses at once. A
    /// new client's datagram beyond the cap is discarded and recorded.
    pub max_pending_handshakes: usize,

    /// How long one session read waits for the next datagram before the session
    /// reads again (default: 10 seconds). A silent session stays until
    /// `session_timeout` evicts it; this bounds only how long one read holds its
    /// thread. A handshake's reads wait on `handshake_deadline` instead.
    pub read_wait: Duration,

    /// The total time a handshake may take, however often its datagrams arrive
    /// (default: 20 seconds). A handshake still running at its deadline, or waiting
    /// for a datagram at it, fails and releases its slot, route, per-IP count and
    /// thread.
    pub handshake_deadline: Duration,
}

impl Default for UdpDtlsListenerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 9443)),
            max_sessions: 256,
            max_sessions_per_ip: 10,
            session_timeout: Duration::from_mins(5),
            rate_limit_per_ip: 50,
            recv_buffer_size: 65535,
            cleanup_interval: Duration::from_secs(30),
            max_pending_handshakes: 32,
            read_wait: Duration::from_secs(10),
            handshake_deadline: Duration::from_secs(20),
        }
    }
}

impl UdpDtlsListenerConfig {
    /// Checks the bounds the fields state.
    fn validate(&self) -> Result<(), String> {
        if self.max_pending_handshakes == 0 || self.max_pending_handshakes >= self.max_sessions {
            return Err(format!(
                "max_pending_handshakes must be at least 1 and less than max_sessions ({}), got {}",
                self.max_sessions, self.max_pending_handshakes
            ));
        }
        if self.read_wait.is_zero() || self.handshake_deadline.is_zero() {
            return Err("read_wait and handshake_deadline must be longer than zero".to_owned());
        }
        Ok(())
    }
}

/// State for a single DTLS session with a remote client.
///
/// Keyed by `SocketAddr` in the session map. The remote address is the
/// the `HashMap` key, not stored redundantly here.
struct DtlsSession {
    /// Last time a datagram was received from this client.
    last_activity: Instant,

    /// The async DTLS session for encrypted communication.
    ///
    /// Wrapped in `Arc` so that the per-client recv loop can hold a reference
    /// without keeping the session map's `RwLock` held during blocking
    /// DTLS operations.
    dtls: Arc<AsyncDtlsSession>,

    /// The id of the route that feeds this session, which tells this session apart
    /// from a later one of the same address.
    route_id: u64,
}

/// The established sessions, by client address.
type Sessions = Arc<RwLock<HashMap<SocketAddr, DtlsSession>>>;

// ---------------------------------------------------------------------------
// Discard records
// ---------------------------------------------------------------------------

/// The most records each of a [`DiscardLog`]'s two stores keeps; a new record
/// replaces the oldest of its store.
pub const MAX_DISCARD_RECORDS: usize = 256;

/// Why the listener discarded a datagram, or ended a handshake without a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiscardReason {
    /// The first datagram of a source without a session exceeded the source IP's
    /// rate limit, which every transport shares.
    RateLimited,
    /// The first datagram of a source without a session was not a DTLS handshake
    /// record, such as the `close_notify` of a session the listener already removed.
    NotHandshake,
    /// The first datagram of a source without a session was longer than
    /// [`MAX_FIRST_DATAGRAM_BYTES`].
    TooLarge,
    /// The listener already held `max_pending_handshakes` handshakes.
    PendingLimit,
    /// The listener already held `max_sessions` sessions and handshakes.
    SessionLimit,
    /// The source IP already held `max_sessions_per_ip` connections.
    PerIpLimit,
    /// The source's handshake or session already had [`ROUTE_QUEUE_DATAGRAMS`]
    /// datagrams or [`ROUTE_QUEUE_BYTES`] bytes waiting to be read.
    QueueFull,
    /// The listener had stopped: an ended session handed this datagram back after
    /// shutdown.
    Stopped,
    /// The source's DTLS handshake failed or passed its deadline; the datagrams it
    /// had read are gone. Not a per-datagram discard: the log keeps these apart.
    HandshakeFailed,
}

impl DiscardReason {
    /// Whether the record reports a handshake's end, which the log keeps in a store of
    /// its own, rather than one discarded datagram.
    const fn is_failure(self) -> bool {
        matches!(self, Self::HandshakeFailed)
    }
}

/// One discarded datagram, or one handshake that ended without a session. It holds
/// no datagram content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discarded {
    /// The source address.
    pub from: SocketAddr,
    /// Why the listener discarded it.
    pub reason: DiscardReason,
    /// The datagram's length in bytes; 0 for [`DiscardReason::HandshakeFailed`].
    pub len: usize,
    /// Whether the source had an established session at the time.
    pub had_session: bool,
}

/// What a listener discarded, in two bounded stores and a count by reason.
///
/// One store keeps the latest [`MAX_DISCARD_RECORDS`] handshake failures and the
/// other the latest [`MAX_DISCARD_RECORDS`] discarded datagrams, each oldest first.
/// A flood of discarded datagrams from other addresses therefore cannot push a
/// handshake failure out of the log. Clones share one log.
#[derive(Debug, Clone, Default)]
pub struct DiscardLog {
    inner: Arc<Mutex<DiscardStores>>,
}

#[derive(Debug, Default)]
struct DiscardStores {
    failures: DiscardRing,
    datagrams: DiscardRing,
    counts: HashMap<DiscardReason, u64>,
}

#[derive(Debug, Default)]
struct DiscardRing {
    records: VecDeque<Discarded>,
    /// Records a newer one replaced.
    overwritten: u64,
}

impl DiscardRing {
    fn push(&mut self, discarded: Discarded) {
        if self.records.len() == MAX_DISCARD_RECORDS {
            self.records.pop_front();
            self.overwritten += 1;
        }
        self.records.push_back(discarded);
    }
}

impl DiscardLog {
    fn stores(&self) -> MutexGuard<'_, DiscardStores> {
        // A panic while the lock was held leaves whole records behind, so the log
        // stays readable.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records `discarded` in its store, replacing that store's oldest record when
    /// the store is full, and counts it.
    fn record(&self, discarded: Discarded) {
        debug!(
            remote = %discarded.from,
            reason = ?discarded.reason,
            len = discarded.len,
            had_session = discarded.had_session,
            "UDP/DTLS listener discarded a datagram or a handshake"
        );
        let mut stores = self.stores();
        *stores.counts.entry(discarded.reason).or_insert(0) += 1;
        if discarded.reason.is_failure() {
            stores.failures.push(discarded);
        } else {
            stores.datagrams.push(discarded);
        }
    }

    /// The handshake failures the log holds, oldest first.
    #[must_use]
    pub fn failures(&self) -> Vec<Discarded> {
        self.stores().failures.records.iter().cloned().collect()
    }

    /// The discarded datagrams the log holds, oldest first.
    #[must_use]
    pub fn datagrams(&self) -> Vec<Discarded> {
        self.stores().datagrams.records.iter().cloned().collect()
    }

    /// Every record the log holds: the failures, then the datagrams.
    #[must_use]
    pub fn records(&self) -> Vec<Discarded> {
        let stores = self.stores();
        stores
            .failures
            .records
            .iter()
            .chain(&stores.datagrams.records)
            .cloned()
            .collect()
    }

    /// The records of `from`: its failures, then its datagrams.
    #[must_use]
    pub fn records_from(&self, from: SocketAddr) -> Vec<Discarded> {
        self.records()
            .into_iter()
            .filter(|record| record.from == from)
            .collect()
    }

    /// How many discards of `reason` the listener made, including records a newer
    /// one replaced.
    #[must_use]
    pub fn count(&self, reason: DiscardReason) -> u64 {
        self.stores().counts.get(&reason).copied().unwrap_or(0)
    }

    /// How many failure records and how many datagram records newer ones replaced.
    #[must_use]
    pub fn overwritten(&self) -> (u64, u64) {
        let stores = self.stores();
        (stores.failures.overwritten, stores.datagrams.overwritten)
    }
}

// ---------------------------------------------------------------------------
// Routing by source address
// ---------------------------------------------------------------------------

/// The most datagrams one client's queue holds before its handshake or session
/// reads them. A `ClientHello` of OpenSSL 4.1 arrives in about seven.
pub const ROUTE_QUEUE_DATAGRAMS: usize = 32;

/// The most bytes one client's queue holds. A queue always takes a datagram when it
/// is empty, so one datagram of up to `recv_buffer_size` still gets through.
pub const ROUTE_QUEUE_BYTES: usize = 128 * 1024;

/// The longest first datagram the listener takes from a source without a session.
///
/// It is a path MTU of 1500 bytes, which a `ClientHello` fragment fits; a longer
/// datagram from an unproven address is discarded and recorded.
pub const MAX_FIRST_DATAGRAM_BYTES: usize = 1500;

/// The queue of one client's datagrams, which its handshake and then its session read.
struct Route {
    /// Tells this route apart from a later one of the same address.
    id: u64,
    datagrams: SyncSender<Vec<u8>>,
    /// The bytes waiting in `datagrams`; the reader subtracts what it reads.
    queued_bytes: Arc<AtomicUsize>,
}

/// The routes of the clients that have a handshake or a session, by address.
type Routes = Arc<Mutex<HashMap<SocketAddr, Route>>>;

fn lock_routes(
    routes: &Mutex<HashMap<SocketAddr, Route>>,
) -> MutexGuard<'_, HashMap<SocketAddr, Route>> {
    // Every critical section leaves the map whole, so a poisoned lock still holds a
    // consistent map.
    routes.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where [`route_datagram`] put a datagram.
#[derive(Debug, PartialEq, Eq)]
enum Routed {
    /// On its client's queue.
    Queued,
    /// Nowhere: its client's queue was full.
    QueueFull { len: usize },
    /// Back to the caller: its source has no route.
    NoRoute(Vec<u8>),
}

/// Puts `datagram` on the queue of its source `from`.
///
/// A route whose reader ended is removed here, so the datagram comes back as from a
/// new client.
fn route_datagram(
    routes: &Mutex<HashMap<SocketAddr, Route>>,
    from: SocketAddr,
    datagram: Vec<u8>,
) -> Routed {
    let mut map = lock_routes(routes);
    let Some(route) = map.get(&from) else {
        return Routed::NoRoute(datagram);
    };
    let len = datagram.len();
    let queued = route.queued_bytes.load(Ordering::Acquire);
    if queued > 0 && queued + len > ROUTE_QUEUE_BYTES {
        return Routed::QueueFull { len };
    }
    // Counted before the send, so the reader never subtracts bytes not yet added.
    route.queued_bytes.fetch_add(len, Ordering::AcqRel);
    let sent = route.datagrams.try_send(datagram);
    if sent.is_err() {
        route.queued_bytes.fetch_sub(len, Ordering::AcqRel);
    }
    if matches!(sent, Err(TrySendError::Disconnected(_))) {
        map.remove(&from);
    }
    drop(map);
    match sent {
        Ok(()) => Routed::Queued,
        Err(TrySendError::Full(datagram)) => Routed::QueueFull {
            len: datagram.len(),
        },
        Err(TrySendError::Disconnected(datagram)) => Routed::NoRoute(datagram),
    }
}

/// Removes the route of `addr` if it is still the route `id`.
fn remove_route(routes: &Mutex<HashMap<SocketAddr, Route>>, addr: SocketAddr, id: u64) {
    let mut map = lock_routes(routes);
    if map.get(&addr).is_some_and(|route| route.id == id) {
        map.remove(&addr);
    }
}

/// Removes its route when the handshake or session it belongs to ends, however it ends.
struct RouteGuard {
    routes: Routes,
    addr: SocketAddr,
    id: u64,
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        remove_route(&self.routes, self.addr, self.id);
    }
}

/// The relay-side UDP/DTLS listener.
///
/// Accepts DTLS datagrams from constrained devices and dispatches
/// PUBLISH/QUERY/DELETE operations to the shared blob storage backend.
/// No subscription state is maintained -- constrained devices poll via
/// QUERY at configurable intervals (section 10.16.1 point 6).
///
/// # Construction
///
/// Use [`UdpDtlsListener::new`] to create a listener with a shared storage
/// backend. Call [`start`](UdpDtlsListener::start) to bind the socket and
/// begin accepting datagrams.
///
/// # Examples
///
/// ```rust,ignore
/// use std::sync::Arc;
/// use scp_transport::udp::listener::{UdpDtlsListener, UdpDtlsListenerConfig};
/// use scp_transport::native::server::RelayConfig;
/// use scp_transport::native::storage::InMemoryBlobStorage;
/// use scp_transport::relay::rate_limit::{self, PublishRateLimiter};
/// use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
///
/// let config = UdpDtlsListenerConfig::default();
/// let relay_url = LiveRelayUrl::new(PushReservation::new("wss://relay.example")?);
/// let relay_config = RelayConfig::defaults(relay_url);
/// let storage = Arc::new(InMemoryBlobStorage::new());
/// let rate_limiter = PublishRateLimiter::new(100, scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT);
/// let conn_tracker = rate_limit::new_connection_tracker();
/// let listener = UdpDtlsListener::new(
///     config, relay_config, storage, rate_limiter, conn_tracker,
/// );
///
/// let (handle, addr) = listener.start().await?;
/// // ... listener is now accepting DTLS datagrams on `addr` ...
/// handle.shutdown();
/// ```
pub struct UdpDtlsListener<S: BlobStorage> {
    /// Listener-specific configuration.
    config: UdpDtlsListenerConfig,

    /// Shared relay configuration for blob size, TTL, and query limits.
    relay_config: RelayConfig,

    /// Shared blob storage backend (same instance as WebSocket/QUIC handlers).
    storage: Arc<S>,

    /// OpenSSL SSL context configured for DTLS server mode.
    ssl_ctx: SslContext,

    /// Shared publish rate limiter (same instance as WebSocket/QUIC handlers).
    publish_rate_limiter: PublishRateLimiter,

    /// Shared connection tracker (same instance as WebSocket/QUIC handlers).
    connection_tracker: ConnectionTracker,

    /// The datagrams this listener discarded.
    discards: DiscardLog,
}

/// Handle for gracefully shutting down the UDP/DTLS listener.
///
/// Call [`shutdown`](Self::shutdown) to signal the listener to stop
/// accepting new datagrams. In-flight operations drain naturally.
#[derive(Debug, Clone)]
pub struct UdpDtlsShutdownHandle {
    token: CancellationToken,
}

impl UdpDtlsShutdownHandle {
    /// Signals the UDP/DTLS listener to stop accepting datagrams.
    pub fn shutdown(&self) {
        self.token.cancel();
    }

    /// Returns `true` if shutdown has been signaled.
    #[must_use]
    pub fn is_shutdown(&self) -> bool {
        self.token.is_cancelled()
    }
}

impl<S: BlobStorage + 'static> UdpDtlsListener<S> {
    /// Creates a new UDP/DTLS listener.
    ///
    /// The listener shares the blob storage backend with other relay
    /// transport handlers (WebSocket, QUIC). The `relay_config` enforces
    /// consistent blob size, TTL, and query limit constraints across all
    /// transports.
    ///
    /// # Errors
    ///
    /// Returns an error string if the OpenSSL DTLS server context cannot be
    /// initialized.
    pub fn new(
        config: UdpDtlsListenerConfig,
        relay_config: RelayConfig,
        storage: Arc<S>,
        publish_rate_limiter: PublishRateLimiter,
        connection_tracker: ConnectionTracker,
    ) -> Result<Self, String> {
        config.validate()?;
        let ssl_ctx = build_dtls_server_context()
            .map_err(|e| format!("failed to build DTLS server context: {e}"))?;

        Ok(Self {
            config,
            relay_config,
            storage,
            ssl_ctx,
            publish_rate_limiter,
            connection_tracker,
            discards: DiscardLog::default(),
        })
    }

    /// The log of the datagrams this listener discarded, which every later
    /// discard extends.
    #[must_use]
    pub fn discard_log(&self) -> DiscardLog {
        self.discards.clone()
    }

    /// Starts the UDP/DTLS listener and returns a shutdown handle and bound address.
    ///
    /// Binds the UDP socket, spawns the datagram receive loop and session
    /// cleanup task, and returns immediately.
    ///
    /// # Errors
    ///
    /// Returns an error string if the UDP socket cannot be bound.
    #[allow(clippy::unused_async)] // Async for API consistency with other listeners.
    pub async fn start(&self) -> Result<(UdpDtlsShutdownHandle, SocketAddr), String> {
        let socket = create_listener_socket(self.config.bind_addr)?;

        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("failed to get local address: {e}"))?;

        // Sessions send from blocking threads, so they write through a second handle
        // to the same socket.
        let send_socket = socket2::SockRef::from(&socket)
            .try_clone()
            .map_err(|e| format!("failed to clone the listener socket: {e}"))?;

        info!(
            bind_addr = %local_addr,
            max_sessions = self.config.max_sessions,
            session_timeout_secs = self.config.session_timeout.as_secs(),
            "UDP/DTLS listener started"
        );

        let token = CancellationToken::new();
        let (reinject, reinjected) = tokio::sync::mpsc::channel(REINJECT_QUEUE_DATAGRAMS);
        let shared = Arc::new(Shared {
            send_socket: Arc::new(send_socket.into()),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            routes: Arc::new(Mutex::new(HashMap::new())),
            storage: Arc::clone(&self.storage),
            relay_config: self.relay_config.clone(),
            listener_config: self.config.clone(),
            rate_limiter: self.publish_rate_limiter.clone(),
            conn_tracker: Arc::clone(&self.connection_tracker),
            ssl_ctx: self.ssl_ctx.clone(),
            pending_sessions: AtomicUsize::new(0),
            next_route_id: AtomicU64::new(0),
            discards: self.discards.clone(),
            reinject,
        });

        tokio::spawn(session_cleanup_task(Arc::clone(&shared), token.clone()));
        tokio::spawn(datagram_recv_loop(
            shared,
            socket,
            reinjected,
            token.clone(),
        ));

        Ok((UdpDtlsShutdownHandle { token }, local_addr))
    }
}

// ---------------------------------------------------------------------------
// Datagram receive loop
// ---------------------------------------------------------------------------

/// What the receive loop, the handshakes and the sessions share.
struct Shared<S: BlobStorage> {
    /// The listener's socket, through which every session sends.
    send_socket: Arc<std::net::UdpSocket>,
    sessions: Sessions,
    routes: Routes,
    storage: Arc<S>,
    relay_config: RelayConfig,
    listener_config: UdpDtlsListenerConfig,
    rate_limiter: PublishRateLimiter,
    conn_tracker: ConnectionTracker,
    ssl_ctx: SslContext,
    /// Sessions in DTLS handshake, not yet in `sessions`. Only the receive loop
    /// starts a handshake, so its check of the session limit and its increment of
    /// this count cannot interleave with another start.
    pending_sessions: AtomicUsize,
    next_route_id: AtomicU64,
    discards: DiscardLog,
    /// Datagrams an ended session found waiting, back to the receive loop.
    reinject: tokio::sync::mpsc::Sender<(SocketAddr, Vec<u8>)>,
}

/// The most datagrams ended sessions can hand back to the receive loop at once;
/// see [`end_session_route`].
const REINJECT_QUEUE_DATAGRAMS: usize = 4 * ROUTE_QUEUE_DATAGRAMS;

/// Receives every datagram on the listener's socket and routes it by source address.
async fn datagram_recv_loop<S: BlobStorage + 'static>(
    shared: Arc<Shared<S>>,
    socket: UdpSocket,
    mut reinjected: tokio::sync::mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    token: CancellationToken,
) {
    let mut buf = vec![0u8; shared.listener_config.recv_buffer_size];

    loop {
        let recv_result = tokio::select! {
            biased;
            () = token.cancelled() => {
                info!("UDP/DTLS listener shutting down");
                break;
            }
            Some((from, datagram)) = reinjected.recv() => {
                dispatch_datagram(&shared, datagram, from).await;
                continue;
            }
            result = socket.recv_from(&mut buf) => result,
        };

        let (n, remote_addr) = match recv_result {
            Ok(pair) => pair,
            Err(e) => {
                warn!(error = %e, "UDP recv_from failed");
                continue;
            }
        };

        dispatch_datagram(&shared, buf[..n].to_vec(), remote_addr).await;
    }

    // Dropping every route's sender ends each handshake and session once it has
    // read the datagrams already queued for it.
    lock_routes(&shared.routes).clear();
}

/// The content type of a DTLS handshake record (RFC 5246 §6.2.1), the first byte of
/// a record and sent in the clear.
const DTLS_CONTENT_TYPE_HANDSHAKE: u8 = 22;

/// Routes one datagram to its client's handshake or session, or starts a handshake
/// for a new client, or records why it discards the datagram.
async fn dispatch_datagram<S: BlobStorage + 'static>(
    shared: &Arc<Shared<S>>,
    datagram: Vec<u8>,
    remote_addr: SocketAddr,
) {
    let datagram = match route_datagram(&shared.routes, remote_addr, datagram) {
        Routed::Queued => return,
        Routed::QueueFull { len } => {
            let had_session = shared.sessions.read().await.contains_key(&remote_addr);
            shared.discards.record(Discarded {
                from: remote_addr,
                reason: DiscardReason::QueueFull,
                len,
                had_session,
            });
            return;
        }
        Routed::NoRoute(datagram) => datagram,
    };
    let discard = |reason| Discarded {
        from: remote_addr,
        reason,
        len: datagram.len(),
        had_session: false,
    };

    if datagram.len() > MAX_FIRST_DATAGRAM_BYTES {
        shared.discards.record(discard(DiscardReason::TooLarge));
        return;
    }
    // Rate-limit a new client per IP (shared across all transports). A routed
    // client's messages are rate-limited in its session loop.
    if !shared.rate_limiter.check(remote_addr.ip()).await {
        shared.discards.record(discard(DiscardReason::RateLimited));
        return;
    }
    // A new client's first record is a handshake record. Anything else is left over
    // from a session this listener already removed, such as the client's
    // `close_notify`.
    if datagram.first() != Some(&DTLS_CONTENT_TYPE_HANDSHAKE) {
        shared.discards.record(discard(DiscardReason::NotHandshake));
        return;
    }
    if let Err(reason) = reserve_session(shared, remote_addr).await {
        shared.discards.record(discard(reason));
        return;
    }

    let id = shared.next_route_id.fetch_add(1, Ordering::Relaxed);
    let (sender, incoming) = std::sync::mpsc::sync_channel(ROUTE_QUEUE_DATAGRAMS);
    let queued_bytes = Arc::new(AtomicUsize::new(datagram.len()));
    // A new queue has room for its first datagram, so this send cannot fail.
    if let Err(TrySendError::Full(first) | TrySendError::Disconnected(first)) =
        sender.try_send(datagram)
    {
        shared.discards.record(Discarded {
            from: remote_addr,
            reason: DiscardReason::QueueFull,
            len: first.len(),
            had_session: false,
        });
        release_session(shared, remote_addr).await;
        return;
    }
    lock_routes(&shared.routes).insert(
        remote_addr,
        Route {
            id,
            datagrams: sender,
            queued_bytes: Arc::clone(&queued_bytes),
        },
    );
    let guard = RouteGuard {
        routes: Arc::clone(&shared.routes),
        addr: remote_addr,
        id,
    };
    tokio::spawn(run_client(
        Arc::clone(shared),
        remote_addr,
        guard,
        incoming,
        queued_bytes,
    ));
}

/// Reserves a session for a new client at `remote_addr`: a pending slot under the
/// global limit and a connection under the per-IP budget that every transport shares.
async fn reserve_session<S: BlobStorage>(
    shared: &Shared<S>,
    remote_addr: SocketAddr,
) -> Result<(), DiscardReason> {
    let pending = shared.pending_sessions.load(Ordering::Acquire);
    if pending >= shared.listener_config.max_pending_handshakes {
        warn!(
            remote = %remote_addr,
            pending_sessions = pending,
            max = shared.listener_config.max_pending_handshakes,
            "max pending DTLS handshakes reached, rejecting new client"
        );
        // Silent drop (SEC-002).
        return Err(DiscardReason::PendingLimit);
    }
    // We include pending (mid-handshake) sessions in the count so that
    // concurrent handshakes cannot exceed the limit.
    let current_sessions = shared.sessions.read().await.len();
    if current_sessions + pending >= shared.listener_config.max_sessions {
        warn!(
            remote = %remote_addr,
            active_sessions = current_sessions,
            pending_sessions = pending,
            max = shared.listener_config.max_sessions,
            "max DTLS sessions reached, rejecting new client"
        );
        // Silent drop: do not send plaintext error responses before DTLS
        // is established. Responding in cleartext leaks protocol identity
        // and internal state to unauthenticated peers (SEC-002).
        return Err(DiscardReason::SessionLimit);
    }
    shared.pending_sessions.fetch_add(1, Ordering::AcqRel);

    // Uses atomic check+increment under a single write lock (no TOCTOU).
    if let Err(e) = rate_limit::register_connection(
        &shared.conn_tracker,
        remote_addr.ip(),
        shared.listener_config.max_sessions_per_ip,
        None,
    )
    .await
    {
        shared.pending_sessions.fetch_sub(1, Ordering::AcqRel);
        warn!(
            remote = %remote_addr,
            current = e.current,
            max = e.max,
            "per-IP connection limit exceeded, rejecting new client"
        );
        // Silent drop (SEC-002).
        return Err(DiscardReason::PerIpLimit);
    }
    Ok(())
}

/// Releases what [`reserve_session`] reserved for a handshake that ended without a
/// session.
async fn release_session<S: BlobStorage>(shared: &Shared<S>, remote_addr: SocketAddr) {
    shared.pending_sessions.fetch_sub(1, Ordering::AcqRel);
    rate_limit::unregister_connection(&shared.conn_tracker, remote_addr.ip()).await;
}

/// Runs one client's DTLS handshake over the datagrams routed to it, then its
/// session. `guard` removes the client's route when either ends.
async fn run_client<S: BlobStorage + 'static>(
    shared: Arc<Shared<S>>,
    remote_addr: SocketAddr,
    guard: RouteGuard,
    incoming: Receiver<Vec<u8>>,
    queued_bytes: Arc<AtomicUsize>,
) {
    let config = &shared.listener_config;
    let datagrams = RoutedDatagrams::new(
        Arc::clone(&shared.send_socket),
        remote_addr,
        incoming,
        queued_bytes,
        config.read_wait,
        Instant::now() + config.handshake_deadline,
    );
    let dtls = match AsyncDtlsSession::accept(shared.ssl_ctx.clone(), datagrams).await {
        Ok(session) => Arc::new(session),
        Err(e) => {
            debug!(remote = %remote_addr, error = %e, "DTLS accept failed for new client");
            // The failed accept dropped its reader in its thread, so the route already
            // refuses datagrams; removing it now spares the next datagram that check.
            remove_route(&shared.routes, remote_addr, guard.id);
            shared.discards.record(Discarded {
                from: remote_addr,
                reason: DiscardReason::HandshakeFailed,
                len: 0,
                had_session: false,
            });
            release_session(&shared, remote_addr).await;
            return;
        }
    };

    debug!(remote = %remote_addr, "DTLS session accepted");

    let replaced = shared.sessions.write().await.insert(
        remote_addr,
        DtlsSession {
            last_activity: Instant::now(),
            dtls: Arc::clone(&dtls),
            route_id: guard.id,
        },
    );
    // Handshake succeeded — release the pending slot (session is now tracked).
    shared.pending_sessions.fetch_sub(1, Ordering::AcqRel);
    if replaced.is_some() {
        // The replaced session's loop finds its entry gone and leaves the
        // connection count alone, so its connection is released here.
        rate_limit::unregister_connection(&shared.conn_tracker, remote_addr.ip()).await;
    }

    per_client_recv_loop(&shared, remote_addr, guard.id, &dtls).await;
    drop(guard);
}

/// Ends the route of a session that stopped reading. The route goes first, which
/// drops its sender, so the receive loop starts a new handshake for any later
/// datagram of `remote_addr`. Then the session's queue is drained, and the datagrams
/// that were waiting, such as a new `ClientHello` sent right after a `close_notify`,
/// go back to the receive loop as from a new client. None is lost to the ended
/// session.
async fn end_session_route<S: BlobStorage>(
    shared: &Shared<S>,
    remote_addr: SocketAddr,
    route_id: u64,
    dtls: &AsyncDtlsSession,
) {
    remove_route(&shared.routes, remote_addr, route_id);
    for datagram in dtls.close_routed().await {
        let len = datagram.len();
        let reason = match shared.reinject.try_send((remote_addr, datagram)) {
            Ok(()) => continue,
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => DiscardReason::QueueFull,
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => DiscardReason::Stopped,
        };
        shared.discards.record(Discarded {
            from: remote_addr,
            reason,
            len,
            had_session: false,
        });
    }
}

/// Opens the listener's socket. It takes no `SO_REUSEPORT`, so no other socket
/// shares its address and every datagram to the address reaches this one.
fn create_listener_socket(bind_addr: SocketAddr) -> Result<UdpSocket, String> {
    let socket = std::net::UdpSocket::bind(bind_addr)
        .map_err(|e| format!("failed to bind listener socket to {bind_addr}: {e}"))?;

    socket
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set non-blocking on listener: {e}"))?;

    UdpSocket::from_std(socket).map_err(|e| format!("failed to convert to tokio UdpSocket: {e}"))
}

/// Per-client receive loop: reads DTLS-decrypted datagrams from the client's
/// DTLS session and dispatches operations.
///
/// The loop holds `dtls` itself, so no session map lock is held during the
/// blocking `recv()` call.
async fn per_client_recv_loop<S: BlobStorage + 'static>(
    shared: &Shared<S>,
    remote_addr: SocketAddr,
    route_id: u64,
    dtls: &AsyncDtlsSession,
) {
    let sessions = &shared.sessions;
    let storage = &shared.storage;
    let relay_config = &shared.relay_config;
    let rate_limiter = &shared.rate_limiter;

    loop {
        // Read a decrypted datagram. No session map lock is held during this
        // potentially long-blocking call.
        let recv_result = dtls.recv_within().await;

        let datagram = match recv_result {
            Ok(Some(data)) => data,
            // The read wait expired: the session stays until a fatal error, the peer's
            // close, eviction at `session_timeout`, or shutdown.
            Ok(None) => continue,
            Err(e) => {
                debug!(remote = %remote_addr, error = %e, "DTLS recv failed, closing session");
                end_session_route(shared, remote_addr, route_id, dtls).await;
                let mut session_map = sessions.write().await;
                // A session the cleanup task evicted, or a later session of the same
                // address, is not this loop's to remove; the evicting task released
                // the evicted session's connection.
                if session_map
                    .get(&remote_addr)
                    .is_some_and(|session| session.route_id == route_id)
                {
                    session_map.remove(&remote_addr);
                    drop(session_map);
                    rate_limit::unregister_connection(&shared.conn_tracker, remote_addr.ip()).await;
                }
                break;
            }
        };

        // Update last activity timestamp.
        {
            let mut session_map = sessions.write().await;
            if let Some(session) = session_map.get_mut(&remote_addr) {
                session.last_activity = Instant::now();
            }
        }

        // Rate-limit publishes per IP (shared across all transports).
        // Applied here in addition to `dispatch_datagram` (which only covers
        // a new client's first datagram) so that established sessions are
        // also rate-limited.
        if !rate_limiter.check(remote_addr.ip()).await {
            debug!(remote = %remote_addr, "UDP per-client rate limit exceeded, dropping datagram");
            continue;
        }

        // Deserialize the client message.
        // `ClientMessage::from_bytes` rejects payloads exceeding `MAX_MESSAGE_SIZE`
        // before invoking the MessagePack deserializer, preventing allocation bombs.
        let client_msg: ClientMessage = match ClientMessage::from_bytes(&datagram) {
            Ok(msg) => msg,
            Err(e) => {
                debug!(remote = %remote_addr, "failed to deserialize UDP datagram");
                let err = public_records::decode_refusal(&e);
                send_dtls_response(sessions, &remote_addr, &err).await;
                continue;
            }
        };

        // Validate the message.
        if let Err(e) = client_msg.validate() {
            debug!(remote = %remote_addr, error = %e, "ClientMessage validation failed");
            let err = RelayMessage::Err {
                ref_id: extract_ref_id(&client_msg),
                code: e.code(),
                msg: "request validation failed".to_owned(),
            };
            send_dtls_response(sessions, &remote_addr, &err).await;
            continue;
        }

        // Dispatch to the appropriate handler.
        dispatch_client_message(
            sessions,
            storage,
            relay_config,
            client_msg,
            remote_addr,
            rate_limiter,
        )
        .await;
    }
}

/// Routes a validated `ClientMessage` to the appropriate handler.
#[allow(clippy::too_many_arguments)]
async fn dispatch_client_message<S: BlobStorage + 'static>(
    sessions: &Arc<RwLock<HashMap<SocketAddr, DtlsSession>>>,
    storage: &Arc<S>,
    relay_config: &RelayConfig,
    msg: ClientMessage,
    remote_addr: SocketAddr,
    rate_limiter: &PublishRateLimiter,
) {
    match msg {
        ClientMessage::Publish {
            ref_id,
            routing_id,
            recipient_hint,
            lifetime,
            delete_token_hash,
            write_key,
            blob,
        } => {
            handle_udp_publish(
                ref_id,
                routing_id,
                recipient_hint,
                lifetime,
                public_records::DeletionKeys {
                    write_key,
                    delete_token_hash,
                },
                &blob,
                sessions,
                &remote_addr,
                storage,
                relay_config,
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
            handle_udp_query(
                ref_id,
                routing_id,
                since,
                after_blob,
                limit,
                sessions,
                &remote_addr,
                storage,
                relay_config,
            )
            .await;
        }
        ClientMessage::Delete { ref_id, proof } => {
            handle_udp_delete(ref_id, proof, sessions, &remote_addr, storage, rate_limiter).await;
        }
        ClientMessage::Subscribe { ref_id, .. } => {
            let err = RelayMessage::Err {
                ref_id,
                code: 405,
                msg: "SUBSCRIBE is not supported over UDP/DTLS -- \
                      constrained devices should poll via QUERY \
                      (see spec section 10.16.1 point 6)"
                    .to_string(),
            };
            send_dtls_response(sessions, &remote_addr, &err).await;
        }
        ClientMessage::Unsubscribe { ref_id, .. } => {
            let err = RelayMessage::Err {
                ref_id,
                code: 405,
                msg: "UNSUBSCRIBE is not supported over UDP/DTLS -- \
                      no subscriptions exist to unsubscribe from"
                    .to_string(),
            };
            send_dtls_response(sessions, &remote_addr, &err).await;
        }
        ClientMessage::Ping { ts } => {
            send_dtls_response(sessions, &remote_addr, &RelayMessage::Pong { ts }).await;
        }
        ClientMessage::Ack { .. } => { /* fire-and-forget */ }
        ClientMessage::BridgeRegister { ref_id, .. }
        | ClientMessage::BridgeSessionOpen { ref_id, .. }
        | ClientMessage::BridgeData { ref_id, .. }
        | ClientMessage::BridgeSessionCredit { ref_id, .. }
        | ClientMessage::BridgeSessionClose { ref_id, .. } => {
            let err = RelayMessage::Err {
                ref_id,
                code: 405,
                msg: "BRIDGE operations are not supported over UDP/DTLS".to_string(),
            };
            send_dtls_response(sessions, &remote_addr, &err).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Operation handlers
// ---------------------------------------------------------------------------

/// Handles a PUBLISH operation over UDP/DTLS through the public-record
/// admission every transport shares (§9.10.12).
#[allow(clippy::too_many_arguments)]
async fn handle_udp_publish<S: BlobStorage>(
    ref_id: Option<String>,
    routing_id: [u8; 32],
    recipient_hint: Option<[u8; 32]>,
    lifetime: BlobLifetime,
    keys: public_records::DeletionKeys,
    blob: &[u8],
    sessions: &Arc<RwLock<HashMap<SocketAddr, DtlsSession>>>,
    remote_addr: &SocketAddr,
    storage: &Arc<S>,
    config: &RelayConfig,
) {
    // Validate blob size.
    if blob.is_empty() || blob.len() > config.max_blob_size {
        let err = RelayMessage::Err {
            ref_id,
            code: 413,
            msg: format!(
                "blob must be 1-{} bytes, got {}",
                config.max_blob_size,
                blob.len()
            ),
        };
        send_dtls_response(sessions, remote_addr, &err).await;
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
        send_dtls_response(sessions, remote_addr, &reply).await;
        return;
    }

    // UDP/DTLS has no subscriptions, so a stored blob is only answered and
    // woken.
    let reply = match public_records::admit_publish(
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
        Ok(stored) => RelayMessage::Ok {
            ref_id,
            blob_id: Some(stored.blob_id),
        },
        Err(refusal) => {
            let (code, msg) = refusal.into_parts();
            send_dtls_response(
                sessions,
                remote_addr,
                &RelayMessage::Err { ref_id, code, msg },
            )
            .await;
            return;
        }
    };
    send_dtls_response(sessions, remote_addr, &reply).await;

    // Queue the wakes for the stored blob after the publisher is answered; it
    // never waits (§10.7.1 step 5, PUSH-008).
    crate::relay::push_dispatch::notify(&config.push, &routing_id);
}

/// Handles a QUERY operation over UDP/DTLS.
///
/// Retrieves matching blobs and sends each as a separate datagram followed
/// by a `query_complete` event datagram.
#[allow(clippy::too_many_arguments)]
async fn handle_udp_query<S: BlobStorage>(
    ref_id: Option<String>,
    routing_id: [u8; 32],
    since: Option<u64>,
    after_blob: Option<[u8; 32]>,
    limit: Option<u32>,
    sessions: &Arc<RwLock<HashMap<SocketAddr, DtlsSession>>>,
    remote_addr: &SocketAddr,
    storage: &Arc<S>,
    config: &RelayConfig,
) {
    let effective_limit = limit.unwrap_or(DEFAULT_QUERY_LIMIT);

    if effective_limit == 0 || effective_limit > config.max_query_limit {
        let err = RelayMessage::Err {
            ref_id,
            code: 400,
            msg: format!(
                "limit must be 1-{}, got {}",
                config.max_query_limit, effective_limit
            ),
        };
        send_dtls_response(sessions, remote_addr, &err).await;
        return;
    }

    let Some(cursor) = QueryCursor::from_wire(since, after_blob) else {
        let err = RelayMessage::Err {
            ref_id,
            code: scp_relay_client::code::MISSING_FIELD,
            msg: "after_blob requires since".to_string(),
        };
        send_dtls_response(sessions, remote_addr, &err).await;
        return;
    };

    let blobs = match public_records::query_blobs(
        &config.relay_url,
        storage.as_ref(),
        routing_id,
        cursor,
        effective_limit,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            debug!(remote = %remote_addr, error = %e, "UDP: blob query failed");
            let err = RelayMessage::Err {
                ref_id,
                code: 500,
                msg: "internal error".to_owned(),
            };
            send_dtls_response(sessions, remote_addr, &err).await;
            return;
        }
    };

    let served = blobs.len();
    for stored in blobs {
        send_dtls_response(sessions, remote_addr, &public_records::blob_message(stored)).await;
    }

    let event = public_records::query_complete(ref_id, served);
    send_dtls_response(sessions, remote_addr, &event).await;
}

/// Handles a DELETE operation over UDP/DTLS: `4041` for a retained record
/// (§9.10.12), `4043` for every other proof, `5000` when storage fails.
async fn handle_udp_delete<S: BlobStorage>(
    ref_id: Option<String>,
    proof: DeleteProof,
    sessions: &Arc<RwLock<HashMap<SocketAddr, DtlsSession>>>,
    remote_addr: &SocketAddr,
    storage: &Arc<S>,
    rate_limiter: &PublishRateLimiter,
) {
    let reply =
        match public_records::delete_blob(storage.as_ref(), &proof, rate_limiter, remote_addr.ip())
            .await
        {
            Ok(()) => RelayMessage::Ok {
                ref_id,
                blob_id: None,
            },
            Err(refusal) => {
                let (code, msg) = refusal.into_parts();
                RelayMessage::Err { ref_id, code, msg }
            }
        };
    send_dtls_response(sessions, remote_addr, &reply).await;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Serializes a `RelayMessage` and sends it as an encrypted DTLS datagram
/// via the client's DTLS session.
///
/// The session map read lock is released before the blocking DTLS send to
/// prevent lock starvation of write operations.
async fn send_dtls_response(
    sessions: &Arc<RwLock<HashMap<SocketAddr, DtlsSession>>>,
    remote_addr: &SocketAddr,
    msg: &RelayMessage,
) {
    let data = match rmp_serde::to_vec_named(msg) {
        Ok(d) => d,
        Err(e) => {
            warn!(remote = %remote_addr, error = %e, "failed to serialize RelayMessage");
            return;
        }
    };

    // Extract DTLS session Arc under brief read lock, then drop the lock
    // before the potentially blocking send operation.
    let session_map = sessions.read().await;
    let Some(session) = session_map.get(remote_addr) else {
        drop(session_map);
        warn!(remote = %remote_addr, "no DTLS session found for response");
        return;
    };
    let dtls = Arc::clone(&session.dtls);
    drop(session_map);

    if let Err(e) = dtls.send(data).await {
        warn!(remote = %remote_addr, error = %e, "failed to send DTLS response");
    }
}

/// Extracts the `ref_id` from a `ClientMessage` for error responses.
fn extract_ref_id(msg: &ClientMessage) -> Option<String> {
    match msg {
        ClientMessage::Publish { ref_id, .. }
        | ClientMessage::Subscribe { ref_id, .. }
        | ClientMessage::Unsubscribe { ref_id, .. }
        | ClientMessage::Query { ref_id, .. }
        | ClientMessage::Delete { ref_id, .. }
        | ClientMessage::BridgeRegister { ref_id, .. }
        | ClientMessage::BridgeSessionOpen { ref_id, .. }
        | ClientMessage::BridgeData { ref_id, .. }
        | ClientMessage::BridgeSessionCredit { ref_id, .. }
        | ClientMessage::BridgeSessionClose { ref_id, .. } => ref_id.clone(),
        ClientMessage::Ping { .. } | ClientMessage::Ack { .. } => None,
    }
}

/// Background task that periodically evicts inactive DTLS sessions.
///
/// An evicted session's route is removed, which ends its loop, and its per-IP
/// connection count is decremented in the shared `ConnectionTracker` to free the
/// cross-transport budget.
async fn session_cleanup_task<S: BlobStorage>(shared: Arc<Shared<S>>, token: CancellationToken) {
    let timeout = shared.listener_config.session_timeout;
    let mut ticker = tokio::time::interval(shared.listener_config.cleanup_interval);

    loop {
        tokio::select! {
            biased;
            () = token.cancelled() => break,
            _ = ticker.tick() => {}
        }

        let now = Instant::now();

        // Evict idle DTLS sessions and collect them for route and connection
        // tracker cleanup. The sessions write lock is dropped before acquiring
        // the connection tracker lock to prevent deadlock.
        let evicted: Vec<(SocketAddr, u64)> = {
            let mut session_map = shared.sessions.write().await;
            let before = session_map.len();
            let mut evicted = Vec::new();

            session_map.retain(|addr, session| {
                let elapsed = now.duration_since(session.last_activity);
                if elapsed > timeout {
                    debug!(remote = %addr, idle_secs = elapsed.as_secs(), "evicting idle DTLS session");
                    evicted.push((*addr, session.route_id));
                    false
                } else {
                    true
                }
            });

            let count = before - session_map.len();
            if count > 0 {
                debug!(
                    evicted = count,
                    remaining = session_map.len(),
                    "session cleanup complete"
                );
            }

            evicted
        };
        // Sessions write lock dropped.

        for (addr, route_id) in evicted {
            remove_route(&shared.routes, addr, route_id);
            rate_limit::unregister_connection(&shared.conn_tracker, addr.ip()).await;
        }
    }
}

/// Builds an OpenSSL SSL context configured for DTLS server mode.
///
/// Uses ECDSA P-256 for the self-signed certificate. Ed25519 is not compatible
/// with DTLSv1.2 cipher suites (no shared cipher negotiation possible).
fn build_dtls_server_context() -> Result<SslContext, openssl::error::ErrorStack> {
    let mut builder = SslContext::builder(SslMethod::dtls())?;

    // Enforce DTLS 1.2 minimum — disables DTLSv1.0 (spec §9.13, §10.16.1).
    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::DTLS1_2))?;
    // Restrict to AEAD cipher suites with forward secrecy (ECDHE + AES-GCM).
    // This is the DTLS 1.2 equivalent of TLS 1.3's mandatory cipher suites.
    builder.set_cipher_list("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256")?;
    // Prefer server cipher order to ensure strongest suite is selected
    // regardless of client preference ordering.
    builder.set_options(openssl::ssl::SslOptions::CIPHER_SERVER_PREFERENCE);

    // Disable client certificate verification -- relay authentication happens
    // at the protocol layer inside the MLS-encrypted envelope (section 9.13),
    // not at the transport layer. This is consistent with the native relay
    // model (ADR-004) where relays are untrusted.
    builder.set_verify(openssl::ssl::SslVerifyMode::NONE);

    // Generate a temporary ECDSA P-256 self-signed certificate for transport
    // encryption. The relay does not authenticate at the TLS layer per section
    // 9.13 — the certificate is only used for DTLS record-layer encryption.
    let ec_group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1)?;
    let ec_key = openssl::ec::EcKey::generate(&ec_group)?;
    let pkey = openssl::pkey::PKey::from_ec_key(ec_key)?;

    let mut x509_builder = openssl::x509::X509::builder()?;
    x509_builder.set_pubkey(&pkey)?;

    // Generate a random 128-bit serial number (CRYPTO-006a). X.509 requires
    // a unique serial per issuer; a random 16-byte value provides sufficient
    // collision resistance for self-signed transport-layer certificates.
    let serial_bytes: [u8; 16] = rand::thread_rng().r#gen();
    let serial_bn = openssl::bn::BigNum::from_slice(&serial_bytes)?;
    let serial_asn1 = serial_bn.to_asn1_integer()?;
    x509_builder.set_serial_number(&serial_asn1)?;

    let mut name = openssl::x509::X509Name::builder()?;
    name.append_entry_by_text("CN", "scp-relay-dtls")?;
    let name = name.build();
    x509_builder.set_subject_name(&name)?;
    x509_builder.set_issuer_name(&name)?;

    let not_before = openssl::asn1::Asn1Time::days_from_now(0)?;
    let not_after = openssl::asn1::Asn1Time::days_from_now(365)?;
    x509_builder.set_not_before(&not_before)?;
    x509_builder.set_not_after(&not_after)?;
    x509_builder.sign(&pkey, openssl::hash::MessageDigest::sha256())?;
    let cert = x509_builder.build();

    builder.set_private_key(&pkey)?;
    builder.set_certificate(&cert)?;

    Ok(builder.build())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::native::storage::InMemoryBlobStorage;
    use crate::udp::dtls::AsyncDtlsSession;
    use openssl::ssl::{SslMethod, SslVerifyMode};
    use tokio::sync::{Notify, oneshot};

    /// A started listener and what its tests read.
    struct TestListener {
        handle: UdpDtlsShutdownHandle,
        addr: SocketAddr,
        storage: Arc<InMemoryBlobStorage>,
        discards: DiscardLog,
        conn_tracker: ConnectionTracker,
    }

    impl TestListener {
        /// Connects a client with the production cipher settings; see [`connect_through`].
        async fn connect(&self) -> TestClient {
            connect_through(
                self,
                build_test_client_ctx(),
                Proxy::start(self.addr, Mode::Forward),
            )
            .await
        }
    }

    /// Helper: create a test listener and return the bound address and shutdown handle.
    async fn start_test_listener() -> TestListener {
        start_test_listener_with_relay_config(RelayConfig::defaults(
            crate::relay::push_gate::test_relay_url(),
        ))
        .await
    }

    /// Helper: create a test listener with a custom `RelayConfig`.
    async fn start_test_listener_with_relay_config(relay_config: RelayConfig) -> TestListener {
        start_test_listener_with(relay_config, |_| {}).await
    }

    /// The listener configuration of the tests, which `configure` then changes.
    ///
    /// The read wait and the handshake deadline are a minute, so a loaded runner
    /// cannot end a handshake or a read; a test of either sets its own.
    async fn start_test_listener_with(
        relay_config: RelayConfig,
        configure: impl FnOnce(&mut UdpDtlsListenerConfig),
    ) -> TestListener {
        let storage = Arc::new(InMemoryBlobStorage::new());
        let mut listener_config = UdpDtlsListenerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_sessions: 10,
            max_pending_handshakes: 8,
            session_timeout: Duration::from_mins(1),
            rate_limit_per_ip: 100,
            cleanup_interval: Duration::from_millis(100),
            read_wait: Duration::from_mins(1),
            handshake_deadline: Duration::from_mins(1),
            ..UdpDtlsListenerConfig::default()
        };
        configure(&mut listener_config);
        let conn_tracker = rate_limit::new_connection_tracker();
        let listener = UdpDtlsListener::new(
            listener_config,
            relay_config,
            Arc::clone(&storage),
            PublishRateLimiter::new(100, crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT),
            Arc::clone(&conn_tracker),
        )
        .unwrap();
        let (handle, addr) = listener.start().await.unwrap();
        TestListener {
            handle,
            addr,
            storage,
            discards: listener.discard_log(),
            conn_tracker,
        }
    }

    /// The default relay configuration of the tests.
    fn test_relay_config() -> RelayConfig {
        RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
    }

    /// Waits until `done` holds, checking every 10 ms. The bound only ends a test
    /// whose event never comes; it decides no assertion.
    async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(
                started.elapsed() < CLIENT_READ_TIMEOUT,
                "never happened: {what}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The connections the listener holds for 127.0.0.1 in the shared tracker.
    async fn connections_of_localhost(listener: &TestListener) -> usize {
        let localhost = std::net::IpAddr::from([127, 0, 0, 1]);
        listener
            .conn_tracker
            .read()
            .await
            .get(&localhost)
            .copied()
            .unwrap_or(0)
    }

    /// The first bytes of a 1000-byte `ClientHello`: a handshake record of epoch 0
    /// whose handshake header names type 1, length 1000, sequence 0 and offset 0,
    /// carrying 4 of its bytes. The listener's handshake for it waits for the rest.
    fn first_hello_fragment() -> Vec<u8> {
        let mut fragment = vec![22, 254, 253, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16];
        fragment.extend([1, 0, 3, 232, 0, 0, 0, 0, 0, 0, 0, 4, 254, 253, 0, 0]);
        fragment
    }

    /// Helper: build a client DTLS context (no certificate verification).
    ///
    /// Matches production cipher settings: DTLS 1.2 minimum, ECDHE-ECDSA-AES-GCM only.
    fn build_test_client_ctx() -> SslContext {
        let mut builder = SslContext::builder(SslMethod::dtls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_min_proto_version(Some(openssl::ssl::SslVersion::DTLS1_2))
            .unwrap();
        builder
            .set_cipher_list("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256")
            .unwrap();
        builder.build()
    }

    /// A client context whose `ClientHello` OpenSSL splits across several datagrams:
    /// it splits one larger than 256 bytes, and the ALPN list makes it about 1.2 kB.
    fn build_split_hello_client_ctx() -> SslContext {
        let mut builder = SslContext::builder(SslMethod::dtls()).unwrap();
        builder.set_verify(SslVerifyMode::NONE);
        builder
            .set_alpn_protos(&[&[200], [b'a'; 200].as_slice()].concat().repeat(6))
            .unwrap();
        builder.build()
    }

    /// The read timeout of a test client.
    ///
    /// A client sends its flight again only when a read times out, and the proxy
    /// withholds a second `ClientHello` flight in any case, so this bound decides no
    /// assertion: it only ends a test whose listener never answers. A long one lets a
    /// loaded runner be slow without failing a test.
    const CLIENT_READ_TIMEOUT: Duration = Duration::from_mins(1);

    /// The `ClientHello` fragments of `datagram` (RFC 6347 §4.2.2), as
    /// `(message length, fragment offset, fragment length)`. A record is 13 header
    /// bytes, then a handshake header of message type, length, message sequence,
    /// fragment offset and fragment length. Only `ClientHello`s with message
    /// sequence 0, the first, count.
    fn client_hello_fragments(mut datagram: &[u8]) -> Vec<(usize, usize, usize)> {
        let be = |bytes: &[u8]| bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
        let mut fragments = Vec::new();
        while datagram.len() >= 13 {
            let length = be(&datagram[11..13]);
            let Some(body) = datagram.get(13..13 + length) else {
                break;
            };
            let first_epoch = datagram[3..5] == [0, 0];
            if datagram[0] == DTLS_CONTENT_TYPE_HANDSHAKE
                && first_epoch
                && body.len() >= 12
                && body[0] == 1
                && body[4..6] == [0, 0]
            {
                fragments.push((be(&body[1..4]), be(&body[6..9]), be(&body[9..12])));
            }
            datagram = &datagram[13 + length..];
        }
        fragments
    }

    /// How many `ClientHello` flights `datagram` starts: its fragments at offset 0.
    fn client_hello_starts(datagram: &[u8]) -> usize {
        client_hello_fragments(datagram)
            .iter()
            .filter(|(_, offset, _)| *offset == 0)
            .count()
    }

    /// Whether `datagrams` hold every byte of a `ClientHello`.
    fn client_hello_complete(datagrams: &[Vec<u8>]) -> bool {
        let mut fragments: Vec<_> = datagrams
            .iter()
            .flat_map(|datagram| client_hello_fragments(datagram))
            .collect();
        let Some(&(total, _, _)) = fragments.first() else {
            return false;
        };
        fragments.sort_by_key(|(_, offset, _)| *offset);
        let covered = fragments.iter().fold(0, |covered, (_, offset, len)| {
            if *offset <= covered {
                covered.max(offset + len)
            } else {
                covered
            }
        });
        covered >= total
    }

    /// How a [`Proxy`] forwards a client's first flight.
    enum Mode {
        /// Forwards each datagram as it comes.
        Forward,
        /// Keeps the client's whole first `ClientHello` flight and hands it to the
        /// test, which sends it through [`Proxy::send_to_listener`].
        Capture(oneshot::Sender<Vec<Vec<u8>>>),
        /// Forwards the first datagram and holds the rest until `release` is
        /// notified. Until then it sends the first datagram again every second, so
        /// the listener's handshake for this client reads a datagram before its
        /// 10 s read timeout and keeps waiting.
        HoldAfterFirst(Arc<Notify>),
    }

    /// What a [`Proxy`] saw of its client's handshake.
    #[derive(Debug, Default)]
    struct ProxyState {
        /// The client's address, known from its first datagram.
        client: Option<SocketAddr>,
        /// The `ClientHello` flights the proxy forwarded before the listener's first
        /// reply. A listener that answers a client's first flight sees exactly one.
        hello_flights_forwarded: usize,
        /// The client datagrams the proxy withheld because they belonged to a second
        /// flight sent before the listener's first reply.
        withheld: usize,
        /// Whether the listener has sent the client anything.
        answered: bool,
    }

    /// A forwarder between one test client and the listener.
    ///
    /// It never forwards a second `ClientHello` flight before the listener answers
    /// the first, so a client completes its handshake only if the listener answered
    /// the first flight it was given: a listener that lost one of its datagrams
    /// leaves the client without an answer, whatever the client's own timers do.
    struct Proxy {
        /// The address the client connects to.
        front_addr: SocketAddr,
        /// The proxy's socket toward the listener, which the listener sees as the
        /// client.
        back: Arc<tokio::net::UdpSocket>,
        state: Arc<Mutex<ProxyState>>,
        tasks: [tokio::task::JoinHandle<()>; 2],
    }

    impl Drop for Proxy {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    impl Proxy {
        fn start(listener: SocketAddr, mode: Mode) -> Self {
            let front = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let back = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            back.connect(listener).unwrap();
            front.set_nonblocking(true).unwrap();
            back.set_nonblocking(true).unwrap();
            let front = Arc::new(tokio::net::UdpSocket::from_std(front).unwrap());
            let back = Arc::new(tokio::net::UdpSocket::from_std(back).unwrap());
            let state = Arc::new(Mutex::new(ProxyState::default()));
            let up = tokio::spawn(forward_up(
                Arc::clone(&front),
                Arc::clone(&back),
                Arc::clone(&state),
                mode,
            ));
            let down = tokio::spawn(forward_down(
                Arc::clone(&front),
                Arc::clone(&back),
                Arc::clone(&state),
            ));
            Self {
                front_addr: front.local_addr().unwrap(),
                back,
                state,
                tasks: [up, down],
            }
        }

        /// Sends `datagram` to the listener as this proxy's client.
        async fn send_to_listener(&self, datagram: &[u8]) {
            self.back.send(datagram).await.unwrap();
        }

        /// The address the listener sees this proxy's client at.
        fn listener_side_addr(&self) -> SocketAddr {
            self.back.local_addr().unwrap()
        }

        fn state(&self) -> std::sync::MutexGuard<'_, ProxyState> {
            self.state.lock().unwrap()
        }
    }

    /// Whether the proxy forwards `datagram` from the client, counting its
    /// `ClientHello` flights.
    fn admit_up(state: &Mutex<ProxyState>, from: SocketAddr, datagram: &[u8]) -> bool {
        let mut state = state.lock().unwrap();
        state.client = Some(from);
        if state.answered {
            return true;
        }
        let starts = client_hello_starts(datagram);
        if state.withheld > 0 || (starts > 0 && state.hello_flights_forwarded > 0) {
            state.withheld += 1;
            return false;
        }
        state.hello_flights_forwarded += starts;
        true
    }

    async fn forward_up(
        front: Arc<tokio::net::UdpSocket>,
        back: Arc<tokio::net::UdpSocket>,
        state: Arc<Mutex<ProxyState>>,
        mode: Mode,
    ) {
        let mut buf = vec![0u8; 65535];
        match mode {
            Mode::Forward => {}
            Mode::Capture(flight_out) => {
                let mut flight = Vec::new();
                while !client_hello_complete(&flight) {
                    let (n, from) = front.recv_from(&mut buf).await.unwrap();
                    state.lock().unwrap().client = Some(from);
                    flight.push(buf[..n].to_vec());
                }
                state.lock().unwrap().hello_flights_forwarded = 1;
                flight_out.send(flight).unwrap();
            }
            Mode::HoldAfterFirst(release) => {
                let (n, from) = front.recv_from(&mut buf).await.unwrap();
                let first = buf[..n].to_vec();
                if admit_up(&state, from, &first) {
                    back.send(&first).await.unwrap();
                }
                let mut held = Vec::new();
                let mut keepalive = tokio::time::interval(Duration::from_secs(1));
                keepalive.tick().await;
                loop {
                    tokio::select! {
                        () = release.notified() => break,
                        received = front.recv_from(&mut buf) => {
                            let (n, from) = received.unwrap();
                            held.push((buf[..n].to_vec(), from));
                        }
                        _ = keepalive.tick() => back.send(&first).await.map(drop).unwrap(),
                    }
                }
                for (datagram, from) in held {
                    if admit_up(&state, from, &datagram) {
                        back.send(&datagram).await.unwrap();
                    }
                }
            }
        }
        loop {
            let (n, from) = front.recv_from(&mut buf).await.unwrap();
            if admit_up(&state, from, &buf[..n]) {
                back.send(&buf[..n]).await.unwrap();
            }
        }
    }

    async fn forward_down(
        front: Arc<tokio::net::UdpSocket>,
        back: Arc<tokio::net::UdpSocket>,
        state: Arc<Mutex<ProxyState>>,
    ) {
        let mut buf = vec![0u8; 65535];
        loop {
            let n = back.recv(&mut buf).await.unwrap();
            let client = {
                let mut state = state.lock().unwrap();
                state.answered = true;
                state.client
            };
            if let Some(client) = client {
                front.send_to(&buf[..n], client).await.unwrap();
            }
        }
    }

    /// A DTLS session to the listener through its [`Proxy`].
    struct TestClient {
        // Declared first so it drops first: its `close_notify` goes through the proxy.
        session: AsyncDtlsSession,
        /// Runs as long as the session.
        proxy: Proxy,
    }

    impl std::ops::Deref for TestClient {
        type Target = AsyncDtlsSession;

        fn deref(&self) -> &AsyncDtlsSession {
            &self.session
        }
    }

    /// Connects a client with `ctx` to `listener` through `proxy`, and asserts that
    /// the listener answered the client's first `ClientHello` flight: the proxy
    /// forwarded exactly one. On a failed handshake it prints what the listener
    /// discarded and what the proxy saw.
    async fn connect_through(listener: &TestListener, ctx: SslContext, proxy: Proxy) -> TestClient {
        let connected =
            AsyncDtlsSession::connect_with_timeout(ctx, proxy.front_addr, CLIENT_READ_TIMEOUT)
                .await;
        let state = format!("{:?}", *proxy.state());
        let session = connected.unwrap_or_else(|e| {
            panic!(
                "the handshake failed ({e}); proxy: {state}; the listener discarded: {:?}",
                listener.discards.records()
            )
        });
        assert_eq!(
            proxy.state().hello_flights_forwarded,
            1,
            "the listener must answer the first ClientHello flight; proxy: {state}"
        );
        TestClient { session, proxy }
    }

    /// Helper: send a `ClientMessage` and receive the response via DTLS.
    async fn send_and_recv(client: &AsyncDtlsSession, msg: &ClientMessage) -> RelayMessage {
        send_bytes_and_recv(client, rmp_serde::to_vec_named(msg).unwrap()).await
    }

    /// Helper: send raw frame bytes and receive the response via DTLS.
    async fn send_bytes_and_recv(client: &AsyncDtlsSession, data: Vec<u8>) -> RelayMessage {
        client.send(data).await.unwrap();
        recv_msg(client).await
    }

    /// Helper: receive a `RelayMessage` via DTLS. The client's read waits up to
    /// [`CLIENT_READ_TIMEOUT`].
    async fn recv_msg(client: &AsyncDtlsSession) -> RelayMessage {
        let data = client.recv().await.expect("recv should succeed");
        rmp_serde::from_slice(&data).unwrap()
    }

    #[test]
    fn listener_config_defaults_are_sane() {
        let config = UdpDtlsListenerConfig::default();
        assert_eq!(config.max_sessions, 256);
        assert_eq!(config.max_sessions_per_ip, 10);
        assert_eq!(config.session_timeout, Duration::from_mins(5));
        assert_eq!(config.rate_limit_per_ip, 50);
        assert_eq!(config.recv_buffer_size, 65535);
        assert_eq!(config.cleanup_interval, Duration::from_secs(30));
        assert_eq!(config.max_pending_handshakes, 32);
        assert_eq!(config.read_wait, Duration::from_secs(10));
        assert_eq!(config.handshake_deadline, Duration::from_secs(20));
        assert!(config.validate().is_ok());
    }

    #[test]
    fn listener_creation_succeeds() {
        let storage = Arc::new(InMemoryBlobStorage::new());
        let config = UdpDtlsListenerConfig::default();
        let relay_config = RelayConfig::defaults(crate::relay::push_gate::test_relay_url());
        let listener = UdpDtlsListener::new(
            config,
            relay_config,
            storage,
            PublishRateLimiter::new(100, crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT),
            rate_limit::new_connection_tracker(),
        );
        assert!(listener.is_ok());
    }

    #[tokio::test]
    async fn publish_and_query_roundtrip() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let routing_id = [0xAA; 32];
        let blob_data = vec![0x01, 0x02, 0x03, 0x04];

        // PUBLISH
        let publish_msg = ClientMessage::Publish {
            ref_id: Some("pub-1".to_string()),
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: blob_data.clone(),
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };

        let response = send_and_recv(&client, &publish_msg).await;
        match &response {
            RelayMessage::Ok {
                ref_id,
                blob_id: Some(_),
            } => {
                assert_eq!(ref_id.as_deref(), Some("pub-1"));
            }
            other => panic!("expected Ok with blob_id, got: {other:?}"),
        }

        // QUERY
        let query_msg = ClientMessage::Query {
            ref_id: Some("qry-1".to_string()),
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        };

        let data = rmp_serde::to_vec_named(&query_msg).unwrap();
        client.send(data).await.unwrap();

        // Expect: one BLOB datagram + one query_complete EVENT.
        let blob_response = recv_msg(&client).await;
        match &blob_response {
            RelayMessage::Blob {
                routing_id: rid,
                blob,
                ..
            } => {
                assert_eq!(rid, &[0xAA; 32]);
                assert_eq!(blob, &blob_data);
            }
            other => panic!("expected Blob, got: {other:?}"),
        }

        let event_response = recv_msg(&client).await;
        match &event_response {
            RelayMessage::Event { ref_id, event, .. } => {
                assert_eq!(ref_id.as_deref(), Some("qry-1"));
                assert!(matches!(
                    event,
                    scp_relay_client::NodeEvent::QueryComplete { .. }
                ));
            }
            other => panic!("expected query_complete Event, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    /// ADR-004 operation 5: a write-key DELETE at a routing id that carries
    /// no guard is `4043` with its `ref`.
    async fn write_key_delete_without_a_guard_is_4043() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let delete_msg = ClientMessage::Delete {
            ref_id: Some("del-1".to_string()),
            proof: DeleteProof::WriteKey {
                routing_id: [0xBB; 32],
                write_key: [7; 32],
            },
        };

        let response = send_and_recv(&client, &delete_msg).await;
        match &response {
            RelayMessage::Err { ref_id, code, .. } => {
                assert_eq!(ref_id.as_deref(), Some("del-1"));
                assert_eq!(*code, scp_relay_client::code::DELETE_UNAUTHORIZED);
            }
            other => panic!("expected ERR, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn subscribe_returns_error() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let subscribe_msg = ClientMessage::Subscribe {
            ref_id: Some("sub-1".to_string()),
            routing_id: [0xCC; 32],
            since: None,
        };

        let response = send_and_recv(&client, &subscribe_msg).await;
        match &response {
            RelayMessage::Err { ref_id, code, msg } => {
                assert_eq!(ref_id.as_deref(), Some("sub-1"));
                assert_eq!(*code, 405);
                assert!(
                    msg.contains("SUBSCRIBE"),
                    "error should mention SUBSCRIBE: {msg}"
                );
                assert!(msg.contains("QUERY"), "error should guide to QUERY: {msg}");
            }
            other => panic!("expected Err, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn unsubscribe_returns_error() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let unsubscribe_msg = ClientMessage::Unsubscribe {
            ref_id: Some("unsub-1".to_string()),
            routing_id: [0xDD; 32],
        };

        let response = send_and_recv(&client, &unsubscribe_msg).await;
        match &response {
            RelayMessage::Err { ref_id, code, .. } => {
                assert_eq!(ref_id.as_deref(), Some("unsub-1"));
                assert_eq!(*code, 405);
            }
            other => panic!("expected Err, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn ping_returns_pong() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let ping_msg = ClientMessage::Ping { ts: 1_234_567_890 };
        let response = send_and_recv(&client, &ping_msg).await;

        match &response {
            RelayMessage::Pong { ts } => {
                assert_eq!(*ts, 1_234_567_890);
            }
            other => panic!("expected Pong, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn publish_oversized_blob_returns_error() {
        let small_relay_config = RelayConfig {
            max_blob_size: 1024,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let listener = start_test_listener_with_relay_config(small_relay_config).await;
        let client = listener.connect().await;

        let oversized_blob = vec![0xFF; 1025];
        let publish_msg = ClientMessage::Publish {
            ref_id: Some("big-1".to_string()),
            routing_id: [0xEE; 32],
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: oversized_blob,
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };

        let response = send_and_recv(&client, &publish_msg).await;
        match &response {
            RelayMessage::Err { ref_id, code, .. } => {
                assert_eq!(ref_id.as_deref(), Some("big-1"));
                assert_eq!(*code, 413);
            }
            other => panic!("expected Err for oversized blob, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn publish_invalid_ttl_returns_error() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let frame =
            crate::native::public_records::publish_frame_with_ttl("ttl-0", [0xFF; 32], 0, &[0x01])
                .unwrap();

        let response = send_bytes_and_recv(&client, frame).await;
        match &response {
            RelayMessage::Err { ref_id, code, .. } => {
                assert_eq!(ref_id.as_deref(), Some("ttl-0"));
                assert_eq!(*code, scp_relay_client::code::TTL_TOO_LONG);
            }
            other => panic!("expected Err for invalid TTL, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn query_empty_returns_only_complete_event() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let query_msg = ClientMessage::Query {
            ref_id: Some("empty-q".to_string()),
            routing_id: [0x11; 32],
            since: None,
            after_blob: None,
            limit: None,
        };

        let response = send_and_recv(&client, &query_msg).await;
        match &response {
            RelayMessage::Event { ref_id, event } => {
                assert_eq!(ref_id.as_deref(), Some("empty-q"));
                assert!(matches!(
                    event,
                    scp_relay_client::NodeEvent::QueryComplete { .. }
                ));
            }
            other => panic!("expected query_complete Event for empty query, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    /// An alert from an address with no session, such as the `close_notify` of a client
    /// whose idle session the listener removed, is discarded as such and does not hold
    /// up the next client, which connects on its first hello.
    #[tokio::test]
    async fn an_alert_without_a_session_does_not_block_new_clients() {
        let listener = start_test_listener().await;
        let stale = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A DTLS 1.2 alert record header: type 21, version, epoch, sequence, length.
        let alert = [21, 254, 253, 0, 1, 0, 0, 0, 0, 0, 1, 0, 2, 1, 0];
        stale.send_to(&alert, listener.addr).await.unwrap();

        let client = listener.connect().await;
        let resp = send_and_recv(&client, &ClientMessage::Ping { ts: 1 }).await;
        assert!(
            matches!(resp, RelayMessage::Pong { .. }),
            "unexpected: {resp:?}"
        );
        // The listener reads its socket in order, so it read the alert before the
        // client's hello.
        assert_eq!(
            listener.discards.records_from(stale.local_addr().unwrap()),
            [Discarded {
                from: stale.local_addr().unwrap(),
                reason: DiscardReason::NotHandshake,
                len: alert.len(),
                had_session: false,
            }]
        );
        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn the_first_client_hello_opens_the_session() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;
        let response = send_and_recv(&client, &ClientMessage::Ping { ts: 7 }).await;
        assert!(matches!(response, RelayMessage::Pong { ts: 7 }));
        assert!(
            listener.discards.records().is_empty(),
            "{:?}",
            listener.discards.records()
        );
        listener.handle.shutdown();
    }

    /// OpenSSL splits a `ClientHello` larger than 256 bytes across datagrams. OpenSSL
    /// 4.1 sends one that large by default; the ALPN list makes older versions do so.
    #[tokio::test]
    async fn a_client_hello_in_several_datagrams_opens_the_session() {
        let listener = start_test_listener().await;
        let (flight_tx, flight_rx) = oneshot::channel();
        let proxy = Proxy::start(listener.addr, Mode::Capture(flight_tx));
        let connecting = tokio::spawn(AsyncDtlsSession::connect_with_timeout(
            build_split_hello_client_ctx(),
            proxy.front_addr,
            CLIENT_READ_TIMEOUT,
        ));
        let flight = flight_rx.await.unwrap();
        assert!(
            flight.len() > 1,
            "the hello fits one datagram: {}",
            flight.len()
        );
        for datagram in &flight {
            proxy.send_to_listener(datagram).await;
        }
        let session = connecting.await.unwrap().unwrap();
        assert_eq!(
            proxy.state().hello_flights_forwarded,
            1,
            "{:?}",
            *proxy.state()
        );
        let client = TestClient { session, proxy };
        let response = send_and_recv(&client, &ClientMessage::Ping { ts: 7 }).await;
        assert!(matches!(response, RelayMessage::Pong { ts: 7 }));
        listener.handle.shutdown();
    }

    /// The hellos of clients that connect together reach the listener interleaved,
    /// one datagram of each client in turn, and every client opens its session on its
    /// first hello. The test sends the interleaved datagrams itself, so the order the
    /// listener reads does not depend on scheduling.
    #[tokio::test]
    async fn clients_that_connect_together_all_open_on_their_first_hello() {
        const CLIENTS: usize = 8;
        let listener = start_test_listener().await;
        let mut proxies = Vec::new();
        let mut flights = Vec::new();
        let mut connecting = Vec::new();
        for _ in 0..CLIENTS {
            let (flight_tx, flight_rx) = oneshot::channel();
            let proxy = Proxy::start(listener.addr, Mode::Capture(flight_tx));
            connecting.push(tokio::spawn(AsyncDtlsSession::connect_with_timeout(
                build_split_hello_client_ctx(),
                proxy.front_addr,
                CLIENT_READ_TIMEOUT,
            )));
            flights.push(flight_rx.await.unwrap());
            proxies.push(proxy);
        }
        let rounds = flights.iter().map(Vec::len).max().unwrap();
        for round in 0..rounds {
            for (proxy, flight) in proxies.iter().zip(&flights) {
                if let Some(datagram) = flight.get(round) {
                    proxy.send_to_listener(datagram).await;
                }
            }
        }
        for (proxy, handshake) in proxies.iter().zip(connecting) {
            let state = format!("{:?}", *proxy.state());
            handshake.await.unwrap().unwrap_or_else(|e| {
                panic!(
                    "a client's handshake failed ({e}); proxy: {state}; the listener discarded: {:?}",
                    listener.discards.records()
                )
            });
            assert_eq!(proxy.state().hello_flights_forwarded, 1, "{state}");
        }
        assert!(
            listener.discards.records().is_empty(),
            "{:?}",
            listener.discards.records()
        );
        listener.handle.shutdown();
    }

    /// A client whose hello stays incomplete does not delay another client: the
    /// second client opens its session while the first one's handshake still waits for
    /// the rest of its hello, which then completes it on its first flight.
    #[tokio::test]
    async fn a_stalled_handshake_does_not_delay_another_client() {
        let listener = start_test_listener().await;
        let release = Arc::new(Notify::new());
        let stalled = Proxy::start(listener.addr, Mode::HoldAfterFirst(Arc::clone(&release)));
        let stalled_handshake = tokio::spawn(AsyncDtlsSession::connect_with_timeout(
            build_split_hello_client_ctx(),
            stalled.front_addr,
            CLIENT_READ_TIMEOUT,
        ));

        // The proxy forwarded the stalled hello's first datagram before the other
        // client starts, so the listener reads it first and starts that handshake.
        while stalled.state().hello_flights_forwarded == 0 {
            tokio::task::yield_now().await;
        }
        let other = listener.connect().await;
        let response = send_and_recv(&other, &ClientMessage::Ping { ts: 3 }).await;
        assert!(matches!(response, RelayMessage::Pong { ts: 3 }));
        assert!(
            !stalled.state().answered,
            "the stalled client's hello is incomplete: {:?}",
            *stalled.state()
        );

        release.notify_one();
        let session = stalled_handshake.await.unwrap().unwrap_or_else(|e| {
            panic!(
                "the stalled client's handshake failed ({e}); the listener discarded: {:?}",
                listener.discards.records()
            )
        });
        assert_eq!(
            stalled.state().hello_flights_forwarded,
            1,
            "{:?}",
            *stalled.state()
        );
        let stalled = TestClient {
            session,
            proxy: stalled,
        };
        let response = send_and_recv(&stalled, &ClientMessage::Ping { ts: 4 }).await;
        assert!(matches!(response, RelayMessage::Pong { ts: 4 }));
        listener.handle.shutdown();
    }

    /// The receive loop puts each datagram on its own source's queue in arrival order,
    /// whatever the interleaving of sources; it hands back a datagram of a source with
    /// no route, and of a source whose reader ended, whose route it removes; and it
    /// keeps nothing of a datagram whose queue is full.
    #[test]
    fn datagrams_of_interleaved_clients_reach_their_own_queue() {
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let (a, b, unknown) = (addr(1001), addr(1002), addr(1003));
        let routes = Mutex::new(HashMap::new());
        let (to_a, from_a) = std::sync::mpsc::sync_channel(ROUTE_QUEUE_DATAGRAMS);
        let (to_b, from_b) = std::sync::mpsc::sync_channel(ROUTE_QUEUE_DATAGRAMS);
        lock_routes(&routes).insert(
            a,
            Route {
                id: 0,
                datagrams: to_a,
                queued_bytes: Arc::default(),
            },
        );
        lock_routes(&routes).insert(
            b,
            Route {
                id: 1,
                datagrams: to_b,
                queued_bytes: Arc::default(),
            },
        );

        for (from, datagram) in [(a, "a1"), (b, "b1"), (a, "a2"), (b, "b2"), (a, "a3")] {
            assert_eq!(
                route_datagram(&routes, from, datagram.into()),
                Routed::Queued
            );
        }
        assert_eq!(
            route_datagram(&routes, unknown, b"u1".to_vec()),
            Routed::NoRoute(b"u1".to_vec())
        );
        assert_eq!(from_a.try_iter().collect::<Vec<_>>(), [b"a1", b"a2", b"a3"]);
        assert_eq!(from_b.try_iter().collect::<Vec<_>>(), [b"b1", b"b2"]);

        for _ in 0..ROUTE_QUEUE_DATAGRAMS {
            assert_eq!(route_datagram(&routes, a, vec![0]), Routed::Queued);
        }
        assert_eq!(
            route_datagram(&routes, a, vec![0; 5]),
            Routed::QueueFull { len: 5 }
        );
        assert_eq!(from_a.try_iter().count(), ROUTE_QUEUE_DATAGRAMS);

        drop(from_b);
        assert_eq!(
            route_datagram(&routes, b, b"b3".to_vec()),
            Routed::NoRoute(b"b3".to_vec())
        );
        assert!(!lock_routes(&routes).contains_key(&b));
    }

    /// A guard removes its own route and leaves a later route of the same address.
    #[test]
    fn a_route_guard_removes_only_its_own_route() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1001));
        let routes: Routes = Arc::new(Mutex::new(HashMap::new()));
        let (first, _first_reader) = std::sync::mpsc::sync_channel(1);
        lock_routes(&routes).insert(
            addr,
            Route {
                id: 0,
                datagrams: first,
                queued_bytes: Arc::default(),
            },
        );
        let stale = RouteGuard {
            routes: Arc::clone(&routes),
            addr,
            id: 0,
        };
        let (later, _later_reader) = std::sync::mpsc::sync_channel(1);
        lock_routes(&routes).insert(
            addr,
            Route {
                id: 1,
                datagrams: later,
                queued_bytes: Arc::default(),
            },
        );
        drop(stale);
        assert_eq!(
            lock_routes(&routes).get(&addr).map(|route| route.id),
            Some(1)
        );

        drop(RouteGuard {
            routes: Arc::clone(&routes),
            addr,
            id: 1,
        });
        assert!(lock_routes(&routes).is_empty());
    }

    /// The log keeps the latest [`MAX_DISCARD_RECORDS`] records, counts the ones it
    /// replaced, and selects a source's records.
    #[test]
    fn the_discard_log_keeps_the_latest_records() {
        let log = DiscardLog::default();
        let record = |port, len| Discarded {
            from: SocketAddr::from(([127, 0, 0, 1], port)),
            reason: DiscardReason::NotHandshake,
            len,
            had_session: false,
        };
        for len in 0..MAX_DISCARD_RECORDS + 3 {
            log.record(record(if len % 2 == 0 { 1 } else { 2 }, len));
        }
        let records = log.records();
        assert_eq!(records.len(), MAX_DISCARD_RECORDS);
        assert_eq!(records.first(), Some(&record(2, 3)));
        assert_eq!(log.overwritten(), (0, 3));
        let from_two = log.records_from(SocketAddr::from(([127, 0, 0, 1], 2)));
        assert!(from_two.iter().all(|r| r.len % 2 == 1));
        assert_eq!(from_two.len(), MAX_DISCARD_RECORDS / 2);
    }

    /// A handshake that gets no further datagram fails at its deadline, is recorded
    /// with its source, and releases its per-IP count.
    #[tokio::test]
    async fn a_handshake_that_ends_without_a_session_is_recorded() {
        let listener = start_test_listener_with(test_relay_config(), |config| {
            config.handshake_deadline = Duration::from_millis(200);
        })
        .await;
        let source = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        source
            .send_to(&first_hello_fragment(), listener.addr)
            .await
            .unwrap();

        let failed = Discarded {
            from: source.local_addr().unwrap(),
            reason: DiscardReason::HandshakeFailed,
            len: 0,
            had_session: false,
        };
        wait_until("the handshake failure is recorded", || {
            listener.discards.failures().contains(&failed)
        })
        .await;
        assert_eq!(connections_of_localhost(&listener).await, 0);
        listener.handle.shutdown();
    }

    /// The pending-handshake cap: with `max_pending_handshakes` handshakes held by
    /// first fragments from distinct addresses, an established session still
    /// exchanges a request and a reply, and the next new address is discarded with
    /// its reason recorded and counted.
    #[tokio::test]
    async fn the_pending_cap_keeps_sessions_working_and_discards_the_next_address() {
        const CAP: usize = 4;
        let listener = start_test_listener_with(test_relay_config(), |config| {
            config.max_pending_handshakes = CAP;
        })
        .await;
        let client = listener.connect().await;

        let holders: Vec<_> = (0..CAP)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        for holder in &holders {
            holder
                .send_to(&first_hello_fragment(), listener.addr)
                .unwrap();
        }
        // Each holder holds a connection once its handshake started.
        wait_until("every holder's handshake started", || {
            listener
                .conn_tracker
                .try_read()
                .is_ok_and(|tracker| tracker.values().sum::<usize>() == 1 + CAP)
        })
        .await;

        let response = send_and_recv(&client, &ClientMessage::Ping { ts: 9 }).await;
        assert!(
            matches!(response, RelayMessage::Pong { ts: 9 }),
            "{response:?}"
        );

        let next = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        next.send_to(&first_hello_fragment(), listener.addr)
            .await
            .unwrap();
        let refused = Discarded {
            from: next.local_addr().unwrap(),
            reason: DiscardReason::PendingLimit,
            len: first_hello_fragment().len(),
            had_session: false,
        };
        wait_until("the next address is discarded", || {
            listener.discards.datagrams().contains(&refused)
        })
        .await;
        assert_eq!(listener.discards.count(DiscardReason::PendingLimit), 1);
        assert_eq!(connections_of_localhost(&listener).await, 1 + CAP);
        listener.handle.shutdown();
    }

    /// A configuration whose pending cap is 0 or not below `max_sessions` is refused.
    #[test]
    fn a_pending_cap_outside_its_bounds_is_refused() {
        for max_pending_handshakes in [0, 256, 300] {
            let config = UdpDtlsListenerConfig {
                max_pending_handshakes,
                ..UdpDtlsListenerConfig::default()
            };
            let created = UdpDtlsListener::new(
                config,
                test_relay_config(),
                Arc::new(InMemoryBlobStorage::new()),
                PublishRateLimiter::new(
                    100,
                    crate::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
                ),
                rate_limit::new_connection_tracker(),
            );
            assert!(created.is_err(), "{max_pending_handshakes} was accepted");
        }
    }

    /// A handshake whose source sends a datagram every second still ends at the
    /// handshake deadline: it is recorded, and it
    /// releases its pending slot and per-IP count. The pending cap is 1, so a client
    /// that opens a session afterwards shows the slot came back.
    #[tokio::test]
    async fn a_handshake_fed_every_second_ends_at_its_deadline() {
        let listener = start_test_listener_with(test_relay_config(), |config| {
            config.max_pending_handshakes = 1;
            config.handshake_deadline = Duration::from_secs(2);
        })
        .await;
        let source = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let failed = Discarded {
            from: source.local_addr().unwrap(),
            reason: DiscardReason::HandshakeFailed,
            len: 0,
            had_session: false,
        };
        // Feeds the handshake until its failure is recorded.
        while !listener.discards.failures().contains(&failed) {
            source
                .send_to(&first_hello_fragment(), listener.addr)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        // A fragment sent after the failure starts a new handshake, which ends at its
        // own deadline; once the source is silent every handshake has released.
        wait_until("every handshake of the source released its count", || {
            listener
                .conn_tracker
                .try_read()
                .is_ok_and(|tracker| tracker.is_empty())
        })
        .await;
        let client = listener.connect().await;
        let response = send_and_recv(&client, &ClientMessage::Ping { ts: 5 }).await;
        assert!(
            matches!(response, RelayMessage::Pong { ts: 5 }),
            "{response:?}"
        );
        listener.handle.shutdown();
    }

    /// A session outlives its read wait: after a silence of many read waits, the same
    /// session answers a request.
    #[tokio::test]
    async fn a_session_outlives_its_read_wait() {
        let listener = start_test_listener_with(test_relay_config(), |config| {
            config.read_wait = Duration::from_millis(10);
        })
        .await;
        let client = listener.connect().await;
        // 50 read waits of silence. A slow runner lets fewer pass, which can only let
        // this test pass where it should fail, never fail where it should pass.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let response = send_and_recv(&client, &ClientMessage::Ping { ts: 6 }).await;
        assert!(
            matches!(response, RelayMessage::Pong { ts: 6 }),
            "{response:?}"
        );
        assert!(
            listener.discards.records().is_empty(),
            "{:?}",
            listener.discards.records()
        );
        listener.handle.shutdown();
    }

    /// A silent session is evicted at `session_timeout`, not at its read wait (a
    /// minute here): eviction releases its connection, and the client's next record
    /// reaches a listener with no route for it.
    #[tokio::test]
    async fn a_silent_session_is_evicted_at_its_session_timeout() {
        let listener = start_test_listener_with(test_relay_config(), |config| {
            config.session_timeout = Duration::from_millis(200);
            config.cleanup_interval = Duration::from_millis(50);
        })
        .await;
        let client = listener.connect().await;
        assert_eq!(connections_of_localhost(&listener).await, 1);
        wait_until("the session is evicted", || {
            listener
                .conn_tracker
                .try_read()
                .is_ok_and(|tracker| tracker.is_empty())
        })
        .await;

        let source = client.proxy.listener_side_addr();
        client
            .send(rmp_serde::to_vec_named(&ClientMessage::Ping { ts: 8 }).unwrap())
            .await
            .unwrap();
        wait_until("the evicted session's record has no route", || {
            listener
                .discards
                .records_from(source)
                .iter()
                .any(|record| record.reason == DiscardReason::NotHandshake)
        })
        .await;
        listener.handle.shutdown();
    }

    /// A datagram larger than [`MAX_FIRST_DATAGRAM_BYTES`] from a source without a
    /// session is discarded and recorded before any slot is taken.
    #[tokio::test]
    async fn a_large_first_datagram_is_discarded() {
        let listener = start_test_listener().await;
        let source = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut large = first_hello_fragment();
        large.resize(MAX_FIRST_DATAGRAM_BYTES + 1, 0);
        source.send_to(&large, listener.addr).await.unwrap();
        let refused = Discarded {
            from: source.local_addr().unwrap(),
            reason: DiscardReason::TooLarge,
            len: MAX_FIRST_DATAGRAM_BYTES + 1,
            had_session: false,
        };
        wait_until("the large datagram is discarded", || {
            listener.discards.datagrams().contains(&refused)
        })
        .await;
        assert_eq!(connections_of_localhost(&listener).await, 0);
        listener.handle.shutdown();
    }

    /// A route takes no datagram that would put more than [`ROUTE_QUEUE_BYTES`] in its
    /// queue, but an empty queue takes any one datagram.
    #[test]
    fn a_route_queue_is_bounded_in_bytes() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1001));
        let routes = Mutex::new(HashMap::new());
        let (sender, reader) = std::sync::mpsc::sync_channel(ROUTE_QUEUE_DATAGRAMS);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        lock_routes(&routes).insert(
            addr,
            Route {
                id: 0,
                datagrams: sender,
                queued_bytes: Arc::clone(&queued_bytes),
            },
        );
        let big = vec![0; ROUTE_QUEUE_BYTES + 10];
        assert_eq!(route_datagram(&routes, addr, big), Routed::Queued);
        assert_eq!(
            route_datagram(&routes, addr, vec![0; 1]),
            Routed::QueueFull { len: 1 }
        );
        assert_eq!(queued_bytes.load(Ordering::Acquire), ROUTE_QUEUE_BYTES + 10);

        let _ = reader.recv().unwrap();
        queued_bytes.fetch_sub(ROUTE_QUEUE_BYTES + 10, Ordering::AcqRel);
        let half = ROUTE_QUEUE_BYTES / 2;
        assert_eq!(route_datagram(&routes, addr, vec![0; half]), Routed::Queued);
        assert_eq!(route_datagram(&routes, addr, vec![0; half]), Routed::Queued);
        assert_eq!(
            route_datagram(&routes, addr, vec![0; 1]),
            Routed::QueueFull { len: 1 }
        );
    }

    /// When a session ends, its route goes before its queue is drained: a datagram
    /// queued before the end comes back from the drain, and one routed after it finds
    /// no route and starts a new handshake. The test orders the three steps itself.
    #[test]
    fn an_ending_session_loses_no_datagram_of_its_address() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 1001));
        let routes = Mutex::new(HashMap::new());
        let (sender, incoming) = std::sync::mpsc::sync_channel(ROUTE_QUEUE_DATAGRAMS);
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        lock_routes(&routes).insert(
            addr,
            Route {
                id: 7,
                datagrams: sender,
                queued_bytes: Arc::clone(&queued_bytes),
            },
        );
        let socket = Arc::new(std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let mut session = RoutedDatagrams::new(
            socket,
            addr,
            incoming,
            Arc::clone(&queued_bytes),
            Duration::from_secs(10),
            Instant::now() + Duration::from_secs(600),
        );

        assert_eq!(
            route_datagram(&routes, addr, b"hello-1".to_vec()),
            Routed::Queued
        );
        // The session ends: route first, then the drain.
        remove_route(&routes, addr, 7);
        assert_eq!(
            route_datagram(&routes, addr, b"hello-2".to_vec()),
            Routed::NoRoute(b"hello-2".to_vec())
        );
        assert_eq!(session.close(), [b"hello-1".to_vec()]);
        assert_eq!(queued_bytes.load(Ordering::Acquire), 0);
    }

    /// Per-datagram discards cannot push a handshake failure out of the log, and every
    /// discard is counted by reason.
    #[test]
    fn a_discard_flood_keeps_the_failure_records() {
        let log = DiscardLog::default();
        let failure = Discarded {
            from: SocketAddr::from(([127, 0, 0, 1], 1)),
            reason: DiscardReason::HandshakeFailed,
            len: 0,
            had_session: false,
        };
        log.record(failure.clone());
        for port in 0..3 * MAX_DISCARD_RECORDS {
            log.record(Discarded {
                from: SocketAddr::from(([10, 0, 0, 1], u16::try_from(port).unwrap())),
                reason: DiscardReason::RateLimited,
                len: 29,
                had_session: false,
            });
        }
        assert_eq!(log.failures(), [failure]);
        assert_eq!(log.datagrams().len(), MAX_DISCARD_RECORDS);
        assert_eq!(log.count(DiscardReason::RateLimited), 3 * 256);
        assert_eq!(log.count(DiscardReason::HandshakeFailed), 1);
        assert_eq!(log.overwritten(), (0, 2 * 256));
    }

    #[tokio::test]
    async fn graceful_shutdown_stops_listener() {
        let listener = start_test_listener().await;

        let client = listener.connect().await;
        let ping = ClientMessage::Ping { ts: 42 };
        let resp = send_and_recv(&client, &ping).await;
        assert!(matches!(resp, RelayMessage::Pong { ts: 42 }));

        listener.handle.shutdown();
        assert!(listener.handle.is_shutdown());

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(listener.handle.is_shutdown());
    }

    #[tokio::test]
    async fn bridge_operations_return_error() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let bridge_msg = ClientMessage::BridgeRegister {
            ref_id: Some("bridge-1".to_string()),
            routing_id: [0x33; 32],
            public_key: [0x44; 32],
            signature: [0x55; 64],
            timestamp: 0,
            target_node_hint: None,
        };

        let response = send_and_recv(&client, &bridge_msg).await;
        match &response {
            RelayMessage::Err { ref_id, code, .. } => {
                assert_eq!(ref_id.as_deref(), Some("bridge-1"));
                assert_eq!(*code, 405);
            }
            other => panic!("expected Err for bridge operation, got: {other:?}"),
        }

        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn publish_with_recipient_hint() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let routing_id = [0x44; 32];
        let hint = [0x55; 32];

        let publish_msg = ClientMessage::Publish {
            ref_id: Some("hint-1".to_string()),
            routing_id,
            recipient_hint: Some(hint),
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![0xAB, 0xCD],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };

        let response = send_and_recv(&client, &publish_msg).await;
        match &response {
            RelayMessage::Ok {
                ref_id,
                blob_id: Some(_),
            } => {
                assert_eq!(ref_id.as_deref(), Some("hint-1"));
            }
            other => panic!("expected Ok, got: {other:?}"),
        }

        // Query and verify the recipient_hint is preserved.
        let query_msg = ClientMessage::Query {
            ref_id: None,
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        };
        let data = rmp_serde::to_vec_named(&query_msg).unwrap();
        client.send(data).await.unwrap();

        let blob_resp = recv_msg(&client).await;
        match &blob_resp {
            RelayMessage::Blob {
                recipient_hint: Some(h),
                ..
            } => {
                assert_eq!(h, &hint);
            }
            other => panic!("expected Blob with recipient_hint, got: {other:?}"),
        }

        // Consume the query_complete event.
        let _ = recv_msg(&client).await;

        listener.handle.shutdown();
    }

    /// A DTLS client of the listener under test.
    struct DtlsWire(TestClient);

    #[async_trait::async_trait]
    impl public_records::delete_cases::Wire for DtlsWire {
        async fn send(&mut self, msg: ClientMessage) -> RelayMessage {
            send_and_recv(&self.0, &msg).await
        }
    }

    /// Story SCP-343 criteria 3 to 5 through the UDP/DTLS handler. Fails if
    /// the UDP PUBLISH dropped `delete_token_hash` or its DELETE did not go
    /// through the shared claim check.
    #[tokio::test]
    async fn udp_delete_meets_every_claim_case() {
        let listener = start_test_listener().await;
        let mut wire = DtlsWire(listener.connect().await);
        public_records::delete_cases::run(listener.storage.as_ref(), &mut wire).await;
        listener.handle.shutdown();
    }

    #[tokio::test]
    async fn a_token_delete_without_a_matching_claim_keeps_the_blob() {
        let listener = start_test_listener().await;
        let client = listener.connect().await;

        let routing_id = [0x66; 32];

        // Publish a blob.
        let publish_msg = ClientMessage::Publish {
            ref_id: None,
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![0x99],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };
        let pub_resp = send_and_recv(&client, &publish_msg).await;
        let blob_id = match pub_resp {
            RelayMessage::Ok {
                blob_id: Some(id), ..
            } => id,
            other => panic!("expected Ok with blob_id, got: {other:?}"),
        };

        // A token DELETE matches no stored claim, so the node keeps the blob.
        let delete_msg = ClientMessage::Delete {
            ref_id: None,
            proof: DeleteProof::Token {
                blob_id,
                delete_token: [7; 32],
            },
        };
        let del_resp = send_and_recv(&client, &delete_msg).await;
        assert!(matches!(
            del_resp,
            RelayMessage::Err {
                code: scp_relay_client::code::DELETE_UNAUTHORIZED,
                ..
            }
        ));

        // The query still serves the blob.
        let query_msg = ClientMessage::Query {
            ref_id: None,
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        };
        let response = send_and_recv(&client, &query_msg).await;
        assert!(
            matches!(&response, RelayMessage::Blob { blob_id: served, .. } if *served == blob_id),
            "{response:?}"
        );

        listener.handle.shutdown();
    }

    /// The UDP/DTLS listener runs the same push gate as the WebSocket relay
    /// (§10.7.1) and reads the shared [`LiveRelayUrl`] on every PUBLISH: after
    /// a `set` on a clone of the handle, the new reserved routing ID and the
    /// previous one are both answered with 4063 and nothing is stored at
    /// either.
    #[tokio::test]
    async fn udp_listener_reads_the_shared_relay_url() {
        use crate::relay::push_gate::{LiveRelayUrl, PushReservation};
        let old = PushReservation::new("ws://198.51.100.7:32891/scp/v1").unwrap();
        let new = PushReservation::new("ws://203.0.113.42:8443/scp/v1").unwrap();
        let live = LiveRelayUrl::new(old.clone());
        let listener =
            start_test_listener_with_relay_config(RelayConfig::defaults(live.clone())).await;
        live.set(new.clone());
        let client = listener.connect().await;

        for rid in [new.push_routing_id(), old.push_routing_id()] {
            let response = send_and_recv(
                &client,
                &ClientMessage::Publish {
                    ref_id: Some("push".to_string()),
                    routing_id: rid,
                    recipient_hint: None,
                    lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                    blob: vec![0x42; 64],
                    delete_token_hash: Some([0xDC; 32]),
                    write_key: None,
                },
            )
            .await;
            assert!(
                matches!(
                    &response,
                    RelayMessage::Err { code: 4063, ref_id: Some(r), .. } if r == "push"
                ),
                "{response:?}"
            );
            assert!(
                listener
                    .storage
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
        }

        listener.handle.shutdown();
    }

    /// The BLOBs a QUERY at `routing_id` returns, read up to `query_complete`.
    async fn query_blob_count(client: &AsyncDtlsSession, routing_id: [u8; 32]) -> usize {
        let data = rmp_serde::to_vec_named(&ClientMessage::Query {
            ref_id: Some("q".to_string()),
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        })
        .unwrap();
        client.send(data).await.unwrap();
        let mut queried = 0;
        loop {
            match recv_msg(client).await {
                RelayMessage::Blob { .. } => queried += 1,
                RelayMessage::Event {
                    event: scp_relay_client::NodeEvent::QueryComplete { .. },
                    ..
                } => {
                    return queried;
                }
                other => panic!("QUERY returned {other:?}"),
            }
        }
    }

    /// §10.7.1 "No blob storage" at the UDP/DTLS listener, which takes no
    /// SUBSCRIBE: a blob stored at a routing ID while the relay did not
    /// reserve it is not returned by a QUERY once the handle reserves that ID
    /// as a tier 3 entry's, nor after the handle releases it.
    #[tokio::test]
    async fn udp_listener_reads_no_blob_at_a_current_or_released_reserved_id() {
        let fixture = crate::relay::push_gate::tier3_fixture().unwrap();
        let direct = crate::relay::push_gate::PushReservation::new("wss://relay.udp.test").unwrap();
        let live = crate::relay::push_gate::LiveRelayUrl::new(direct.clone());
        let listener =
            start_test_listener_with_relay_config(RelayConfig::defaults(live.clone())).await;
        let client = listener.connect().await;
        let rid = fixture.entry_a.push_routing_id();

        let response = send_and_recv(
            &client,
            &ClientMessage::Publish {
                ref_id: Some("p".to_string()),
                routing_id: rid,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![0x42; 64],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            },
        )
        .await;
        assert!(
            matches!(
                &response,
                RelayMessage::Ok {
                    blob_id: Some(_),
                    ..
                }
            ),
            "{response:?}"
        );
        assert_eq!(query_blob_count(&client, rid).await, 1, "ordinary ID");

        live.set(fixture.live.current());
        assert_eq!(query_blob_count(&client, rid).await, 0, "current tier 3 ID");

        live.set(direct);
        assert_eq!(
            query_blob_count(&client, rid).await,
            0,
            "released tier 3 ID"
        );
        listener.handle.shutdown();
    }

    /// §10.7.1 "Tier 3 relays" at the UDP/DTLS listener: with the handle
    /// reserving two bridge entries, a PUBLISH at either entry's tier 3 push
    /// routing ID is answered with 4063 and stores nothing, and a PUBLISH at
    /// the bridge relay's own `"scp-push-registration"` ID stores a blob.
    #[tokio::test]
    async fn udp_listener_intercepts_the_tier3_id_of_a_bridge_entry() {
        let fixture = crate::relay::push_gate::tier3_fixture().unwrap();
        let listener =
            start_test_listener_with_relay_config(RelayConfig::defaults(fixture.live.clone()))
                .await;
        let client = listener.connect().await;
        let publish = |rid: [u8; 32]| ClientMessage::Publish {
            ref_id: Some("push".to_string()),
            routing_id: rid,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
            blob: vec![0x42; 64],
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
        };

        for rid in [
            fixture.entry_a.push_routing_id(),
            fixture.entry_b.push_routing_id(),
        ] {
            let response = send_and_recv(&client, &publish(rid)).await;
            assert!(
                matches!(
                    &response,
                    RelayMessage::Err { code: 4063, ref_id: Some(r), .. } if r == "push"
                ),
                "{response:?}"
            );
            assert!(
                listener
                    .storage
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
        }
        let response = send_and_recv(&client, &publish(fixture.bridge_own_id)).await;
        assert!(
            matches!(
                &response,
                RelayMessage::Ok {
                    blob_id: Some(_),
                    ..
                }
            ),
            "{response:?}"
        );
        assert_eq!(
            listener
                .storage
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

        listener.handle.shutdown();
    }

    /// PUSH-012 criterion 10 at the UDP/DTLS listener: with push enabled
    /// (the production `KelPushVerifier`) and the handle reserving two bridge
    /// entries, a PUBLISH at either entry's tier 3 push routing ID is answered
    /// with `4060` before signature verification, because no Tier 3 envelope
    /// opener exists yet (§10.7.1 "Tier 3 relays", "Tier 3 envelope"), and the
    /// blob store holds nothing at that ID.
    #[cfg(feature = "push-store")]
    #[tokio::test]
    async fn enabled_udp_listener_rejects_a_tier3_publish_with_4060() {
        let fixture = crate::relay::push_gate::tier3_fixture().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let listener = start_test_listener_with_relay_config(RelayConfig {
            push: crate::relay::push_gate::PushRole::Enabled(
                crate::relay::push_gate::kel_service_for_tests(dir.path()).await,
            ),
            ..RelayConfig::defaults(fixture.live.clone())
        })
        .await;
        let client = listener.connect().await;
        for rid in [
            fixture.entry_a.push_routing_id(),
            fixture.entry_b.push_routing_id(),
        ] {
            let publish = ClientMessage::Publish {
                ref_id: Some("push".to_string()),
                routing_id: rid,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                blob: vec![0x42; 64],
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
            };
            let response = send_and_recv(&client, &publish).await;
            assert!(
                matches!(
                    &response,
                    RelayMessage::Err { code: 4060, ref_id: Some(r), .. } if r == "push"
                ),
                "{response:?}"
            );
            assert!(
                listener
                    .storage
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
        }
        listener.handle.shutdown();
    }

    // -- Store-site wakes (§10.7.1 step 5, PUSH-008) --
    //
    // A blob the transport stores must wake. Each test fails when this
    // transport's `notify` is removed.
    #[cfg(all(feature = "push-store", feature = "testing"))]
    mod wake {
        use super::*;
        use crate::relay::push_dispatch::wake_harness::WakeHarness;

        /// Publishes `blob` to `rid` on a UDP-only relay whose push role is
        /// the harness's, and waits for one wake.
        async fn publish_and_wake(rid: [u8; 32], blob: Vec<u8>) {
            let harness = WakeHarness::start(&[rid]).await.unwrap();
            let listener = start_test_listener_with_relay_config(RelayConfig {
                push: harness.push.clone(),
                ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
            })
            .await;
            let client = listener.connect().await;
            let response = send_and_recv(
                &client,
                &ClientMessage::Publish {
                    ref_id: None,
                    routing_id: rid,
                    recipient_hint: None,
                    lifetime: BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
                    blob,
                    delete_token_hash: Some([0xDC; 32]),
                    write_key: None,
                },
            )
            .await;
            assert!(
                matches!(
                    response,
                    RelayMessage::Ok {
                        blob_id: Some(_),
                        ..
                    }
                ),
                "{response:?}"
            );
            harness.wait_for_wakes(1).await.unwrap();
            listener.handle.shutdown();
        }

        #[tokio::test]
        async fn udp_plain_blob_publish_wakes() {
            publish_and_wake([0x46; 32], vec![7; 16]).await;
        }
    }
}
