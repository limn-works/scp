//! HTTP routing for [`ApplicationNode`].
//!
//! Provides axum routers for `.well-known/scp` and `/scp/v1` WebSocket
//! upgrade, plus the `serve()` method that merges application routes with
//! SCP routes on a single HTTPS listener.
//!
//! See spec section 18.6.2 for the SDK surface.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::serve::ListenerExt as _;
use futures::{SinkExt, StreamExt};
use tokio::sync::{RwLock, Semaphore};
use tokio_util::sync::CancellationToken;
use tower_http::cors::{AllowOrigin, CorsLayer};
use zeroize::Zeroizing;

use scp_platform::traits::Storage;
use scp_transport::native::server::RelayConfig as TransportRelayConfig;
use scp_transport::native::storage::BlobStorageBackend;
use scp_transport::relay::rate_limit::{ConnectionTracker, PublishRateLimiter};
use scp_transport::relay::subscription::SubscriptionRegistry;

use crate::tls;

use crate::projection::ProjectedContext;
use crate::well_known::well_known_handler;
use crate::{ApplicationNode, NodeError};

// ---------------------------------------------------------------------------
// Shared state
// ---------------------------------------------------------------------------

/// Registered broadcast context for `.well-known/scp` generation.
///
/// Stored in [`NodeState`] and read on each `.well-known/scp` request.
#[derive(Debug, Clone)]
pub struct BroadcastContext {
    /// Context ID (hex-encoded).
    pub id: String,
    /// Human-readable name (advisory).
    pub name: Option<String>,
}

/// Shared state accessible by axum handlers.
///
/// Contains the node's identity information, registered broadcast
/// contexts, dev API configuration, and blob storage reference.
/// Read on every `.well-known/scp` request to generate the response
/// dynamically (spec section 18.6.4).
///
/// Blob storage uses [`BlobStorageBackend`] (enum dispatch), shared between
/// the relay server and projection handlers via `Arc` (spec section 18.11.5).
pub struct NodeState {
    /// The operator's DID string.
    pub(crate) did: String,
    /// The node's live published state: the DID document it stands behind, the
    /// relay URL it is reachable at, and the signed record it last published.
    ///
    /// The node's slot, NOT a build-time copy — it is shared with the tier
    /// re-evaluation task, so neither the **public, unauthenticated**
    /// `.well-known/scp` discovery document (spec section 18.3) nor the dev-API
    /// identity endpoint can read state the node has moved off. See
    /// [`LiveSlot`](crate::LiveSlot).
    pub(crate) live_state: crate::LiveSlot<crate::NodePublishedState>,
    /// Registered broadcast contexts, keyed by lowercase hex context ID.
    /// Modified via [`ApplicationNode::register_broadcast_context`].
    pub(crate) broadcast_contexts: RwLock<HashMap<String, BroadcastContext>>,
    /// The relay server's bound address for WebSocket bridge connections.
    pub(crate) relay_addr: SocketAddr,
    /// Shared secret for authenticating internal bridge connections.
    ///
    /// Generated at startup and included as an `Authorization: Bearer`
    /// header when the axum handler connects to the internal relay. The
    /// relay validates this token during the WebSocket handshake
    /// (defense-in-depth, #85). Moved from query parameter to header to
    /// prevent leakage via server logs or error messages (#225).
    /// Wrapped in `Zeroizing` so the secret is zeroed on drop.
    pub(crate) bridge_secret: Zeroizing<[u8; 32]>,
    /// Bearer token for the dev API (`scp_local_token_<32 hex chars>`).
    ///
    /// `Some` when `NodeConfig::local_api` was set, `None` otherwise.
    /// See spec section 18.10.2.
    pub(crate) dev_token: Option<String>,
    /// Bind address for the dev API server.
    ///
    /// `Some` when `NodeConfig::local_api` was set, `None` otherwise.
    /// See spec section 18.10.2.
    pub(crate) dev_bind_addr: Option<SocketAddr>,
    /// Registry of broadcast contexts whose messages are projected (decrypted
    /// and served) by this node's HTTP endpoints. Keyed by routing ID.
    ///
    /// See spec section 18.11.5.
    pub(crate) projected_contexts: RwLock<HashMap<[u8; 32], ProjectedContext>>,
    /// Shared blob storage instance, used by both the relay server and
    /// projection handlers to read stored blobs.
    ///
    /// See spec section 18.11.5.
    pub(crate) blob_storage: Arc<BlobStorageBackend>,
    /// Relay operational parameters exposed in `.well-known/scp`
    /// `relay_config` (spec section 18.3.3).
    pub(crate) relay_config: TransportRelayConfig,
    /// The instant the node was started, used to compute uptime for the
    /// dev API health endpoint (spec section 18.10.3).
    pub(crate) start_time: Instant,
    /// Bind address for the public HTTP server used by [`ApplicationNode::serve`].
    ///
    /// Separate from `relay_addr` (the relay's internal listener) to avoid
    /// double-binding the same port (#224). `None` when the caller configured
    /// no address: [`NodeState::public_bind_addr`] then falls back to
    /// `0.0.0.0:8443` for `serve`, and `serve_background*` falls back to
    /// loopback `127.0.0.1:8443` (SCP-320).
    ///
    /// A no-domain node never holds port 0 here: when the caller configured
    /// port 0, `Node::start` binds the public listener first and stores its
    /// bound address, so the port the node advertises is the port it serves.
    pub(crate) http_bind_addr: Option<SocketAddr>,
    /// The public TCP listener `Node::start` bound for a configured
    /// `http_bind_addr` with port 0, or `None`.
    ///
    /// The node advertised this listener's port, so a bind of
    /// [`http_bind_addr`](Self::http_bind_addr), or of port 0 on its IP, takes
    /// it through [`NodeState::take_or_bind_public`] instead of binding a
    /// second, unrelated port. A serve on any other address and
    /// [`ApplicationNode::shutdown`](crate::ApplicationNode::shutdown) close it.
    pub(crate) prebound_public: std::sync::Mutex<Option<tokio::net::TcpListener>>,
    /// The task that keeps the `WebPush` sender's own-address set current as
    /// the relay URLs change and on the refresh timer (ADR-004 **Endpoint
    /// refusal**). `Some` exactly when the relay runs a `WebPush` sender,
    /// which only a domain node does. Each public listener the node binds
    /// later adds its address through [`Self::note_listener_bound`].
    /// [`ApplicationNode::shutdown`](crate::ApplicationNode::shutdown) stops
    /// it, and so does dropping the state.
    pub(crate) own_addresses: Option<scp_transport::relay::push_endpoint::OwnAddressTracker>,
    /// Shared cancellation token for graceful shutdown of both the public
    /// HTTPS listener and the dev API listener. Cancelled by
    /// [`ApplicationNode::shutdown`].
    ///
    /// See SCP-245 action item: "Ensure graceful shutdown of dev API
    /// listener alongside main server."
    pub(crate) shutdown_token: CancellationToken,
    /// CORS allowed origins for public endpoints (`.well-known/scp`,
    /// broadcast projection). `None` means permissive (`*`); `Some(list)`
    /// restricts to exactly those origins.
    ///
    /// See issue #231.
    pub(crate) cors_origins: Option<Vec<String>>,
    /// Per-IP token-bucket rate limiter for broadcast projection endpoints.
    ///
    /// Limits the request rate from each source IP to prevent abuse of the
    /// public, unauthenticated projection endpoints that perform crypto
    /// decryption and blob reads per request. Returns HTTP 429 when exceeded.
    ///
    /// Configurable via `SCP_NODE_PROJECTION_RATE_LIMIT` (default 60 req/s).
    /// See spec section 18.11.6.
    pub(crate) projection_rate_limiter: PublishRateLimiter,
    /// Cache of recently validated UCAN tokens for projection endpoints.
    ///
    /// Amortizes Ed25519 signature verification cost across repeated
    /// requests with the same token. Entries expire after 60 seconds.
    /// Separate from the projected context registry so validation can
    /// proceed without a write lock on the registry.
    ///
    /// Uses `std::sync::RwLock` (not tokio) because the critical sections
    /// are short (`HashMap` lookups/inserts, no async I/O) and the cache
    /// is accessed from synchronous validation functions called within
    /// async handlers.
    ///
    /// See spec section 18.11.6.
    pub(crate) projection_ucan_cache: std::sync::RwLock<crate::projection::ProjectionUcanCache>,
    /// TLS configuration for the public HTTPS listener.
    ///
    /// When `Some`, [`ApplicationNode::serve`] terminates TLS using
    /// [`tokio_rustls::TlsAcceptor`] before passing connections to axum.
    /// When `None` (no-domain mode or explicit opt-out), the listener serves
    /// plain HTTP/WS (spec section 10.12.8).
    ///
    /// Built from [`tls::CertificateData`] during [`Node::start`](crate::Node::start)
    /// via [`tls::build_reloadable_tls_config`] (spec section 18.6.3), so it
    /// is TLS 1.3 with X25519MLKEM768 only (spec section 9.13).
    pub(crate) tls_config: Option<scp_transport::tls::NodeTls>,
    /// The TLS certificate resolver for ACME hot-reload.
    ///
    /// When `Some`, the ACME renewal loop can call [`CertResolver::update`](crate::tls::CertResolver::update)
    /// to hot-swap certificates without restarting the server.
    /// When `None` (no-domain mode), ACME is not active.
    ///
    /// See spec section 18.6.3 (auto-renewal).
    pub(crate) cert_resolver: Option<Arc<crate::tls::CertResolver>>,
    /// Shared connection tracker from the relay server.
    ///
    /// Tracks active connections per IP address across all transports.
    /// Used by the dev API health and relay status endpoints to report
    /// real connection counts (spec section 18.10.3).
    pub(crate) connection_tracker: ConnectionTracker,
    /// Shared subscription registry from the relay server.
    ///
    /// Maps routing IDs to subscriber entries. Used by the dev API
    /// context endpoint to report real subscriber counts (spec section 18.10.3).
    pub(crate) subscription_registry: SubscriptionRegistry,
    /// Shared ACME challenge map (token → key authorization).
    ///
    /// Mounted in [`serve()`](crate::ApplicationNode::serve) at
    /// `GET /.well-known/acme-challenge/{token}` so that ACME renewal
    /// challenges can be served without restarting the server (issue #305).
    /// When `None` (no-domain or self-signed mode), no challenge router is
    /// mounted.
    pub(crate) acme_challenges: Option<Arc<RwLock<HashMap<String, String>>>>,

    /// Hostname-to-routing-id index for virtual host routing.
    ///
    /// Maps lowercase hostnames (no port) to routing IDs so that incoming
    /// requests with a matching `Host` header are internally rewritten to
    /// the corresponding `/scp/broadcast/<routing_id_hex>/site/<path>` route.
    /// Populated by `enable_broadcast_projection_with_site()` and depopulated
    /// by `disable_broadcast_projection()`.
    ///
    /// LOCK ORDERING: Always acquire `projected_contexts` before `hostname_index`.
    /// Read locks on `hostname_index` must be dropped before accessing `projected_contexts`.
    pub(crate) hostname_index: RwLock<HashMap<String, [u8; 32]>>,

    /// Default site routing ID for origin-root serving in `--self-host` mode.
    ///
    /// When `Some`, the virtual-host fallback serves bare-path requests
    /// (`GET /`, `GET /style.css`, `GET /<anything>`) from this routing ID's
    /// projected site whenever the request's `Host` header does not match any
    /// entry in [`hostname_index`](Self::hostname_index). This lets a single
    /// deployed self-host site be reached at the origin root (and via raw IP,
    /// where no `Host` matches), so a browser loading the embedded
    /// `index.html` resolves its root-absolute `/style.css` and `/app.js`
    /// references (§10.12.11). The routing ID is `SHA-256(context_id)` — the
    /// same value the explicit `/scp/broadcast/<rid>/site/...` route uses.
    ///
    /// `None` for the Full surface and for any node that has not designated a
    /// default site, in which case the fallback behaves exactly as before
    /// (404 on an unmatched host). Set once after the self-host deploy via
    /// [`ApplicationNode::set_default_site_routing_id`].
    ///
    /// Uses `std::sync::RwLock` (not tokio): it is written once after deploy
    /// and read in the synchronous tail of the async fallback handler, where
    /// the critical section is a single `Option` copy with no `.await`.
    pub(crate) default_site_routing_id: std::sync::RwLock<Option<[u8; 32]>>,

    /// Shared PUBLISH rate limiter from the relay server.
    ///
    /// Cloned from the WebSocket relay so the QUIC listener enforces the same
    /// per-IP PUBLISH budget across both transports (unified rate limiting,
    /// ADR-037 AC3, spec §10.14.3). Only present when the `quic` feature is
    /// enabled, since it is consumed exclusively by the QUIC listener.
    #[cfg(feature = "quic")]
    pub(crate) publish_rate_limiter: PublishRateLimiter,

    /// Pre-built QUIC server config for the relay-side QUIC listener.
    ///
    /// `Some` only in domain mode with a provisioned TLS certificate: the same
    /// certificate that terminates WSS also authenticates QUIC, so the relay
    /// cert covers both protocols (spec §10.14.3 item 1). `None` in no-domain
    /// mode (plaintext `ws://`, no certificate) — QUIC requires TLS and is not
    /// served there.
    ///
    /// When `Some`, [`ApplicationNode::serve`] starts a [`QuicListener`] bound
    /// to UDP on the same port as the WebSocket TCP listener, sharing this
    /// node's [`SubscriptionRegistry`], [`BlobStorageBackend`], and
    /// [`ConnectionTracker`] (spec §10.14.3 item 2: cross-transport delivery).
    ///
    /// [`QuicListener`]: scp_transport::quic::listener::QuicListener
    #[cfg(feature = "quic")]
    pub(crate) quic_server_config: Option<scp_transport::quic::listener::NodeQuicServerConfig>,

    /// Whether the relay-side QUIC listener actually bound and started.
    ///
    /// Set to `true` by [`ApplicationNode::bind`] only after
    /// [`spawn_quic_listener`] reports a successful UDP bind, and stays `false`
    /// if the bind fails (port held, permission denied) or no
    /// [`quic_server_config`](Self::quic_server_config) is present. This is the
    /// value `.well-known/scp` reads to decide whether to advertise `"quic"`, so
    /// the advertisement reflects the *running* listener — not merely that the
    /// config was built. Closes the advertise-but-don't-serve gap for the
    /// bind-failure case (spec §10.14.3 item 1).
    #[cfg(feature = "quic")]
    pub(crate) quic_listening: std::sync::atomic::AtomicBool,
}

impl NodeState {
    /// The address [`ApplicationNode::serve`] and [`ApplicationNode::bind`]
    /// listen on: the configured `http_bind_addr`, or
    /// [`DEFAULT_HTTP_BIND_ADDR`](crate::DEFAULT_HTTP_BIND_ADDR) (`0.0.0.0:8443`)
    /// when none is configured. The background server does not read this; it
    /// falls back to loopback instead.
    pub(crate) fn public_bind_addr(&self) -> SocketAddr {
        self.http_bind_addr.unwrap_or(crate::DEFAULT_HTTP_BIND_ADDR)
    }

    /// A public TCP listener on `requested` and its bound address.
    ///
    /// When `Node::start` bound a listener for a port-0 `http_bind_addr`
    /// ([`prebound_public`](Self::prebound_public)), the node already
    /// advertised that listener's port, so the listener leaves the slot on
    /// every successful call:
    ///
    /// - A request for the listener's address, or for port 0 on its IP (the
    ///   address the caller configured), takes that listener.
    /// - Any other request binds a new listener and closes the pre-bound one,
    ///   because the node now serves elsewhere and the advertised port would
    ///   otherwise accept connections nothing ever answers.
    ///
    /// A failed bind leaves the pre-bound listener in place, unless the node
    /// has shut down.
    ///
    /// # Errors
    ///
    /// [`NodeError::Serve`] when the bind fails or the bound address cannot be
    /// read.
    ///
    /// A specific `requested` address is noted before the bind (ADR-004
    /// **Endpoint refusal**), so no endpoint check passes for it while the
    /// listener already accepts. A failed bind leaves that address noted,
    /// which is harmless: [`ApplicationNode::bind`] and
    /// [`ApplicationNode::serve`] consume the node and return the error, so
    /// the node never serves, and a failed
    /// [`ApplicationNode::serve_background`] leaves the node running with
    /// the address refused although no listener of the node serves it. The
    /// bound address is noted again after the bind; for a wildcard request
    /// it is a wildcard too, and adds nothing.
    pub(crate) async fn take_or_bind_public(
        &self,
        requested: SocketAddr,
    ) -> Result<(tokio::net::TcpListener, SocketAddr), NodeError> {
        self.note_listener_bound(requested);
        let bound = self.take_or_bind_unnoted(requested).await?;
        self.note_listener_bound(bound.1);
        Ok(bound)
    }

    /// Adds the address of a public listener to the `WebPush` sender's own
    /// addresses (ADR-004 **Endpoint refusal**), so an endpoint at a listener
    /// bound after the start is refused too. Callers note a specific address
    /// before they bind it. A wildcard address adds nothing, and a node whose
    /// relay runs no `WebPush` sender tracks nothing.
    pub(crate) fn note_listener_bound(&self, bound: SocketAddr) {
        if let Some(tracker) = &self.own_addresses {
            tracker.add_bind(bound);
        }
    }

    /// [`Self::take_or_bind_public`] before the bound address is noted.
    async fn take_or_bind_unnoted(
        &self,
        requested: SocketAddr,
    ) -> Result<(tokio::net::TcpListener, SocketAddr), NodeError> {
        let prebound = self
            .prebound_public
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let Some(prebound) = prebound else {
            return bind_public_tcp(requested).await;
        };
        if let Ok(bound) = prebound.local_addr()
            && serves_request(bound, requested)
        {
            return Ok((prebound, bound));
        }
        match bind_public_tcp(requested).await {
            Ok(fresh) => Ok(fresh),
            Err(e) => {
                // The check runs under the slot lock, and `shutdown` cancels
                // the token before it takes that lock, so a listener is never
                // restored after `close_prebound_public` ran.
                let mut slot = self
                    .prebound_public
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if !self.shutdown_token.is_cancelled() {
                    *slot = Some(prebound);
                }
                drop(slot);
                Err(e)
            }
        }
    }

    /// Closes the pre-bound public listener, if one is still unserved.
    ///
    /// Called by [`ApplicationNode::shutdown`](crate::ApplicationNode::shutdown)
    /// after it cancels the shutdown token: a stopped node serves nothing, so its advertised port must refuse
    /// connections rather than queue them in a backlog no task accepts.
    pub(crate) fn close_prebound_public(&self) {
        drop(
            self.prebound_public
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
    }
}

/// Whether a listener bound to `bound` serves a request for `requested`: the
/// same address, or port 0 on the same IP.
fn serves_request(bound: SocketAddr, requested: SocketAddr) -> bool {
    bound == requested || (requested.port() == 0 && requested.ip() == bound.ip())
}

// ---------------------------------------------------------------------------
// CORS layer construction
// ---------------------------------------------------------------------------

/// Constructs a [`CorsLayer`] from the node's CORS configuration.
///
/// - `None` origins: permissive (`Access-Control-Allow-Origin: *`).
/// - `Some(list)`: restricts to exactly the listed origins.
///
/// Applied to public endpoints (`.well-known/scp`, broadcast projection)
/// so browser-based JavaScript / WASM clients can read responses cross-origin
/// (issue #231). Not applied to the WebSocket relay endpoint (WebSocket
/// upgrades have their own origin mechanism) or the dev API (localhost-only).
pub fn build_cors_layer(origins: &Option<Vec<String>>) -> CorsLayer {
    let allow_origin = origins.as_ref().map_or_else(AllowOrigin::any, |list| {
        let parsed: Vec<axum::http::HeaderValue> = list
            .iter()
            .filter_map(|o| {
                o.parse().map_or_else(
                    |_| {
                        tracing::warn!(
                            origin = %o,
                            "ignoring invalid CORS origin; \
                             this may make endpoints more permissive than intended"
                        );
                        None
                    },
                    Some,
                )
            })
            .collect();
        AllowOrigin::list(parsed)
    });
    CorsLayer::new()
        .allow_origin(allow_origin)
        .allow_methods([axum::http::Method::GET, axum::http::Method::OPTIONS])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::IF_NONE_MATCH,
        ])
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Idle timeout for bridge WebSocket connections (5 minutes).
///
/// If no data flows in either direction for this duration, the bridge
/// connection is closed. This prevents stale connections from holding
/// resources indefinitely (#229).
const BRIDGE_IDLE_TIMEOUT: Duration = Duration::from_mins(5);

// ---------------------------------------------------------------------------
// Router constructors
// ---------------------------------------------------------------------------

/// Returns an axum [`Router`] serving `GET /.well-known/scp`.
///
/// The handler dynamically generates the `.well-known/scp` JSON document
/// from the provided [`NodeState`]. See spec section 18.3.
///
/// The router answers every origin with `Access-Control-Allow-Origin: *`,
/// whatever CORS origins the node configures: a browser client reads the
/// document, and the VAPID key in it, from a page of another origin, and the
/// document holds only public data (§18.3.3).
pub fn well_known_router(state: Arc<NodeState>) -> Router {
    Router::new()
        .route("/.well-known/scp", get(well_known_handler))
        .with_state(state)
        .layer(build_cors_layer(&None))
}

/// The node's two public read-only routers, each with its CORS policy:
/// `.well-known/scp` answers every origin (§18.3.3), and the broadcast
/// projection answers the node's configured CORS origins.
pub(crate) fn public_read_routers(state: &Arc<NodeState>) -> (Router, Router) {
    let well_known = well_known_router(Arc::clone(state));
    let projection = crate::projection::broadcast_projection_router(Arc::clone(state))
        .layer(build_cors_layer(&state.cors_origins));
    (well_known, projection)
}

/// Returns an axum [`Router`] handling WebSocket upgrade at `/scp/v1`.
///
/// Incoming WebSocket connections are bridged to the node's internal
/// relay server. The axum handler upgrades the HTTP connection to
/// WebSocket, then connects to the relay on localhost and forwards
/// frames bidirectionally.
///
/// An `Arc<Semaphore>` caps concurrent bridge connections to
/// `max_total_connections` from the relay config. The permit is acquired
/// before the HTTP 101 upgrade and held inside the `on_upgrade` closure
/// for the entire WebSocket connection lifetime — ensuring the semaphore
/// accurately tracks active connections, not just in-flight upgrade
/// requests (#229).
pub fn relay_router(state: Arc<NodeState>) -> Router {
    let bridge_semaphore = Arc::new(Semaphore::new(state.relay_config.max_total_connections));
    Router::new()
        .route("/scp/v1", get(ws_upgrade_handler))
        .with_state((state, bridge_semaphore))
}

/// Axum handler for WebSocket upgrade at `/scp/v1`.
///
/// Acquires a semaphore permit before upgrading; the permit is moved into
/// the `on_upgrade` closure so it is held for the entire WebSocket
/// connection lifetime. If the HTTP 101 upgrade never completes, axum
/// drops the response — which drops the closure and releases the permit.
/// Returns 503 Service Unavailable when the bridge is at capacity.
async fn ws_upgrade_handler(
    ws: WebSocketUpgrade,
    State((state, sem)): State<(Arc<NodeState>, Arc<Semaphore>)>,
) -> impl IntoResponse {
    let Ok(permit) = sem.try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let relay_addr = state.relay_addr;
    // Clone the Zeroizing wrapper so the bridge task's copy is also zeroed
    // on drop. Avoids leaving bare secret bytes on the stack/heap.
    let bridge_secret = state.bridge_secret.clone();
    // Move the permit into the closure — it is released when the closure
    // is dropped, either after the bridge ends or if the upgrade fails.
    ws.on_upgrade(move |socket| async move {
        let _permit = permit; // bind to ensure drop at end of scope
        relay_bridge(socket, relay_addr, bridge_secret).await;
    })
    .into_response()
}

/// Bridges an axum WebSocket to the internal relay server.
///
/// Connects to the relay at `relay_addr` with the bridge secret included
/// as an `Authorization: Bearer <hex>` header, then forwards frames in
/// both directions until either side closes or the connection is idle for
/// [`BRIDGE_IDLE_TIMEOUT`]. Sends explicit WebSocket close frames on
/// both sides when the bridge terminates.
///
/// The secret is transmitted via HTTP header rather than query parameter
/// to prevent leakage through server logs, error messages, or debug
/// output (#225).
///
/// The idle timeout resets only on data frames (Text/Binary), not on
/// Ping/Pong control frames. This prevents an attacker from keeping
/// connections alive indefinitely by sending pings without real data
/// (#229).
async fn relay_bridge(
    axum_ws: WebSocket,
    relay_addr: SocketAddr,
    bridge_secret: Zeroizing<[u8; 32]>,
) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let token_hex = scp_transport::native::server::hex_encode_32(&bridge_secret);
    let url = format!("ws://{relay_addr}/");
    let mut request = match url.into_client_request() {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(
                addr = %relay_addr,
                error = %e,
                "failed to build WebSocket request for internal relay bridge"
            );
            return;
        }
    };
    // Safety: the token is a 64-char lowercase hex string — always valid
    // as an HTTP header value. `parse()` only fails on non-visible ASCII
    // or control characters, which hex digits never contain.
    let Ok(header_value) = format!("Bearer {token_hex}").parse() else {
        tracing::error!("bridge token produced invalid HTTP header value");
        return;
    };
    request.headers_mut().insert("Authorization", header_value);
    let relay_conn = tokio_tungstenite::connect_async_with_config(request, None, true).await;

    let Ok((relay_ws, _)) = relay_conn else {
        tracing::error!(
            addr = %relay_addr,
            "failed to connect to internal relay for WebSocket bridge"
        );
        return;
    };

    let (mut relay_sink, mut relay_source) = relay_ws.split();
    let (mut axum_sink, mut axum_source) = axum_ws.split();

    // Idle timeout: resets only on data frames (Text/Binary), not control frames.
    let idle_timeout = tokio::time::sleep(BRIDGE_IDLE_TIMEOUT);
    tokio::pin!(idle_timeout);

    loop {
        tokio::select! {
            msg = StreamExt::next(&mut axum_source) => {
                match msg {
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(msg)) => {
                        let relay_msg = match msg {
                            Message::Text(t) => {
                                idle_timeout.as_mut().reset(tokio::time::Instant::now() + BRIDGE_IDLE_TIMEOUT);
                                tokio_tungstenite::tungstenite::Message::Text(t.to_string())
                            }
                            Message::Binary(b) => {
                                idle_timeout.as_mut().reset(tokio::time::Instant::now() + BRIDGE_IDLE_TIMEOUT);
                                tokio_tungstenite::tungstenite::Message::Binary(b.to_vec())
                            }
                            Message::Ping(p) => tokio_tungstenite::tungstenite::Message::Ping(p.to_vec()),
                            Message::Pong(p) => tokio_tungstenite::tungstenite::Message::Pong(p.to_vec()),
                            Message::Close(_) => break,
                        };
                        if let Err(e) = SinkExt::send(&mut relay_sink, relay_msg).await {
                            tracing::debug!(
                                direction = "client->relay",
                                error = %e,
                                "bridge forwarding failed"
                            );
                            break;
                        }
                    }
                }
            }
            msg = StreamExt::next(&mut relay_source) => {
                match msg {
                    Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_)) | Err(_)) | None => break,
                    Some(Ok(msg)) => {
                        let axum_msg = match msg {
                            tokio_tungstenite::tungstenite::Message::Text(t) => {
                                idle_timeout.as_mut().reset(tokio::time::Instant::now() + BRIDGE_IDLE_TIMEOUT);
                                Message::Text(t.into())
                            }
                            tokio_tungstenite::tungstenite::Message::Binary(b) => {
                                idle_timeout.as_mut().reset(tokio::time::Instant::now() + BRIDGE_IDLE_TIMEOUT);
                                Message::Binary(b.into())
                            }
                            tokio_tungstenite::tungstenite::Message::Ping(p) => Message::Ping(p.into()),
                            tokio_tungstenite::tungstenite::Message::Pong(p) => Message::Pong(p.into()),
                            tokio_tungstenite::tungstenite::Message::Close(_) => break,
                            tokio_tungstenite::tungstenite::Message::Frame(_) => continue,
                        };
                        if let Err(e) = SinkExt::send(&mut axum_sink, axum_msg).await {
                            tracing::debug!(
                                direction = "relay->client",
                                error = %e,
                                "bridge forwarding failed"
                            );
                            break;
                        }
                    }
                }
            }
            () = &mut idle_timeout => {
                tracing::debug!("bridge connection idle timeout reached");
                break;
            }
        }
    }

    // Send explicit close frames (best-effort, ignore errors on close).
    // SplitSink::drop() does NOT send close frames in tokio-tungstenite 0.24.
    let _ = SinkExt::close(&mut relay_sink).await;
    let _ = SinkExt::close(&mut axum_sink).await;
}

// ---------------------------------------------------------------------------
// ApplicationNode HTTP methods
// ---------------------------------------------------------------------------

impl<S: Storage + Send + Sync + 'static> ApplicationNode<S> {
    /// Returns an axum [`Router`] serving `GET /.well-known/scp`.
    ///
    /// The response is dynamically generated from the node's current state:
    /// DID, relay URL, and registered broadcast contexts. Content-Type is
    /// `application/json` (provided by axum's `Json` extractor).
    ///
    /// See spec section 18.3.
    #[must_use = "returns the well-known router, which must be mounted into an axum application"]
    pub fn well_known_router(&self) -> Router {
        well_known_router(Arc::clone(&self.state))
    }

    /// Returns an axum [`Router`] handling WebSocket upgrade at `/scp/v1`.
    ///
    /// Incoming connections are bridged to the node's internal relay server.
    ///
    /// See spec section 18.6.2.
    #[must_use = "returns the relay router, which must be mounted into an axum application"]
    pub fn relay_router(&self) -> Router {
        relay_router(Arc::clone(&self.state))
    }

    /// Returns an axum [`Router`] serving broadcast projection endpoints.
    ///
    /// Includes:
    /// - `GET /scp/broadcast/<routing_id>/feed` -- recent messages feed
    /// - `GET /scp/broadcast/<routing_id>/messages/<blob_id>` -- single message
    ///
    /// These are **public endpoints** with no authentication middleware --
    /// broadcast content is intended for broad distribution (spec section
    /// 18.11.6).
    ///
    /// Served on the public HTTPS port alongside `.well-known/scp` and
    /// `/scp/v1`.
    ///
    /// See spec section 18.11.8.
    #[must_use = "returns the projection router, which must be mounted into an axum application"]
    pub fn broadcast_projection_router(&self) -> Router {
        crate::projection::broadcast_projection_router(Arc::clone(&self.state))
    }

    /// Returns the dev API router if the dev API is enabled.
    ///
    /// Returns `Some(Router)` when `NodeConfig::local_api` was set (i.e., a
    /// dev token was generated), `None` otherwise. The
    /// returned router includes all `/scp/dev/v1/*` routes with bearer token
    /// middleware applied.
    ///
    /// See spec section 18.10.5.
    #[must_use = "returns the dev API router, which must be served on a separate listener"]
    pub fn dev_router(&self) -> Option<Router> {
        let token = self.state.dev_token.clone()?;
        Some(crate::dev_api::dev_router(Arc::clone(&self.state), token))
    }

    /// Takes ownership of the node and starts serving HTTP traffic.
    ///
    /// Binds HTTPS (or plain HTTP when TLS is not configured) on the
    /// configured address, merging:
    ///
    /// 1. Application-provided routes (`app_router`)
    /// 2. `.well-known/scp` route
    /// 3. `/scp/v1` WebSocket upgrade route
    /// 4. `/scp/broadcast/*` broadcast projection routes
    ///
    /// SCP routes take precedence for `/.well-known/scp`, `/scp/v1`, and
    /// `/scp/broadcast/*`. All other paths route to `app_router`.
    ///
    /// ## TLS termination
    ///
    /// When a TLS configuration was provisioned during
    /// `Node::start` (domain mode with successful ACME or
    /// injected TLS provider), `serve()` terminates TLS using
    /// [`tokio_rustls::TlsAcceptor`] and serves HTTPS/WSS. When no TLS
    /// configuration is present (no-domain mode, or TLS provisioning opted
    /// out), `serve()` falls back to plain HTTP/WS. See spec section 18.6.3.
    ///
    /// ## Dev API
    ///
    /// When the dev API is configured (via `NodeConfig::local_api`),
    /// a separate tokio task is spawned to serve the dev API on the configured
    /// address. The dev API listener runs concurrently with the public
    /// listener. When the dev API is not configured, `serve()` behaves exactly
    /// as before -- no additional listener is spawned. The dev API always
    /// uses plain HTTP (it is bound to loopback only).
    ///
    /// ## HTTP/3
    ///
    /// When the `http3` feature is enabled and an `Http3Config` is provided
    /// via `NodeConfig::http3`, an HTTP/3 listener is started
    /// on a separate QUIC endpoint. All HTTP/1.1 and HTTP/2 responses include
    /// an `Alt-Svc` header advertising the HTTP/3 endpoint (spec section
    /// 10.15.1).
    ///
    /// ## Graceful shutdown
    ///
    /// The `shutdown` future is awaited as a graceful shutdown signal: when
    /// it completes, the server stops accepting new connections, drains
    /// in-flight requests, cancels the internal shutdown token (stopping
    /// the dev API listener if running), and shuts down the relay server.
    /// The node is consumed -- callers do not need to call
    /// [`ApplicationNode::shutdown`] separately.
    ///
    /// If the dev API task exits early (e.g., bind failure), the shutdown
    /// token is cancelled and the error is propagated. Likewise, if the
    /// main server exits first, the dev API task is cancelled via the
    /// shutdown token and aborted.
    ///
    /// See spec sections 18.6.3, 18.10.5, and 18.11.8.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Serve`] if either server cannot bind or
    /// encounters a fatal I/O error.
    pub async fn serve(
        self,
        app_router: Router,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), NodeError> {
        self.serve_with_surface(app_router, crate::PublicSurface::Full, shutdown)
            .await
    }

    /// Like [`serve`](Self::serve) but restricts the public HTTP surface to
    /// the requested [`PublicSurface`](crate::PublicSurface).
    ///
    /// [`PublicSurface::Full`](crate::PublicSurface::Full) is identical to
    /// [`serve`](Self::serve). [`PublicSurface::SelfHost`](crate::PublicSurface::SelfHost)
    /// exposes ONLY the read-only website projection surface on the public
    /// bind — the relay upgrade (`/scp/v1`) is not mounted, so anonymous
    /// internet clients cannot reach the node's loopback relay or bridge
    /// through the public listener (§10.12.8).
    ///
    /// TLS termination, the dev API listener, and the HTTP/3 listener behave
    /// exactly as in [`serve`](Self::serve); the only difference is which SCP
    /// routes are merged onto the public listener.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Serve`] if either server cannot bind or
    /// encounters a fatal I/O error.
    pub async fn serve_with_surface(
        self,
        app_router: Router,
        surface: crate::PublicSurface,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), NodeError> {
        self.bind()
            .await?
            .serve_with_surface(app_router, surface, shutdown)
            .await
    }

    /// Binds the node's public listeners and returns the bound node, without
    /// serving yet.
    ///
    /// Binds the public TCP listener on `NodeConfig::http_bind_addr` and, with
    /// the `quic` feature and a provisioned TLS certificate, the relay QUIC
    /// listener on the same port over UDP (spec §10.14.3 item 1). The returned
    /// [`BoundApplicationNode`] reports the addresses the operating system
    /// assigned, so a caller that requests port 0 learns the real port without
    /// binding it a second time. [`serve`](Self::serve) is `bind` followed by
    /// [`BoundApplicationNode::serve`].
    ///
    /// ## Port 0
    ///
    /// When `http_bind_addr` requests port 0 and the QUIC listener cannot bind
    /// UDP on the TCP port the OS assigned (another socket holds that UDP
    /// port), `bind` releases the TCP port and draws a fresh one, a bounded
    /// number of times, so both transports share one port. A fixed port is
    /// never re-drawn: if its UDP bind fails, the node serves WebSocket only,
    /// `.well-known/scp` does not advertise `"quic"`, and
    /// [`BoundApplicationNode::quic_addr`] returns `None` (spec §10.14.3: QUIC
    /// is RECOMMENDED, WebSocket is the mandatory baseline).
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Serve`] if the public TCP listener cannot bind or
    /// its bound address cannot be read.
    pub async fn bind(self) -> Result<BoundApplicationNode<S>, NodeError> {
        let (listener, http_addr, quic_addr) = bind_public_listeners(&self.state).await?;
        let unserved = CancelOnDrop(Some(self.state.shutdown_token.clone()));
        Ok(BoundApplicationNode {
            node: self,
            listener,
            http_addr,
            quic_addr,
            unserved,
        })
    }
}

/// An [`ApplicationNode`] whose public listeners are bound but not yet served.
///
/// Returned by [`ApplicationNode::bind`]. It reports the bound TCP address and
/// the bound QUIC address, then serves on the listeners it already holds, so
/// no window exists between learning the port and binding it.
///
/// Dropping it without serving cancels the node's shutdown token, which stops
/// the QUIC listener that [`ApplicationNode::bind`] started.
pub struct BoundApplicationNode<S: Storage> {
    node: ApplicationNode<S>,
    listener: tokio::net::TcpListener,
    http_addr: SocketAddr,
    quic_addr: Option<SocketAddr>,
    unserved: CancelOnDrop,
}

/// Cancels a token when dropped, unless disarmed first.
struct CancelOnDrop(Option<CancellationToken>);

impl CancelOnDrop {
    /// Disarms the guard so dropping it cancels nothing.
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            token.cancel();
        }
    }
}

impl<S: Storage + Send + Sync + 'static> BoundApplicationNode<S> {
    /// The address the public TCP listener (HTTPS/WSS, or plain HTTP/WS in
    /// no-domain mode) is bound to.
    #[must_use]
    pub const fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    /// The address the relay QUIC listener is bound to, or `None` when the node
    /// runs no QUIC listener: the build lacks the `quic` feature, the node has
    /// no TLS certificate (no-domain mode), or the UDP bind failed.
    #[must_use]
    pub const fn quic_addr(&self) -> Option<SocketAddr> {
        self.quic_addr
    }

    /// Serves on the bound listeners until `shutdown` resolves.
    ///
    /// Behaves exactly as [`ApplicationNode::serve`] after its bind step.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Serve`] if the dev API cannot bind or either server
    /// encounters a fatal I/O error.
    pub async fn serve(
        self,
        app_router: Router,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), NodeError> {
        self.serve_with_surface(app_router, crate::PublicSurface::Full, shutdown)
            .await
    }

    /// Serves the requested [`PublicSurface`](crate::PublicSurface) on the
    /// bound listeners until `shutdown` resolves.
    ///
    /// Behaves exactly as [`ApplicationNode::serve_with_surface`] after its
    /// bind step.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Serve`] if the dev API cannot bind or either server
    /// encounters a fatal I/O error.
    pub async fn serve_with_surface(
        self,
        app_router: Router,
        surface: crate::PublicSurface,
        shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), NodeError> {
        let Self {
            node,
            listener,
            http_addr: local_addr,
            quic_addr: _,
            unserved,
        } = self;
        // From here the serve path owns shutdown and cancels the token itself.
        unserved.disarm();

        spawn_projection_rate_limit_cleanup(
            node.state.projection_rate_limiter.clone(),
            node.state.shutdown_token.clone(),
        );

        // Build the merged router for the requested public surface.
        let merged = node.build_scp_router_with_surface(app_router, surface);

        let dev_router = node
            .state
            .dev_token
            .clone()
            .map(|t| crate::dev_api::dev_router(Arc::clone(&node.state), t));
        let dev_bind_addr = node.state.dev_bind_addr;
        let tls_config = node.state.tls_config.clone();
        #[cfg(feature = "http3")]
        let http3_config = node.http3_config;

        let relay = node.relay;
        let state = node.state;

        let dev_api_handle = spawn_dev_api(dev_router, dev_bind_addr, state.shutdown_token.clone());

        // Spawn HTTP/3 listener when configured (spec section 10.15.1).
        #[cfg(feature = "http3")]
        if let Some(http3_config) = http3_config {
            spawn_http3_listener(http3_config, &state);
        }

        let shutdown_token = state.shutdown_token.clone();
        let token = shutdown_token.clone();
        tokio::spawn(async move {
            shutdown.await;
            token.cancel();
        });

        let main_server = build_main_server(
            listener,
            merged,
            tls_config,
            shutdown_token.clone(),
            local_addr,
        );

        // If a dev API task is running, select! on both: if either exits
        // early we propagate the result. This ensures a dev API bind
        // failure doesn't go unnoticed while the main server keeps running.
        let result = match dev_api_handle {
            Some(handle) => {
                tokio::pin!(handle);
                tokio::select! {
                    result = main_server => {
                        // Main server exited — cancel shutdown token so the
                        // dev API task also drains, then abort its handle.
                        state.shutdown_token.cancel();
                        handle.abort();
                        result
                    }
                    result = &mut handle => {
                        // Dev API exited early — cancel shutdown token so the
                        // main server also drains.
                        state.shutdown_token.cancel();
                        // JoinError (task panic/cancel) or NodeError from inner.
                        match result {
                            Ok(inner) => inner,
                            Err(join_err) => {
                                Err(NodeError::Serve(
                                    format!("dev API task failed: {join_err}")
                                ))
                            }
                        }
                    }
                }
            }
            None => main_server.await,
        };

        // Graceful shutdown: cancel the shutdown token (idempotent if
        // already cancelled above) and stop the relay server. This ensures
        // callers don't need to call shutdown() separately.
        state.shutdown_token.cancel();
        relay.shutdown_handle.shutdown();
        tracing::info!("application node shut down");

        result
    }
}

/// How many OS-assigned ports [`ApplicationNode::bind`] draws, at most, when
/// the QUIC listener cannot bind UDP on the TCP port the OS assigned.
///
/// A draw fails only when another socket already holds the UDP port that
/// carries the same number as a free TCP port, so exhausting eight draws points
/// at something other than chance.
#[cfg(feature = "quic")]
const PORT_ZERO_PAIR_ATTEMPTS: u32 = 8;

/// Binds the public TCP listener and, when configured, the QUIC listener on
/// the same port. Returns the TCP listener, its bound address, and the QUIC
/// listener's bound address (`None` when no QUIC listener runs).
///
/// Sets `NodeState::quic_listening` so `.well-known/scp` advertises `"quic"`
/// only while the QUIC listener runs (spec §10.14.3 item 3).
async fn bind_public_listeners(
    state: &Arc<NodeState>,
) -> Result<(tokio::net::TcpListener, SocketAddr, Option<SocketAddr>), NodeError> {
    let requested = state.public_bind_addr();
    #[cfg(feature = "quic")]
    {
        let mut draws: u32 = 1;
        loop {
            let (listener, local_addr) = state.take_or_bind_public(requested).await?;
            // The QUIC listener binds after the TCP listener so that, when
            // `http_bind_addr` requests port 0, QUIC binds the port the OS
            // assigned to TCP rather than a second, unrelated port. It shares
            // subscription and blob state with the WebSocket relay (spec
            // §10.14.3 item 2).
            let quic_addr = match spawn_quic_listener(state, local_addr.port()) {
                Ok(quic_addr) => quic_addr,
                Err(e) if requested.port() == 0 && draws < PORT_ZERO_PAIR_ATTEMPTS => {
                    tracing::debug!(
                        port = local_addr.port(), draws, error = %e,
                        "UDP port taken for the OS-assigned TCP port; drawing a fresh port"
                    );
                    draws += 1;
                    continue;
                }
                Err(e) => {
                    tracing::error!(
                        error = %e,
                        "failed to start relay QUIC listener — serving WebSocket only"
                    );
                    None
                }
            };
            // The QUIC bind is synchronous, so the flag is settled before any
            // `.well-known/scp` request can be served.
            state
                .quic_listening
                .store(quic_addr.is_some(), std::sync::atomic::Ordering::Release);
            return Ok((listener, local_addr, quic_addr));
        }
    }
    #[cfg(not(feature = "quic"))]
    {
        let (listener, local_addr) = state.take_or_bind_public(requested).await?;
        Ok((listener, local_addr, None))
    }
}

/// Binds the public TCP listener on `requested` and reads its bound address.
pub(crate) async fn bind_public_tcp(
    requested: SocketAddr,
) -> Result<(tokio::net::TcpListener, SocketAddr), NodeError> {
    let listener = tokio::net::TcpListener::bind(requested)
        .await
        .map_err(|e| {
            NodeError::Serve(format!(
                "failed to bind public listener on {requested}: {e}"
            ))
        })?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| NodeError::Serve(format!("failed to read public listener address: {e}")))?;
    Ok((listener, local_addr))
}

// ---------------------------------------------------------------------------
// Dev API spawning (extracted for clippy::too_many_lines)
// ---------------------------------------------------------------------------

/// Builds the merged axum router for `serve()`, combining SCP protocol
/// routes (well-known, relay, projection, ACME challenges) with the
/// application router. Extracted from `serve()` for clippy line limits.
///
/// Virtual host routing is implemented via a fallback handler that checks
/// incoming `Host` headers against registered site hostnames and internally
/// dispatches to the projection site handler. This runs *before* the default
/// 404, catching requests that did not match any explicit route.
///
/// **Note:** In axum 0.8, `Router::layer()` runs *after* routing and cannot
/// rewrite request URIs. Virtual host routing therefore uses `Router::fallback`
/// instead of middleware.
pub(crate) fn build_merged_router(
    app_router: Router,
    well_known: Router,
    relay_rt: Router,
    projection: Router,
    state: &Arc<NodeState>,
) -> Router {
    let merged = app_router
        .merge(well_known)
        .merge(relay_rt)
        .merge(projection);

    finalize_router(merged, state)
}

/// Builds the restricted public router for `--self-host` mode.
///
/// Mounts ONLY the read-only website surface: the caller's `app_router`,
/// `.well-known/scp`, the broadcast projection endpoints (`/scp/broadcast/*`,
/// including `/feed`, `/messages`, and `/site/*`), any configured ACME
/// challenge routes, and the virtual-host fallback. It deliberately does NOT
/// merge the relay upgrade router (`/scp/v1`).
///
/// This is the security seam for §10.12.8: in self-host mode the node's own
/// loopback relay is reached in-process over `127.0.0.1` (the relay's listener
/// stays loopback), so the relay upgrade/bridge must never be exposed on the
/// public bind. An external client hitting `/scp/v1` on the self-host public
/// listener therefore falls through to the virtual-host fallback and receives
/// 404 (no registered hostname matches that path),
/// while the website projection routes serve normally.
///
/// **Caller note:** whatever `app_router` is passed IS exposed on the public
/// self-host bind. The self-host serve path
/// (`ApplicationNode::serve_self_host_on_listener`)
/// passes an EMPTY app router (`axum::Router::new()`), so the self-host surface
/// exposes NO app routes — in particular it does NOT expose `/metrics`. This is
/// deliberate: the self-host bind is a public, unauthenticated surface, and
/// unauthenticated Prometheus metrics there would leak operational detail. Do
/// not merge any sensitive, mutating, or operational routes into `app_router`
/// for the self-host surface.
pub(crate) fn build_self_host_router(
    app_router: Router,
    well_known: Router,
    projection: Router,
    state: &Arc<NodeState>,
) -> Router {
    let merged = app_router.merge(well_known).merge(projection);

    finalize_router(merged, state)
}

/// Mounts the ACME challenge router (when configured) and installs the
/// virtual-host fallback. Shared by [`build_merged_router`] and
/// [`build_self_host_router`] so both surfaces use the identical,
/// path-traversal-safe fallback.
fn finalize_router(merged: Router, state: &Arc<NodeState>) -> Router {
    // Mount ACME challenge router for renewal challenges (issue #305).
    // Serves `GET /.well-known/acme-challenge/{token}` so the ACME CA can
    // validate domain ownership during certificate renewal.
    let merged = if let Some(challenges) = &state.acme_challenges {
        merged.merge(tls::acme_challenge_router(Arc::clone(challenges)))
    } else {
        merged
    };

    // Virtual host fallback: when no explicit route matches, check if the
    // Host header maps to a registered site hostname. If so, internally
    // rewrite the URI and dispatch to the projection site handler.
    let vhost_state = Arc::clone(state);
    merged.fallback(move |req: axum::extract::Request| {
        virtual_host_fallback(req, Arc::clone(&vhost_state))
    })
}

/// Virtual host routing fallback.
///
/// Called for requests that did not match any explicit route. Reads the
/// `Host` header, strips the port, lowercases it, and looks it up in
/// [`NodeState::hostname_index`]. If a match is found, dispatches directly
/// to [`site_handler`](crate::projection::site_handler) with the resolved
/// routing ID and original request path.
///
/// If no match is found, returns 404.
///
/// **Security:** This is an internal dispatch only — no HTTP redirect is
/// issued. The dispatched path passes through `ContentPath` validation in
/// `site_handler`, which prevents path traversal.
///
/// CORS headers are intentionally not applied — virtual host sites are served
/// same-origin. Cross-origin access should use the explicit `/scp/broadcast/`
/// routes which include CORS.
async fn virtual_host_fallback(
    req: axum::extract::Request,
    state: Arc<NodeState>,
) -> axum::response::Response {
    // site_handler only serves GET content; reject other methods early
    // (before rate limiter check, to avoid wasting tokens).
    if req.method() != axum::http::Method::GET && req.method() != axum::http::Method::HEAD {
        return StatusCode::NOT_FOUND.into_response();
    }

    // Enforce the same per-IP rate limit that protects the explicit
    // `/scp/broadcast/` projection routes. Without this, virtual-host
    // requests would bypass `projection_rate_limit_middleware`.
    let remote_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map_or(
            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            |ci| ci.0.ip(),
        );
    if !state.projection_rate_limiter.check(remote_ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
    }

    // Extract the Host header value. A missing/invalid Host header is not
    // fatal: it simply means no hostname can match, so we fall straight through
    // to the default-site lookup below (which serves the single self-host site
    // at the origin root, including raw-IP access where no Host matches).
    let host_value = req
        .headers()
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok());

    // Resolve the routing ID: first by Host header against the hostname index;
    // if that misses (or there is no usable Host), fall back to the default
    // site routing ID when one is configured (§10.12.11 origin-root serving).
    let routing_id = match host_value {
        Some(host_raw) => {
            // Strip port and lowercase.
            // IPv6 bracket notation (e.g., "[::1]:8080") requires finding the
            // closing bracket first; plain hostnames/IPv4 just split on ':'.
            let hostname = if host_raw.starts_with('[') {
                // IPv6 bracket notation: find closing bracket
                host_raw.find(']').map_or(host_raw, |i| &host_raw[..=i])
            } else {
                // IPv4 or plain hostname: strip optional ":port"
                host_raw.split(':').next().unwrap_or(host_raw)
            }
            .to_ascii_lowercase();

            let index = state.hostname_index.read().await;
            index.get(&hostname).copied()
        }
        None => None,
    };

    // Default-site fallback: when no hostname matched, serve the single
    // designated self-host site (set after deploy). This is what makes
    // `GET /`, `GET /style.css`, and raw-IP access resolve to the deployed
    // context at the origin root. `site_handler` maps an empty/`/` path to the
    // site's `index_path` and runs full `ContentPath` traversal protection,
    // decryption, ETag, and CSP — identical to the explicit site route.
    let routing_id = routing_id.or_else(|| {
        // Recover from a poisoned lock rather than swallowing it to `None`: the
        // stored value is a plain `Option<[u8; 32]>` with no invariant a panic
        // could corrupt, and silently disabling origin-root serving on poison
        // would 404 the whole site. Mirrors the setter's poison recovery.
        let guard = state
            .default_site_routing_id
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard
    });

    let Some(routing_id) = routing_id else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let routing_id_hex = crate::projection::hex_encode(&routing_id);

    // Extract the original path and strip leading '/'.
    let original_path = req.uri().path();
    let site_path = original_path
        .strip_prefix('/')
        .unwrap_or(original_path)
        .to_owned();

    // Dispatch directly to site_handler with the resolved routing ID and path.
    crate::projection::site_handler(
        State(state),
        Path((routing_id_hex, site_path)),
        req.headers().clone(),
    )
    .await
    .into_response()
}

/// Spawns the dev API listener if configured.
///
/// Returns a `JoinHandle` so the caller can detect early exit (e.g., bind
/// failure) and propagate the error. Dev API always uses plain HTTP
/// (loopback-only, spec section 18.10.5).
fn spawn_dev_api(
    dev_router: Option<Router>,
    dev_bind_addr: Option<SocketAddr>,
    shutdown_token: CancellationToken,
) -> Option<tokio::task::JoinHandle<Result<(), NodeError>>> {
    let (Some(dev_router), Some(dev_addr)) = (dev_router, dev_bind_addr) else {
        return None;
    };
    Some(tokio::spawn(async move {
        let dev_listener = tokio::net::TcpListener::bind(dev_addr).await.map_err(|e| {
            NodeError::Serve(format!("failed to bind dev API server on {dev_addr}: {e}"))
        })?;
        let local_addr = dev_listener.local_addr().unwrap_or(dev_addr);
        tracing::info!(addr = %local_addr, "dev API server started");

        axum::serve(dev_listener, dev_router)
            .with_graceful_shutdown(shutdown_token.cancelled_owned())
            .await
            .map_err(|e| NodeError::Serve(format!("dev API server error: {e}")))
    }))
}

// ---------------------------------------------------------------------------
// Main server construction (extracted for clippy::too_many_lines)
// ---------------------------------------------------------------------------

/// Turns Nagle's algorithm off on an accepted connection. The node sends
/// several small WebSocket frames in a row, and with the algorithm on every one
/// after the first waits for the client's delayed acknowledgement, about 40 ms
/// on Linux.
pub(crate) fn disable_nagle(stream: &mut tokio::net::TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        tracing::debug!(%error, "TCP_NODELAY not set; this connection's frames may be delayed");
    }
}

/// Builds the main server future, branching on TLS configuration.
///
/// Returns a boxed future that resolves when the server shuts down.
/// Extracted from `serve()` for clippy line limits.
fn build_main_server(
    listener: tokio::net::TcpListener,
    merged: Router,
    tls_config: Option<scp_transport::tls::NodeTls>,
    shutdown_token: CancellationToken,
    local_addr: SocketAddr,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), NodeError>> + Send>> {
    if let Some(tls_cfg) = tls_config {
        tracing::info!(
            addr = %local_addr, scheme = "HTTPS",
            "application node server started (TLS active)"
        );
        Box::pin(tls::serve_tls(listener, tls_cfg, merged, shutdown_token))
    } else {
        tracing::info!(
            addr = %local_addr, scheme = "HTTP",
            "application node server started (plain HTTP, broadcast projection endpoints active)"
        );
        Box::pin(async move {
            axum::serve(
                listener.tap_io(disable_nagle),
                merged.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_token.cancelled_owned())
            .await
            .map_err(|e| NodeError::Serve(e.to_string()))
        })
    }
}

// ---------------------------------------------------------------------------
// Projection rate limiter cleanup (extracted for clippy::too_many_lines)
// ---------------------------------------------------------------------------

/// Spawns the background cleanup loop for the projection rate limiter.
///
/// Evicts stale per-IP token buckets every 60 seconds (buckets idle for more
/// than 300 seconds). Runs until `shutdown_token` is cancelled.
pub(crate) fn spawn_projection_rate_limit_cleanup(
    limiter: PublishRateLimiter,
    shutdown_token: CancellationToken,
) {
    tokio::spawn(async move {
        limiter
            .cleanup_loop(
                Duration::from_mins(1),
                Duration::from_mins(5),
                shutdown_token,
            )
            .await;
    });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::time::Instant;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tokio::sync::RwLock;
    use tower::ServiceExt;

    use scp_transport::native::storage::BlobStorageBackend;

    use super::*;

    /// Creates a minimal `NodeState` for CORS tests.
    fn test_state(cors_origins: Option<Vec<String>>) -> Arc<NodeState> {
        test_state_with_push(
            cors_origins,
            scp_transport::relay::push_gate::PushRole::Disabled,
        )
    }

    /// [`test_state`] whose relay runs `push`.
    fn test_state_with_push(
        cors_origins: Option<Vec<String>>,
        push: scp_transport::relay::push_gate::PushRole,
    ) -> Arc<NodeState> {
        Arc::new(NodeState {
            did: "did:dht:cors_test".to_owned(),
            live_state: crate::LiveSlot::new(crate::NodePublishedState {
                relay: crate::published_state::test_relay("wss://localhost/scp/v1"),
                record: None,
                document: scp_did::DidDocument {
                    context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
                    id: "did:dht:cors_test".to_owned(),
                    verification_method: vec![],
                    authentication: vec![],
                    assertion_method: vec![],
                    also_known_as: vec![],
                    service: vec![],
                },
            }),
            broadcast_contexts: RwLock::new(HashMap::new()),
            relay_addr: "127.0.0.1:9000".parse::<SocketAddr>().unwrap(),
            bridge_secret: Zeroizing::new([0u8; 32]),
            dev_token: None,
            dev_bind_addr: None,
            projected_contexts: RwLock::new(HashMap::new()),
            blob_storage: Arc::new(BlobStorageBackend::in_memory()),
            relay_config: scp_transport::native::server::RelayConfig {
                push,
                ..scp_transport::native::server::RelayConfig::defaults(
                    scp_transport::relay::push_gate::LiveRelayUrl::new(
                        scp_transport::relay::push_gate::PushReservation::new(
                            "ws://127.0.0.1:9000/scp/v1",
                        )
                        .unwrap(),
                    ),
                )
            },
            start_time: Instant::now(),
            http_bind_addr: Some(SocketAddr::from(([0, 0, 0, 0], 8443))),
            prebound_public: std::sync::Mutex::new(None),
            own_addresses: None,
            shutdown_token: CancellationToken::new(),
            cors_origins,
            projection_rate_limiter: scp_transport::relay::rate_limit::PublishRateLimiter::new(
                1000,
                scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
            projection_ucan_cache: std::sync::RwLock::new(
                crate::projection::ProjectionUcanCache::new(),
            ),
            tls_config: None,
            cert_resolver: None,
            connection_tracker: scp_transport::relay::rate_limit::new_connection_tracker(),
            subscription_registry: scp_transport::relay::subscription::new_registry(),
            acme_challenges: None,
            hostname_index: RwLock::new(HashMap::new()),
            default_site_routing_id: std::sync::RwLock::new(None),
            #[cfg(feature = "quic")]
            publish_rate_limiter: scp_transport::relay::rate_limit::PublishRateLimiter::new(
                100,
                scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
            #[cfg(feature = "quic")]
            quic_server_config: None,
            #[cfg(feature = "quic")]
            quic_listening: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The configured origin list the CORS tests use.
    fn allowed_only() -> Vec<String> {
        vec!["https://allowed.example".to_owned()]
    }

    /// The `Access-Control-Allow-Origin` value of `router`'s answer to a
    /// `method` request for `uri` from `origin`, with the status.
    async fn acao(
        router: Router,
        method: Method,
        uri: &str,
        origin: &str,
    ) -> (StatusCode, Option<String>) {
        let mut req = Request::builder()
            .method(method.clone())
            .uri(uri)
            .header("Origin", origin);
        if method == Method::OPTIONS {
            req = req.header("Access-Control-Request-Method", "GET");
        }
        let resp = router
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let value = resp
            .headers()
            .get("access-control-allow-origin")
            .map(|v| v.to_str().unwrap().to_owned());
        (resp.status(), value)
    }

    /// A projection path that reaches a handler, so the CORS layer answers.
    const PROJECTION_URI: &str =
        "/scp/broadcast/0000000000000000000000000000000000000000000000000000000000000000/feed";

    #[tokio::test]
    async fn cors_permissive_well_known_returns_wildcard_origin() {
        let (well_known, _) = public_read_routers(&test_state(None));
        let (status, acao) = acao(
            well_known,
            Method::GET,
            "/.well-known/scp",
            "https://example.com",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(acao.as_deref(), Some("*"));
    }

    /// §18.3.3: the node serves `.well-known/scp` with
    /// `Access-Control-Allow-Origin: *` even when it configures CORS origins,
    /// to a listed origin, to an unlisted one, and to a preflight.
    #[tokio::test]
    async fn well_known_cors_is_star_despite_configured_origins() {
        let state = test_state(Some(allowed_only()));
        for origin in ["https://allowed.example", "https://evil.example"] {
            let (well_known, _) = public_read_routers(&state);
            let (status, acao) = acao(well_known, Method::GET, "/.well-known/scp", origin).await;
            assert_eq!(status, StatusCode::OK, "{origin}");
            assert_eq!(acao.as_deref(), Some("*"), "{origin}");
        }
        let (well_known, _) = public_read_routers(&state);
        let (status, acao) = acao(
            well_known,
            Method::OPTIONS,
            "/.well-known/scp",
            "https://evil.example",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(acao.as_deref(), Some("*"));
    }

    /// The broadcast projection keeps the configured origin list: a listed
    /// origin is echoed and an unlisted one gets no header.
    #[tokio::test]
    async fn projection_cors_follows_configured_origins() {
        let state = test_state(Some(allowed_only()));
        let (_, projection) = public_read_routers(&state);
        let (_, allowed) = acao(
            projection,
            Method::GET,
            PROJECTION_URI,
            "https://allowed.example",
        )
        .await;
        assert_eq!(allowed.as_deref(), Some("https://allowed.example"));
        let (_, projection) = public_read_routers(&state);
        let (_, other) = acao(
            projection,
            Method::GET,
            PROJECTION_URI,
            "https://evil.example",
        )
        .await;
        assert_eq!(other, None);

        let (_, projection) = public_read_routers(&test_state(None));
        let (_, any) = acao(
            projection,
            Method::GET,
            PROJECTION_URI,
            "https://evil.example",
        )
        .await;
        assert_eq!(any.as_deref(), Some("*"));
    }

    #[tokio::test]
    async fn cors_preflight_options_returns_200() {
        let router = well_known_router(test_state(None));

        let req = Request::builder()
            .method(Method::OPTIONS)
            .uri("/.well-known/scp")
            .header("Origin", "https://example.com")
            .header("Access-Control-Request-Method", "GET")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let acao = resp
            .headers()
            .get("access-control-allow-origin")
            .expect("preflight should include ACAO")
            .to_str()
            .unwrap();
        assert_eq!(acao, "*");

        let methods = resp
            .headers()
            .get("access-control-allow-methods")
            .expect("preflight should include allow-methods")
            .to_str()
            .unwrap();
        assert!(methods.contains("GET"), "should allow GET method");
    }

    /// A push role whose only sender is a `WebPush` sender, and that
    /// sender's published key. Call it inside a tokio runtime.
    async fn webpush_role(
        dir: &std::path::Path,
    ) -> (scp_transport::relay::push_gate::PushRole, String) {
        use scp_protocol::node::address::Nat64Prefixes;
        use scp_sqlite_pools::AtRest;
        use scp_transport::relay::push::{VapidSubject, WebPushConfig, WebPushSender};
        use scp_transport::relay::push_endpoint::OwnAddresses;
        use scp_transport::relay::push_gate::{PushProviders, PushRole, PushSenders};
        use scp_transport::relay::push_store::PushRegistrationStore;

        let sender = WebPushSender::new(WebPushConfig {
            vapid_key: scp_crypto::p256::P256SecretKey::from_scalar_bytes(&[7; 32]).unwrap(),
            subject: VapidSubject::parse("mailto:operator@node.example").unwrap(),
            own_addresses: OwnAddresses::unresolved(),
            nat64_prefixes: Nat64Prefixes::new([]),
        })
        .unwrap();
        let k = sender.vapid_k().to_owned();
        let role = PushRole::start_with_webpush(
            PushProviders {
                store: PushRegistrationStore::open_sqlite(
                    &scp_sqlite_pools::ConnectionFence::new()
                        .expect("the connection fence should construct"),
                    &dir.join("push.sqlite"),
                    AtRest::Unkeyed,
                )
                .await
                .unwrap(),
                senders: PushSenders {
                    apns: None,
                    fcm: None,
                },
            },
            sender,
        )
        .unwrap();
        (role, k)
    }

    /// PUSH-023 criterion 4: a full node whose relay runs a `WebPush` sender
    /// publishes that sender's key, 87 base64url characters of the 65-byte
    /// uncompressed point, as `relay_config.webpush_vapid_key`, served with
    /// `Access-Control-Allow-Origin: *` though the node configures a CORS
    /// origin list. A node with no `WebPush` sender publishes no key.
    #[tokio::test]
    async fn well_known_publishes_the_running_webpush_key() {
        use base64::Engine as _;
        use http_body_util::BodyExt as _;

        let dir = tempfile::tempdir().unwrap();
        let (role, k) = webpush_role(dir.path()).await;
        let expected = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            scp_crypto::p256::P256SecretKey::from_scalar_bytes(&[7; 32])
                .unwrap()
                .public_key()
                .to_uncompressed(),
        );
        assert_eq!(k, expected);
        assert_eq!(k.len(), 87);

        for (state, published) in [
            (test_state_with_push(Some(allowed_only()), role), Some(k)),
            (test_state(Some(allowed_only())), None),
        ] {
            let (well_known, _) = public_read_routers(&state);
            let req = Request::builder()
                .uri("/.well-known/scp")
                .header("Origin", "https://browser-app.example")
                .body(Body::empty())
                .unwrap();
            let resp = well_known.oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(
                resp.headers()
                    .get("access-control-allow-origin")
                    .map(|v| v.to_str().unwrap()),
                Some("*")
            );
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let doc: scp_core::well_known::WellKnownScp = serde_json::from_slice(&body).unwrap();
            let config = doc.relay_config.expect("the node publishes relay_config");
            assert_eq!(config.webpush_vapid_key, published);
        }
    }

    /// PUSH-023 criterion 4 over HTTP/3: the HTTP/3 handler serves the same
    /// document, the published VAPID key included, with
    /// `Access-Control-Allow-Origin: *` whatever origins the node
    /// configures, and 404 elsewhere.
    #[cfg(feature = "http3")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http3_well_known_carries_the_key_and_cors_star() {
        use scp_transport::http3::adapter::RequestHandler as _;

        let dir = tempfile::tempdir().unwrap();
        let (role, k) = webpush_role(dir.path()).await;
        let handler = Arc::new(super::H3RequestHandler {
            state: test_state_with_push(Some(allowed_only()), role),
            rt: tokio::runtime::Handle::current(),
        });
        let h = Arc::clone(&handler);
        let resp = tokio::task::spawn_blocking(move || h.handle("GET", "/.well-known/scp", &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("access-control-allow-origin")
                .map(|v| v.to_str().unwrap()),
            Some("*")
        );
        assert_eq!(
            resp.headers()
                .get("content-type")
                .map(|v| v.to_str().unwrap()),
            Some("application/json")
        );
        let doc: scp_core::well_known::WellKnownScp = serde_json::from_slice(resp.body()).unwrap();
        assert_eq!(doc.relay_config.unwrap().webpush_vapid_key, Some(k));

        let h = Arc::clone(&handler);
        let resp = tokio::task::spawn_blocking(move || h.handle("GET", "/other", &[]))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }
}

// ---------------------------------------------------------------------------
// Virtual host routing tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod vhost_tests {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Instant;

    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tokio::sync::RwLock;
    use tower::ServiceExt;
    use zeroize::Zeroizing;

    use scp_core::context::broadcast::BroadcastAdmission;
    use scp_core::context::broadcast_content::{
        BROADCAST_CONTENT_VERSION, BroadcastContent, ContentMetadata, ContentPath, MimeType,
    };
    use scp_core::crypto::sender_keys::generate_broadcast_key;
    use scp_transport::native::storage::{BlobStorageBackend, InMemoryBlobStorage};

    use crate::http::NodeState;
    use crate::projection::test_helpers::{entry_for, store_content_blob};
    use crate::projection::{
        ProjectedContext, SiteConfig, broadcast_projection_router, hex_encode,
    };

    /// Creates a test `NodeState` with the given projected contexts, blob
    /// storage, and hostname index.
    fn test_state_with_vhost(
        projected: HashMap<[u8; 32], ProjectedContext>,
        storage: InMemoryBlobStorage,
        hostname_index: HashMap<String, [u8; 32]>,
    ) -> Arc<NodeState> {
        Arc::new(NodeState {
            did: "did:dht:vhost_test".to_owned(),
            live_state: crate::LiveSlot::new(crate::NodePublishedState {
                relay: crate::published_state::test_relay("wss://localhost/scp/v1"),
                record: None,
                document: scp_did::DidDocument {
                    context: vec!["https://www.w3.org/ns/did/v1".to_owned()],
                    id: "did:dht:vhost_test".to_owned(),
                    verification_method: vec![],
                    authentication: vec![],
                    assertion_method: vec![],
                    also_known_as: vec![],
                    service: vec![],
                },
            }),
            broadcast_contexts: RwLock::new(HashMap::new()),
            relay_addr: "127.0.0.1:9000".parse::<SocketAddr>().unwrap(),
            bridge_secret: Zeroizing::new([0u8; 32]),
            dev_token: None,
            dev_bind_addr: None,
            projected_contexts: RwLock::new(projected),
            blob_storage: Arc::new(BlobStorageBackend::from(storage)),
            relay_config: scp_transport::native::server::RelayConfig::defaults(
                scp_transport::relay::push_gate::LiveRelayUrl::new(
                    scp_transport::relay::push_gate::PushReservation::new(
                        "ws://127.0.0.1:9000/scp/v1",
                    )
                    .unwrap(),
                ),
            ),
            start_time: Instant::now(),
            http_bind_addr: Some(SocketAddr::from(([0, 0, 0, 0], 8443))),
            prebound_public: std::sync::Mutex::new(None),
            own_addresses: None,
            shutdown_token: tokio_util::sync::CancellationToken::new(),
            cors_origins: None,
            projection_rate_limiter: scp_transport::relay::rate_limit::PublishRateLimiter::new(
                1000,
                scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
            projection_ucan_cache: std::sync::RwLock::new(
                crate::projection::ProjectionUcanCache::new(),
            ),
            tls_config: None,
            cert_resolver: None,
            connection_tracker: scp_transport::relay::rate_limit::new_connection_tracker(),
            subscription_registry: scp_transport::relay::subscription::new_registry(),
            acme_challenges: None,
            hostname_index: RwLock::new(hostname_index),
            default_site_routing_id: std::sync::RwLock::new(None),
            #[cfg(feature = "quic")]
            publish_rate_limiter: scp_transport::relay::rate_limit::PublishRateLimiter::new(
                100,
                scp_transport::relay::source_prefix::Ipv6SourcePrefix::DEFAULT,
            ),
            #[cfg(feature = "quic")]
            quic_server_config: None,
            #[cfg(feature = "quic")]
            quic_listening: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Sets up a projected context with site config and a deployed index.html,
    /// returning (state, `routing_id`).
    async fn setup_site_context(hostname: &str, ctx_id: &str) -> (Arc<NodeState>, [u8; 32]) {
        let key = generate_broadcast_key("did:dht:alice");
        let mut projected =
            ProjectedContext::new(ctx_id, key.clone(), BroadcastAdmission::Open, None);
        projected.set_site_config(SiteConfig {
            hostname: hostname.to_owned(),
            ..SiteConfig::default()
        });
        let routing_id = *projected.routing_id();

        let storage = InMemoryBlobStorage::new();

        let content = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("deploy-1".into()),
                etag: None,
                immutable: false,
            },
            body: b"<h1>Hello from vhost</h1>".to_vec(),
        };

        let blob_id = store_content_blob(&storage, routing_id, &key, &content).await;

        let path = ContentPath::new("/index.html").unwrap();
        let mut entries = HashMap::new();
        entries.insert(path, entry_for(blob_id, &content));
        projected.commit_deploy("deploy-1".into(), entries);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id, projected);

        let mut hostname_index = HashMap::new();
        hostname_index.insert(hostname.to_ascii_lowercase(), routing_id);

        let state = test_state_with_vhost(projected_map, storage, hostname_index);
        (state, routing_id)
    }

    /// Builds a router with virtual host fallback applied, matching the
    /// production `build_merged_router` behavior.
    fn build_vhost_router(state: &Arc<NodeState>) -> axum::Router {
        let projection = broadcast_projection_router(Arc::clone(state));
        let vhost_state = Arc::clone(state);
        projection.fallback(move |req: axum::extract::Request| {
            super::virtual_host_fallback(req, Arc::clone(&vhost_state))
        })
    }

    #[tokio::test]
    async fn vhost_routes_to_correct_context_content() {
        let (state, _routing_id) = setup_site_context("mysite.example.com", "vhost_ctx_1").await;
        let router = build_vhost_router(&state);

        // Request with Host header matching the registered hostname.
        let req = Request::builder()
            .uri("/index.html")
            .header("Host", "mysite.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"<h1>Hello from vhost</h1>");
    }

    #[tokio::test]
    async fn vhost_strips_port() {
        let (state, _routing_id) = setup_site_context("localhost", "vhost_port_ctx").await;
        let router = build_vhost_router(&state);

        // Host: localhost:8080 should match "localhost".
        let req = Request::builder()
            .uri("/index.html")
            .header("Host", "localhost:8080")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"<h1>Hello from vhost</h1>");
    }

    #[tokio::test]
    async fn vhost_case_insensitive() {
        let (state, _routing_id) = setup_site_context("localhost", "vhost_case_ctx").await;
        let router = build_vhost_router(&state);

        // Host: LOCALHOST should match "localhost".
        let req = Request::builder()
            .uri("/index.html")
            .header("Host", "LOCALHOST")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn vhost_unknown_host_falls_through() {
        let (state, _routing_id) =
            setup_site_context("mysite.example.com", "vhost_unknown_ctx").await;
        let router = build_vhost_router(&state);

        // Unknown hostname should fall through to normal routing (404).
        let req = Request::builder()
            .uri("/index.html")
            .header("Host", "unknown.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn vhost_no_cross_context_routing() {
        // Set up two contexts with different hostnames and different content.
        let key_a = generate_broadcast_key("did:dht:alice");
        let key_b = generate_broadcast_key("did:dht:bob");

        let ctx_id_a = "vhost_cross_a";
        let ctx_id_b = "vhost_cross_b";

        let mut projected_a =
            ProjectedContext::new(ctx_id_a, key_a.clone(), BroadcastAdmission::Open, None);
        projected_a.set_site_config(SiteConfig {
            hostname: "site-a.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id_a = *projected_a.routing_id();

        let mut projected_b =
            ProjectedContext::new(ctx_id_b, key_b.clone(), BroadcastAdmission::Open, None);
        projected_b.set_site_config(SiteConfig {
            hostname: "site-b.example.com".into(),
            ..SiteConfig::default()
        });
        let routing_id_b = *projected_b.routing_id();

        let storage = InMemoryBlobStorage::new();

        // Content for A: "Content A".
        let bc_a = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("deploy-a".into()),
                etag: None,
                immutable: false,
            },
            body: b"Content A".to_vec(),
        };
        let blob_id_a = store_content_blob(&storage, routing_id_a, &key_a, &bc_a).await;
        let path_a = ContentPath::new("/index.html").unwrap();
        let mut entries_a = HashMap::new();
        entries_a.insert(path_a, entry_for(blob_id_a, &bc_a));
        projected_a.commit_deploy("deploy-a".into(), entries_a);

        // Content for B: "Content B".
        let bc_b = BroadcastContent {
            version: BROADCAST_CONTENT_VERSION,
            metadata: ContentMetadata {
                path: Some(ContentPath::new("/index.html").unwrap()),
                content_type: Some(MimeType::new("text/html").unwrap()),
                deploy_id: Some("deploy-b".into()),
                etag: None,
                immutable: false,
            },
            body: b"Content B".to_vec(),
        };
        let blob_id_b = store_content_blob(&storage, routing_id_b, &key_b, &bc_b).await;
        let path_b = ContentPath::new("/index.html").unwrap();
        let mut entries_b = HashMap::new();
        entries_b.insert(path_b, entry_for(blob_id_b, &bc_b));
        projected_b.commit_deploy("deploy-b".into(), entries_b);

        let mut projected_map = HashMap::new();
        projected_map.insert(routing_id_a, projected_a);
        projected_map.insert(routing_id_b, projected_b);

        let mut hostname_index = HashMap::new();
        hostname_index.insert("site-a.example.com".to_owned(), routing_id_a);
        hostname_index.insert("site-b.example.com".to_owned(), routing_id_b);

        let state = test_state_with_vhost(projected_map, storage, hostname_index);
        let router = build_vhost_router(&state);

        // Request to site-a should return "Content A".
        let req_a = Request::builder()
            .uri("/index.html")
            .header("Host", "site-a.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_a = router.clone().oneshot(req_a).await.unwrap();
        assert_eq!(resp_a.status(), axum::http::StatusCode::OK);
        let body_a = resp_a.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body_a.as_ref(), b"Content A");

        // Request to site-b should return "Content B".
        let req_b = Request::builder()
            .uri("/index.html")
            .header("Host", "site-b.example.com")
            .body(Body::empty())
            .unwrap();
        let resp_b = router.oneshot(req_b).await.unwrap();
        assert_eq!(resp_b.status(), axum::http::StatusCode::OK);
        let body_b = resp_b.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body_b.as_ref(), b"Content B");
    }

    #[tokio::test]
    async fn vhost_path_traversal_attempt() {
        let (state, _routing_id) =
            setup_site_context("evil.example.com", "vhost_traversal_ctx").await;
        let router = build_vhost_router(&state);

        // Path traversal attempt: /../../../etc/passwd
        // The rewritten URI goes through site_handler which validates via
        // ContentPath, rejecting traversal.
        let req = Request::builder()
            .uri("/../../../etc/passwd")
            .header("Host", "evil.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // ContentPath validation should reject this path and return 404.
        assert_ne!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn vhost_does_not_rewrite_scp_paths() {
        let (state, routing_id) =
            setup_site_context("mysite.example.com", "vhost_scp_path_ctx").await;
        let router = build_vhost_router(&state);

        // Explicit /scp/ paths should not be rewritten (would cause
        // double-rewriting). The explicit route should handle it directly.
        let routing_hex = hex_encode(&routing_id);
        let req = Request::builder()
            .uri(format!("/scp/broadcast/{routing_hex}/site/index.html"))
            .header("Host", "mysite.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        // Should still succeed because the explicit route handles it.
        assert_eq!(resp.status(), axum::http::StatusCode::OK);
    }

    #[tokio::test]
    async fn vhost_no_host_header_falls_through() {
        let (state, _routing_id) =
            setup_site_context("mysite.example.com", "vhost_no_host_ctx").await;
        let router = build_vhost_router(&state);

        // No Host header: should fall through (404 since no explicit route
        // matches "/index.html").
        let req = Request::builder()
            .uri("/index.html")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn vhost_root_path_maps_to_index() {
        let (state, _routing_id) = setup_site_context("mysite.example.com", "vhost_root_ctx").await;
        let router = build_vhost_router(&state);

        // Root path "/" should map to index.html via site_handler.
        let req = Request::builder()
            .uri("/")
            .header("Host", "mysite.example.com")
            .body(Body::empty())
            .unwrap();

        let resp = router.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::OK);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"<h1>Hello from vhost</h1>");
    }
}

/// Spawns the HTTP/3 listener in a background task (spec §10.15.1).
///
/// Extracted from [`ApplicationNode::serve`] to keep the `serve()` method
/// within the clippy line limit. Creates a `RequestHandler` that
/// serves the full `.well-known/scp` document (same as the Axum handler)
/// over HTTP/3 and returns 404 for all other paths.
///
/// The handler holds an `Arc<NodeState>` so it can build the same
/// complete document that the HTTP/1.1+HTTP/2 handler serves, including
/// `relay_config`, contexts, handles, and transports (SCP-264).
#[cfg(feature = "http3")]
fn spawn_http3_listener(http3_config: scp_transport::http3::Http3Config, state: &Arc<NodeState>) {
    use scp_transport::http3::Http3Server;
    use scp_transport::http3::adapter::RequestHandler;

    let handler: Arc<dyn RequestHandler> = Arc::new(H3RequestHandler {
        state: Arc::clone(state),
        rt: tokio::runtime::Handle::current(),
    });

    // Share the node's connection tracker so the HTTP/3 listener enforces the
    // same per-IP connection limits as the WebSocket and QUIC relay listeners
    // (spec §10.14.3 item 2: uniform cross-transport tracking).
    let connection_tracker = state.connection_tracker.clone();
    let noted = Arc::clone(state);
    // A specific address is noted before the bind, so no endpoint check
    // passes for it while the listener already accepts. A failed bind leaves
    // it noted: the node keeps running without HTTP/3, and refuses an
    // address no listener of the node serves.
    noted.note_listener_bound(http3_config.bind_addr());

    tokio::spawn(async move {
        let mut server = Http3Server::new(http3_config, handler);
        match server.bind() {
            Ok(addr) => {
                noted.note_listener_bound(addr);
                tracing::info!(addr = %addr, "HTTP/3 server started");
                if let Err(e) = server.serve(connection_tracker).await {
                    tracing::error!(error = %e, "HTTP/3 server exited with error");
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "failed to bind HTTP/3 server");
            }
        }
    });
}

/// The HTTP/3 request handler: the full `.well-known/scp` document, the one
/// the HTTP/1.1 and HTTP/2 handler serves, and 404 for every other path.
#[cfg(feature = "http3")]
struct H3RequestHandler {
    state: Arc<NodeState>,
    rt: tokio::runtime::Handle,
}

#[cfg(feature = "http3")]
impl scp_transport::http3::adapter::RequestHandler for H3RequestHandler {
    fn handle(
        &self,
        method: &str,
        uri: &str,
        _headers: &[(String, String)],
    ) -> axum::http::Response<Vec<u8>> {
        use axum::http::{HeaderValue, StatusCode, header};

        if method != "GET" || uri != "/.well-known/scp" {
            return h3_response(StatusCode::NOT_FOUND, b"not found".to_vec());
        }
        // The same builder as the Axum handler, so both transports serve one
        // document.
        let doc = self
            .rt
            .block_on(crate::well_known::build_well_known_scp(&self.state));
        let mut response = match serde_json::to_vec(&doc) {
            Ok(body) => {
                let mut response = h3_response(StatusCode::OK, body);
                response.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                response
            }
            Err(error) => {
                tracing::error!(%error, "serializing the .well-known/scp document failed");
                h3_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    b"internal error".to_vec(),
                )
            }
        };
        // §18.3.3: every origin may read the document, as over HTTP.
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        response
    }
}

/// A response with `status` and `body`.
#[cfg(feature = "http3")]
fn h3_response(status: axum::http::StatusCode, body: Vec<u8>) -> axum::http::Response<Vec<u8>> {
    let mut response = axum::http::Response::new(body);
    *response.status_mut() = status;
    response
}

/// Starts the relay-side QUIC listener when a QUIC server config is present.
///
/// The listener binds UDP on the **same port** as the WebSocket TCP listener
/// (`tcp_port`, the actually-bound port of the public TLS listener), so a relay
/// accepts QUIC and WebSocket on one TLS port (spec §10.14.3 item 1). It shares
/// this node's [`SubscriptionRegistry`], [`BlobStorageBackend`],
/// [`ConnectionTracker`], and PUBLISH rate limiter with the WebSocket relay, so
/// a QUIC subscriber receives blobs published over WebSocket and vice-versa
/// (spec §10.14.3 item 2).
///
/// Returns `Ok(Some(addr))` with the listener's bound address once it starts,
/// `Ok(None)` when the node has no QUIC server config (no TLS certificate), and
/// the bind error otherwise; the caller decides whether to draw another port or
/// serve WebSocket only.
///
/// The listener's lifecycle is tied to `state.shutdown_token`: a small task
/// awaits cancellation and then signals the QUIC listener to stop, so
/// [`ApplicationNode::shutdown`] (and `serve()`'s graceful shutdown) stop both
/// transports together.
#[cfg(feature = "quic")]
fn spawn_quic_listener(
    state: &Arc<NodeState>,
    tcp_port: u16,
) -> Result<Option<SocketAddr>, scp_transport::quic::listener::QuicListenerError> {
    use scp_transport::quic::listener::{QuicListener, QuicListenerConfig};

    let Some(server_config) = state.quic_server_config.clone() else {
        return Ok(None);
    };

    // Bind UDP on the same interface and port as the public WebSocket/TLS
    // listener so both transports share one address (spec §10.14.3 item 1).
    let bind_addr = SocketAddr::new(state.public_bind_addr().ip(), tcp_port);

    // Mirror the relay's operational limits so QUIC and WebSocket enforce the
    // same policy.
    let rc = &state.relay_config;
    let config = QuicListenerConfig {
        bind_addr,
        max_blob_size: rc.max_blob_size,
        max_subscriptions_per_connection: rc.max_subscriptions_per_connection,
        max_query_limit: rc.max_query_limit,
        max_connections_per_ip: rc.max_connections_per_ip,
        max_total_connections: rc.max_total_connections,
        rate_limit_publishes_per_second: rc.rate_limit_publishes_per_second,
        rate_limit_subscribes_per_minute: rc.rate_limit_subscribes_per_minute,
        delivery_jitter_ms: rc.delivery_jitter_ms,
        // The co-deployed WebSocket relay's public-record store, so a retained
        // record reaches storage through one admission and one selection on
        // either transport (§9.10.12).
        public_records: rc.public_records.clone(),
        // A clone of the WebSocket relay's live URL handle and the same push
        // role, so a push message is intercepted on QUIC too and a tier change
        // moves both transports' reserved push routing ID at once (§10.7.1).
        relay_url: rc.relay_url.clone(),
        push: rc.push.clone(),
    };

    let listener = QuicListener::new(
        config,
        Arc::clone(&state.blob_storage),
        state.subscription_registry.clone(),
        state.publish_rate_limiter.clone(),
        state.connection_tracker.clone(),
    );

    let (quic_handle, local_addr) = listener.start(server_config)?;
    tracing::info!(addr = %local_addr, "relay QUIC listener started");
    // Bridge the node's cancellation token to the QUIC shutdown handle so
    // graceful shutdown stops both transports.
    let shutdown_token = state.shutdown_token.clone();
    tokio::spawn(async move {
        shutdown_token.cancelled().await;
        quic_handle.shutdown();
    });
    Ok(Some(local_addr))
}
