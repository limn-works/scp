//! The node client: one dial site for every node connection an SCP client
//! opens (ADR-004 wire protocol, `10-infrastructure-and-self-hosting.md`
//! §10.4.1).
//!
//! Every connection goes through one checked resolution, the dial-time
//! address rule of `09-security-model.md` §9.13: the host is resolved once
//! through the injected [`NameResolver`], the URL is refused when
//! [`check_global`] refuses any returned address, and the connection goes
//! only to a judged address. A URL whose canonical form is byte-equal to a
//! URL in [`NodeClientConfig::configured`] skips the refusal and nothing
//! else. The client passes an empty [`Nat64Prefixes`], so an address under a
//! NAT64 network-specific prefix is judged as the IPv6 address it is
//! (`18-addressability-and-deployment.md` §18.2.1).
//!
//! One connect site serves both the WebSocket link and the
//! `.well-known/scp` GET: the [`Connector`] opens TCP to a judged address,
//! TLS 1.3 runs over it under the Web PKI roots, and the GET is HTTP/1.1 on
//! that stream. No code here reads a proxy variable or resolves a name after
//! the judgement, and neither the upgrade nor the GET follows a redirect.
//! The lookup and the connect run under one dial deadline.
//!
//! [`NodeLink`] runs one request at a time over the connection, with one
//! reader task that never waits on a subscriber. It checks every BLOB's
//! `blob_id` against SHA-256 of its bytes and its length against
//! [`MAX_BLOB_SIZE`], a PUBLISH's `OK` `blob_id` against the published blob,
//! a QUERY page's `query_complete` `count` against the BLOBs the node sent,
//! and a `PONG`'s `ts` against the PING in flight.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use scp_did::NodeUrl;
use scp_relay_client::{
    BlobLifetime, ClientMessage, DEFAULT_QUERY_LIMIT, DeleteProof, MAX_BLOB_SIZE, MAX_MESSAGE_SIZE,
    MAX_QUERY_LIMIT, NodeEvent, RelayMessage,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, Notify, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_rustls::rustls;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use url::{Host, Url};

use scp_protocol::node::address::{AddressRefusal, Nat64Prefixes, check_global};

/// The most system name lookups one [`SystemResolver`] runs at once.
const SYSTEM_LOOKUP_PERMITS: usize = 16;

/// How long a request waits for the node's answer, and how long
/// [`NodeClient::well_known`] runs in all.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// A resolution ends the walk of a source whose QUERY page goes unanswered
// past `RESOLUTION_SOURCE_DEADLINE_SECS` (`09-security-model.md` §9.18.17),
// so the request deadline this client applies to that page is the same one.
const _: () =
    assert!(REQUEST_TIMEOUT.as_secs() == scp_kel::constants::RESOLUTION_SOURCE_DEADLINE_SECS);

/// How long a dial waits for the lookup, the TCP connect, TLS and the
/// upgrade together.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// The most bytes [`NodeClient::well_known`] reads of a document body.
const WELL_KNOWN_MAX_BYTES: usize = 64 * 1024;

/// The most events a [`Subscription`] buffers; past it the subscription
/// ends with [`NodeError::SubscriptionOverflow`].
const SUBSCRIPTION_BUFFER: usize = 256;

/// Resolves a host name to the addresses it names (ADR-062 capability
/// injection): the one lookup a dial makes.
pub trait NameResolver: Send + Sync + 'static {
    /// Every address `host` resolves to.
    ///
    /// # Errors
    ///
    /// The [`io::ErrorKind`] of a failed lookup.
    fn lookup(&self, host: &str) -> BoxFuture<'_, Result<Vec<IpAddr>, io::ErrorKind>>;
}

/// A lookup that blocks its thread.
type BlockingLookup = dyn Fn(&str) -> Result<Vec<IpAddr>, io::ErrorKind> + Send + Sync;

/// The operating system's resolver: `ToSocketAddrs` on a blocking thread.
///
/// At most `SYSTEM_LOOKUP_PERMITS` (16) lookups run at once. A lookup waits
/// for a permit; the caller's dial deadline bounds the wait. A permit stays
/// held until its lookup returns, because a system lookup cannot be
/// cancelled.
pub struct SystemResolver {
    permits: Arc<Semaphore>,
    lookup: Arc<BlockingLookup>,
}

impl SystemResolver {
    /// A resolver with its own pool of lookup permits.
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(SYSTEM_LOOKUP_PERMITS)),
            lookup: Arc::new(system_lookup),
        }
    }
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new()
    }
}

fn system_lookup(host: &str) -> Result<Vec<IpAddr>, io::ErrorKind> {
    std::net::ToSocketAddrs::to_socket_addrs(&(host, 0))
        .map(|addrs| addrs.map(|addr| addr.ip()).collect())
        .map_err(|e| e.kind())
}

impl NameResolver for SystemResolver {
    /// # Errors
    ///
    /// The lookup's own kind, or `Other` when the blocking task did not run
    /// to its end.
    fn lookup(&self, host: &str) -> BoxFuture<'_, Result<Vec<IpAddr>, io::ErrorKind>> {
        let host = host.to_owned();
        Box::pin(async move {
            let permit = Arc::clone(&self.permits)
                .acquire_owned()
                .await
                // The pool is never closed.
                .map_err(|_| io::ErrorKind::Other)?;
            let lookup = Arc::clone(&self.lookup);
            tokio::task::spawn_blocking(move || {
                let found = lookup(&host);
                drop(permit);
                found
            })
            .await
            // The blocking task panicked or the runtime is shutting down.
            .map_err(|_| io::ErrorKind::Other)?
        })
    }
}

/// What a [`NodeClient`] is built from (ADR-052).
pub struct NodeClientConfig {
    /// Node URLs the deployer configured on this instance; each is dialed at
    /// whatever address its host resolves to (`09-security-model.md` §9.13).
    pub configured: Vec<NodeUrl>,
    /// The one name lookup each dial makes.
    pub resolver: Arc<dyn NameResolver>,
}

/// Why a dial opened no link. No variant carries text from the network.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DialError {
    /// The host lookup failed or returned no address.
    #[error("the node host did not resolve: {0:?}")]
    Resolve(io::ErrorKind),
    /// The dial-time address rule refused an address the host names; no
    /// connection was attempted.
    #[error("the dial-time address rule refused the node address: {0}")]
    Refused(AddressRefusal),
    /// The TCP connection to every judged address failed; the kind is the
    /// last address's.
    #[error("the connection to the node failed: {0:?}")]
    Connect(io::ErrorKind),
    /// TLS failed: the handshake, its Web PKI check, or a TLS record later
    /// on the stream.
    #[error("the TLS handshake with the node failed")]
    Tls,
    /// The WebSocket upgrade did not answer `101`; a `3xx` is not followed.
    #[error("the node refused the WebSocket upgrade")]
    Handshake,
    /// The connection closed before the dial or the GET finished.
    #[error("the node closed the connection during the dial")]
    Closed,
    /// The lookup, the dial or the GET did not finish within its deadline.
    #[error("the dial timed out")]
    Timeout,
    /// The canonical URL did not parse back into a host and a port.
    #[error("the node URL names no host and port")]
    InvalidUrl,
    /// `.well-known/scp` answered a status other than `2xx`, `3xx` or `404`.
    #[error("the node's .well-known/scp answered status {0}")]
    Status(u16),
    /// `.well-known/scp` served more than `WELL_KNOWN_MAX_BYTES` (64 KiB).
    #[error("the node's .well-known/scp document is too large")]
    BodyTooLarge,
    /// The `.well-known/scp` answer is not a valid HTTP/1.1 response.
    #[error("the node's .well-known/scp answer is not valid HTTP/1.1")]
    BadResponse,
}

/// Why a request on a [`NodeLink`] failed. No variant carries text from the
/// network.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeError {
    /// The dial failed.
    #[error(transparent)]
    Dial(#[from] DialError),
    /// The node answered `ERR` with `code`.
    #[error("the node refused the request with code {code}")]
    Refused {
        /// The ADR-004 error code.
        code: u16,
    },
    /// The node sent a frame that does not decode, a BLOB whose `blob_id`
    /// is not SHA-256 of its bytes or that is longer than `MAX_BLOB_SIZE`,
    /// an `OK` naming another blob, more BLOBs than the page's limit, or an
    /// answer the request has none of.
    #[error("the node sent a malformed answer")]
    Malformed,
    /// A QUERY page's `query_complete` `count` differs from the BLOBs the
    /// node sent for it.
    #[error("the node sent {served} BLOBs for a page whose count is {count}")]
    CountMismatch {
        /// BLOBs the node sent.
        served: u32,
        /// The `count` the node's `query_complete` carried.
        count: u32,
    },
    /// A QUERY at a routing id this link holds a subscription for: a BLOB
    /// carries no `ref`, so the page's BLOBs could not be told from the
    /// subscription's. Nothing was sent; query on a second link.
    #[error("the link holds a subscription at the queried routing id")]
    QueryAtSubscribedRoutingId,
    /// A SUBSCRIBE of a routing id this link already holds; nothing was sent.
    #[error("the link already holds a subscription at this routing id")]
    AlreadySubscribed,
    /// The subscription's holder did not read its events fast enough; the
    /// subscription ended, and the link still holds the routing id until
    /// [`NodeLink::unsubscribe`].
    #[error("the subscription's event buffer overflowed")]
    SubscriptionOverflow,
    /// The link closed.
    #[error("the node link closed")]
    Closed,
    /// The node did not answer within the request deadline.
    #[error("the node did not answer in time")]
    Timeout,
}

/// A PUBLISH a [`NodeLink`] sends (ADR-004 operation 1).
#[derive(Clone, PartialEq, Eq)]
pub struct Publish {
    /// The routing id the blob is stored at.
    pub routing_id: [u8; 32],
    /// The optional recipient hint.
    pub recipient_hint: Option<[u8; 32]>,
    /// `blob_ttl` or `retain`.
    pub lifetime: BlobLifetime,
    /// The delete claim's hash.
    pub delete_token_hash: Option<[u8; 32]>,
    /// The write key of a guarded routing id.
    pub write_key: Option<[u8; 32]>,
    /// The blob.
    pub blob: Vec<u8>,
}

/// One QUERY page a [`NodeLink`] asks for (ADR-004 operation 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Query {
    /// The routing id queried.
    pub routing_id: [u8; 32],
    /// The `stored_at` cursor.
    pub since: Option<u64>,
    /// The `blob_id` tiebreak of the cursor.
    pub after_blob: Option<[u8; 32]>,
    /// The page size; the node's default when absent.
    pub limit: Option<u32>,
}

/// A BLOB the node served whose `blob_id` is SHA-256 of `blob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedBlob {
    /// `SHA-256(blob)`.
    pub blob_id: [u8; 32],
    /// When the node stored the blob.
    pub stored_at: u64,
    /// The blob.
    pub blob: Vec<u8>,
}

/// One QUERY page: the BLOBs the node sent and the `count` its
/// `query_complete` carried, which equals `blobs.len()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryPage {
    /// The page's BLOBs, in the order the node sent them.
    pub blobs: Vec<ServedBlob>,
    /// The `query_complete` count.
    pub count: u32,
}

/// What a [`Subscription`] yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionEvent {
    /// A BLOB stored at the subscribed routing id.
    Blob(ServedBlob),
    /// The node sent every stored blob the `since` of the SUBSCRIBE asked for.
    BackfillComplete,
}

/// A live SUBSCRIBE on a [`NodeLink`].
pub struct Subscription {
    routing_id: [u8; 32],
    events: mpsc::Receiver<Result<SubscriptionEvent, NodeError>>,
    overflowed: Arc<AtomicBool>,
}

impl Subscription {
    /// The subscribed routing id.
    #[must_use]
    pub const fn routing_id(&self) -> &[u8; 32] {
        &self.routing_id
    }

    /// The next event: an `ERR` the node sent for the SUBSCRIBE after its
    /// `OK` as [`NodeError::Refused`], and once after the buffered events
    /// [`NodeError::SubscriptionOverflow`] when the buffer overflowed.
    /// `None` once the link closed or the subscription ended.
    pub async fn next(&mut self) -> Option<Result<SubscriptionEvent, NodeError>> {
        match self.events.recv().await {
            Some(event) => Some(event),
            None if self.overflowed.swap(false, Ordering::SeqCst) => {
                Some(Err(NodeError::SubscriptionOverflow))
            }
            None => None,
        }
    }
}

/// The connection a [`Connector`] opens.
type Connection = TcpStream;

/// Opens the TCP connection a dial makes, to a judged address alone.
trait Connector: Send + Sync {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>>;
}

/// The production connector: a TCP connect, with Nagle's algorithm off so that
/// a request sent just after another does not wait for the node's delayed
/// acknowledgement.
struct TcpConnector;

impl Connector for TcpConnector {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
        Box::pin(async move {
            let stream = TcpStream::connect(addr).await?;
            if let Err(error) = stream.set_nodelay(true) {
                tracing::debug!(%addr, %error, "TCP_NODELAY not set");
            }
            Ok(stream)
        })
    }
}

/// A byte stream a WebSocket runs over: plain TCP or TLS over it.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

type Socket = WebSocketStream<Box<dyn Io>>;

type TlsStream = tokio_rustls::client::TlsStream<Connection>;

/// The deadlines a client applies.
#[derive(Clone, Copy)]
struct Deadlines {
    /// The lookup, connect, TLS and upgrade of one dial.
    dial: Duration,
    /// One request on a link, and one `.well-known/scp` GET with its lookup.
    request: Duration,
}

/// The one dial site for node connections (`09-security-model.md` §9.13).
#[derive(Clone)]
pub struct NodeClient {
    configured: Arc<BTreeSet<String>>,
    resolver: Arc<dyn NameResolver>,
    connector: Arc<dyn Connector>,
    /// The Web PKI roots a `wss` dial and the GET verify under.
    roots: Arc<rustls::RootCertStore>,
    deadlines: Deadlines,
}

/// A dial target the address rule judged.
struct Target {
    url: Url,
    host: Host<String>,
    /// Every judged address with the URL's port, in the resolver's order.
    addrs: Vec<SocketAddr>,
}

/// Aborts its task when dropped.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl NodeClient {
    /// A client whose configured set is `config.configured`, fixed for its
    /// life.
    #[must_use]
    pub fn new(config: NodeClientConfig) -> Self {
        Self {
            configured: Arc::new(
                config
                    .configured
                    .iter()
                    .map(|url| url.as_str().to_owned())
                    .collect(),
            ),
            resolver: config.resolver,
            connector: Arc::new(TcpConnector),
            roots: Arc::new(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            }),
            deadlines: Deadlines {
                dial: DIAL_TIMEOUT,
                request: REQUEST_TIMEOUT,
            },
        }
    }

    /// This client with `request` as the deadline of one request, so a test
    /// sees a silent node's [`NodeError::Timeout`] without waiting out
    /// [`REQUEST_TIMEOUT`].
    #[cfg(any(test, feature = "testing"))]
    #[must_use]
    pub const fn with_request_deadline(mut self, request: Duration) -> Self {
        self.deadlines.request = request;
        self
    }

    /// Resolves `url`'s host once, refuses it when the address rule refuses
    /// any returned address (unless `url` is configured), and names every
    /// address with the URL's port.
    async fn judge(&self, url: &NodeUrl) -> Result<Target, DialError> {
        let parsed = Url::parse(url.as_str()).map_err(|_| DialError::InvalidUrl)?;
        let host = parsed
            .host()
            .map(|host| host.to_owned())
            .ok_or(DialError::InvalidUrl)?;
        let port = parsed
            .port_or_known_default()
            .ok_or(DialError::InvalidUrl)?;
        let addrs = match &host {
            Host::Ipv4(v4) => vec![IpAddr::V4(*v4)],
            Host::Ipv6(v6) => vec![IpAddr::V6(*v6)],
            Host::Domain(name) => self
                .resolver
                .lookup(name)
                .await
                .map_err(DialError::Resolve)?,
        };
        if addrs.is_empty() {
            return Err(DialError::Resolve(io::ErrorKind::NotFound));
        }
        if !self.configured.contains(url.as_str()) {
            let none = Nat64Prefixes::new([]);
            for addr in &addrs {
                check_global(*addr, &none).map_err(DialError::Refused)?;
            }
        }
        Ok(Target {
            url: parsed,
            host,
            addrs: addrs
                .into_iter()
                .map(|addr| SocketAddr::new(addr, port))
                .collect(),
        })
    }

    /// Opens one link to the node `url` names: the one dial site. The
    /// lookup and the dial run under one deadline.
    ///
    /// # Errors
    ///
    /// The [`DialError`] of the step that failed; [`DialError::Refused`]
    /// before any connection attempt.
    pub async fn link(&self, url: &NodeUrl) -> Result<NodeLink, DialError> {
        let socket = tokio::time::timeout(self.deadlines.dial, async {
            let target = self.judge(url).await?;
            self.open(&target).await
        })
        .await
        .map_err(|_| DialError::Timeout)??;
        Ok(NodeLink::start(socket, self.deadlines.request))
    }

    /// TCP to each judged address in turn, through the connector, until one
    /// connects.
    async fn connect(&self, target: &Target) -> Result<Connection, DialError> {
        let mut last = io::ErrorKind::NotFound;
        for addr in &target.addrs {
            match self.connector.connect(*addr).await {
                Ok(tcp) => return Ok(tcp),
                Err(e) => last = e.kind(),
            }
        }
        Err(DialError::Connect(last))
    }

    async fn open(&self, target: &Target) -> Result<Socket, DialError> {
        let tcp = self.connect(target).await?;
        let io: Box<dyn Io> = if target.url.scheme() == "wss" {
            Box::new(self.tls(tcp, &target.host).await?)
        } else {
            Box::new(tcp)
        };
        let config = WebSocketConfig {
            max_message_size: Some(MAX_MESSAGE_SIZE),
            max_frame_size: Some(MAX_MESSAGE_SIZE),
            ..WebSocketConfig::default()
        };
        let (socket, _response) =
            tokio_tungstenite::client_async_with_config(target.url.as_str(), io, Some(config))
                .await
                .map_err(|e| match e {
                    tokio_tungstenite::tungstenite::Error::Io(e) => io_error(&e),
                    tokio_tungstenite::tungstenite::Error::Tls(_) => DialError::Tls,
                    tokio_tungstenite::tungstenite::Error::ConnectionClosed
                    | tokio_tungstenite::tungstenite::Error::AlreadyClosed => DialError::Closed,
                    _ => DialError::Handshake,
                })?;
        Ok(socket)
    }

    /// TLS 1.3 with the key exchange X25519MLKEM768 and no other group over
    /// `tcp` to `host`, under the client's Web PKI roots (§9.13). The config
    /// comes from [`crate::tls::node_client_builder`].
    async fn tls(&self, tcp: Connection, host: &Host<String>) -> Result<TlsStream, DialError> {
        let config = crate::tls::node_client_builder()
            .map_err(|_| DialError::Tls)?
            .with_root_certificates(Arc::clone(&self.roots))
            .with_no_client_auth();
        let name = match host {
            Host::Domain(name) => rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|_| DialError::InvalidUrl)?,
            Host::Ipv4(v4) => rustls::pki_types::ServerName::IpAddress(IpAddr::V4(*v4).into()),
            Host::Ipv6(v6) => rustls::pki_types::ServerName::IpAddress(IpAddr::V6(*v6).into()),
        };
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|e| io_error(&e))
    }

    /// GETs `https://<authority>/.well-known/scp` for a `wss` URL over the
    /// same connect site as [`link`](Self::link), following no redirect
    /// (`18-addressability-and-deployment.md` §18.3). The lookup and the GET
    /// run under the request deadline.
    ///
    /// `Ok(None)` for a `ws` URL, whose host serves no domain document, and
    /// for a `3xx` or `404` answer.
    ///
    /// # Errors
    ///
    /// The [`DialError`] of the step that failed, [`DialError::Status`] for
    /// another non-success status, [`DialError::BodyTooLarge`], or
    /// [`DialError::BadResponse`].
    pub async fn well_known(&self, url: &NodeUrl) -> Result<Option<Vec<u8>>, DialError> {
        tokio::time::timeout(self.deadlines.request, async {
            let target = self.judge(url).await?;
            if target.url.scheme() != "wss" {
                return Ok(None);
            }
            self.fetch(&target).await
        })
        .await
        .map_err(|_| DialError::Timeout)?
    }

    async fn fetch(&self, target: &Target) -> Result<Option<Vec<u8>>, DialError> {
        let host = target.url.host_str().ok_or(DialError::InvalidUrl)?;
        let authority = target
            .url
            .port()
            .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
        let tcp = self.connect(target).await?;
        let stream = self.tls(tcp, &target.host).await?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|e| http_error(&e))?;
        let _driver = AbortOnDrop(tokio::spawn(connection));
        let request = hyper::Request::get("/.well-known/scp")
            .header(hyper::header::HOST, authority)
            .header(hyper::header::ACCEPT, "application/json")
            .body(Empty::<Bytes>::new())
            .map_err(|_| DialError::InvalidUrl)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| http_error(&e))?;
        let status = response.status();
        if status.is_redirection() || status == hyper::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(DialError::Status(status.as_u16()));
        }
        let mut body = response.into_body();
        let mut document = Vec::new();
        while let Some(frame) = body.frame().await {
            let Ok(chunk) = frame.map_err(|e| http_error(&e))?.into_data() else {
                continue;
            };
            if document.len().saturating_add(chunk.len()) > WELL_KNOWN_MAX_BYTES {
                return Err(DialError::BodyTooLarge);
            }
            document.extend_from_slice(&chunk);
        }
        Ok(Some(document))
    }
}

/// The [`DialError`] an I/O failure on the dial's stream maps to: `Tls` for
/// a rustls error, `Closed` otherwise.
fn io_error(e: &io::Error) -> DialError {
    if e.get_ref()
        .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some())
    {
        DialError::Tls
    } else {
        DialError::Closed
    }
}

/// The [`DialError`] a failed `.well-known/scp` exchange maps to.
fn http_error(e: &hyper::Error) -> DialError {
    if e.is_timeout() {
        return DialError::Timeout;
    }
    let mut source = std::error::Error::source(e);
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<io::Error>() {
            return io_error(io);
        }
        source = cause.source();
    }
    if e.is_incomplete_message() || e.is_canceled() || e.is_closed() {
        DialError::Closed
    } else {
        DialError::BadResponse
    }
}

/// What the request in flight waits for.
enum Awaiting {
    /// `OK` with the blob id of the published blob.
    Published([u8; 32]),
    /// `OK`.
    Ok,
    /// BLOBs at `routing_id` up to `limit`, then `query_complete`.
    Page {
        routing_id: [u8; 32],
        limit: u32,
        blobs: Vec<ServedBlob>,
    },
    /// `PONG` echoing `ts`.
    Pong(u64),
}

/// The answer the request in flight gets.
enum Answer {
    Published([u8; 32]),
    Ok,
    Page(QueryPage),
    Pong(u64),
}

struct Pending {
    ref_id: Option<String>,
    awaiting: Awaiting,
    reply: oneshot::Sender<Result<Answer, NodeError>>,
}

/// A routing id the link subscribes to. The entry stays until
/// [`NodeLink::unsubscribe`], because the node keeps sending its BLOBs;
/// `events` is `None` once the holder dropped its [`Subscription`] or its
/// buffer overflowed.
struct Subscriber {
    events: Option<mpsc::Sender<Result<SubscriptionEvent, NodeError>>>,
    overflowed: Arc<AtomicBool>,
    /// The SUBSCRIBE's `ref`, which an `ERR` after its `OK` carries.
    ref_id: String,
}

struct Shared {
    pending: StdMutex<Option<Pending>>,
    subscribers: StdMutex<HashMap<[u8; 32], Subscriber>>,
    closed: AtomicBool,
    close: Notify,
}

impl Shared {
    /// Ends the link: the reader stops, fails the request in flight and
    /// ends every subscription.
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.close.notify_one();
    }
}

/// The lock's value, also after a panic poisoned it: every write under
/// these locks is a single assignment, so a poisoned value is whole.
fn locked<T>(mutex: &StdMutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The request in flight. Dropped before its answer (a timeout or a
/// cancelled future), it clears the pending slot, and for a QUERY or a
/// SUBSCRIBE it closes the link: the node may still send that request's
/// BLOBs, which carry no `ref` and cannot be told from a later request's.
struct InFlight<'a> {
    shared: &'a Shared,
    closes_on_abandon: bool,
    answered: bool,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if !self.answered {
            locked(&self.shared.pending).take();
            if self.closes_on_abandon {
                self.shared.close();
            }
        }
    }
}

/// One link to a node (ADR-004): one request at a time, one reader task.
///
/// A BLOB frame carries no `ref`, so the link refuses each state in which a
/// BLOB could belong to two requests: a QUERY at a routing id the link
/// subscribes to is refused with [`NodeError::QueryAtSubscribedRoutingId`],
/// a second SUBSCRIBE of a routing id with [`NodeError::AlreadySubscribed`],
/// and a QUERY or SUBSCRIBE that times out or whose future is dropped closes
/// the link. A caller that needs a subscription and a QUERY at one routing
/// id opens a second link.
pub struct NodeLink {
    sink: Mutex<SplitSink<Socket, Message>>,
    request: Mutex<()>,
    shared: Arc<Shared>,
    next_ref: AtomicU64,
    reader: JoinHandle<()>,
    request_timeout: Duration,
}

impl Drop for NodeLink {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl NodeLink {
    fn start(socket: Socket, request_timeout: Duration) -> Self {
        let (sink, source) = socket.split();
        let shared = Arc::new(Shared {
            pending: StdMutex::new(None),
            subscribers: StdMutex::new(HashMap::new()),
            closed: AtomicBool::new(false),
            close: Notify::new(),
        });
        let reader = tokio::spawn(read(source, Arc::clone(&shared)));
        Self {
            sink: Mutex::new(sink),
            request: Mutex::new(()),
            shared,
            next_ref: AtomicU64::new(1),
            reader,
            request_timeout,
        }
    }

    fn reference(&self) -> String {
        format!("n{}", self.next_ref.fetch_add(1, Ordering::Relaxed))
    }

    fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::SeqCst) || self.reader.is_finished()
    }

    async fn send(&self, msg: &ClientMessage) -> Result<(), NodeError> {
        let bytes = msg.to_bytes().map_err(|_| NodeError::Malformed)?;
        self.sink
            .lock()
            .await
            .send(Message::Binary(bytes))
            .await
            .map_err(|_| NodeError::Closed)
    }

    /// Sends `msg` and waits for the answer `awaiting` names; the caller
    /// holds the request lock.
    async fn exchange(
        &self,
        ref_id: Option<String>,
        msg: ClientMessage,
        awaiting: Awaiting,
    ) -> Result<Answer, NodeError> {
        if self.is_closed() {
            return Err(NodeError::Closed);
        }
        let closes_on_abandon = matches!(
            (&awaiting, &msg),
            (Awaiting::Page { .. }, _) | (_, ClientMessage::Subscribe { .. })
        );
        let (reply, answer) = oneshot::channel();
        *locked(&self.shared.pending) = Some(Pending {
            ref_id,
            awaiting,
            reply,
        });
        let mut in_flight = InFlight {
            shared: &self.shared,
            closes_on_abandon,
            answered: false,
        };
        self.send(&msg).await?;
        let answer = tokio::time::timeout(self.request_timeout, answer)
            .await
            .map_err(|_| NodeError::Timeout)?;
        in_flight.answered = true;
        answer.unwrap_or(Err(NodeError::Closed))
    }

    /// One request at a time.
    async fn request(
        &self,
        ref_id: Option<String>,
        msg: ClientMessage,
        awaiting: Awaiting,
    ) -> Result<Answer, NodeError> {
        let _one = self.request.lock().await;
        self.exchange(ref_id, msg, awaiting).await
    }

    /// Sends a PUBLISH and returns the `blob_id` the node's `OK` names,
    /// which equals SHA-256 of the blob.
    ///
    /// # Errors
    ///
    /// [`NodeError::Refused`] for an `ERR`, [`NodeError::Malformed`] for an
    /// `OK` naming another blob or none, or the link's failure.
    pub async fn publish(&self, publish: Publish) -> Result<[u8; 32], NodeError> {
        let blob_id: [u8; 32] = Sha256::digest(&publish.blob).into();
        let ref_id = self.reference();
        let msg = ClientMessage::Publish {
            ref_id: Some(ref_id.clone()),
            routing_id: publish.routing_id,
            recipient_hint: publish.recipient_hint,
            lifetime: publish.lifetime,
            delete_token_hash: publish.delete_token_hash,
            write_key: publish.write_key,
            blob: publish.blob,
        };
        match self
            .request(Some(ref_id), msg, Awaiting::Published(blob_id))
            .await?
        {
            Answer::Published(id) => Ok(id),
            _ => Err(NodeError::Malformed),
        }
    }

    /// Asks for one QUERY page. A QUERY that times out or whose future is
    /// dropped closes the link.
    ///
    /// # Errors
    ///
    /// [`NodeError::QueryAtSubscribedRoutingId`] when the link subscribes to
    /// the routing id (nothing is sent), [`NodeError::CountMismatch`] when
    /// `query_complete`'s `count` differs from the BLOBs sent,
    /// [`NodeError::Malformed`] for a BLOB that fails its checks or for more
    /// BLOBs than the limit, [`NodeError::Refused`] for an `ERR`, or the
    /// link's failure.
    pub async fn query_page(&self, query: Query) -> Result<QueryPage, NodeError> {
        let _one = self.request.lock().await;
        if locked(&self.shared.subscribers).contains_key(&query.routing_id) {
            return Err(NodeError::QueryAtSubscribedRoutingId);
        }
        let ref_id = self.reference();
        let limit = query
            .limit
            .unwrap_or(DEFAULT_QUERY_LIMIT)
            .min(MAX_QUERY_LIMIT);
        let msg = ClientMessage::Query {
            ref_id: Some(ref_id.clone()),
            routing_id: query.routing_id,
            since: query.since,
            after_blob: query.after_blob,
            limit: query.limit,
        };
        let awaiting = Awaiting::Page {
            routing_id: query.routing_id,
            limit,
            blobs: Vec::new(),
        };
        match self.exchange(Some(ref_id), msg, awaiting).await? {
            Answer::Page(page) => Ok(page),
            _ => Err(NodeError::Malformed),
        }
    }

    /// Subscribes to `routing_id`, with a backfill from `since` when given.
    /// A SUBSCRIBE that times out or whose future is dropped closes the link.
    ///
    /// # Errors
    ///
    /// [`NodeError::AlreadySubscribed`] when the link holds the routing id
    /// (nothing is sent), [`NodeError::Refused`] for an `ERR`, or the link's
    /// failure.
    pub async fn subscribe(
        &self,
        routing_id: [u8; 32],
        since: Option<u64>,
    ) -> Result<Subscription, NodeError> {
        let _one = self.request.lock().await;
        let ref_id = self.reference();
        let (tx, events) = mpsc::channel(SUBSCRIPTION_BUFFER);
        let overflowed = Arc::new(AtomicBool::new(false));
        {
            let mut subscribers = locked(&self.shared.subscribers);
            if subscribers.contains_key(&routing_id) {
                return Err(NodeError::AlreadySubscribed);
            }
            // Held before the SUBSCRIBE goes out: the backfill follows the
            // node's `OK` at once.
            subscribers.insert(
                routing_id,
                Subscriber {
                    events: Some(tx),
                    overflowed: Arc::clone(&overflowed),
                    ref_id: ref_id.clone(),
                },
            );
        }
        let msg = ClientMessage::Subscribe {
            ref_id: Some(ref_id.clone()),
            routing_id,
            since,
        };
        match self.exchange(Some(ref_id), msg, Awaiting::Ok).await {
            Ok(Answer::Ok) => Ok(Subscription {
                routing_id,
                events,
                overflowed,
            }),
            outcome => {
                locked(&self.shared.subscribers).remove(&routing_id);
                match outcome {
                    Err(e) => Err(e),
                    Ok(_) => Err(NodeError::Malformed),
                }
            }
        }
    }

    /// Ends the subscription to `routing_id` and releases the routing id.
    ///
    /// # Errors
    ///
    /// [`NodeError::Refused`] for an `ERR`, or the link's failure.
    pub async fn unsubscribe(&self, routing_id: [u8; 32]) -> Result<(), NodeError> {
        let _one = self.request.lock().await;
        let ref_id = self.reference();
        let msg = ClientMessage::Unsubscribe {
            ref_id: Some(ref_id.clone()),
            routing_id,
        };
        let outcome = self.exchange(Some(ref_id), msg, Awaiting::Ok).await;
        locked(&self.shared.subscribers).remove(&routing_id);
        match outcome? {
            Answer::Ok => Ok(()),
            _ => Err(NodeError::Malformed),
        }
    }

    /// Sends a DELETE under `proof`.
    ///
    /// # Errors
    ///
    /// [`NodeError::Refused`] for an `ERR` (`4043` when no claim or guard
    /// matched), or the link's failure.
    pub async fn delete(&self, proof: DeleteProof) -> Result<(), NodeError> {
        let ref_id = self.reference();
        let msg = ClientMessage::Delete {
            ref_id: Some(ref_id.clone()),
            proof,
        };
        match self.request(Some(ref_id), msg, Awaiting::Ok).await? {
            Answer::Ok => Ok(()),
            _ => Err(NodeError::Malformed),
        }
    }

    /// Sends an ACK, which the node does not answer.
    ///
    /// # Errors
    ///
    /// [`NodeError::Closed`] when the link closed.
    pub async fn ack(&self, blob_id: [u8; 32]) -> Result<(), NodeError> {
        if self.is_closed() {
            return Err(NodeError::Closed);
        }
        self.send(&ClientMessage::Ack { blob_id }).await
    }

    /// Sends a PING and returns the `ts` the node's `PONG` echoes; a `PONG`
    /// with another `ts` is dropped.
    ///
    /// # Errors
    ///
    /// The link's failure.
    pub async fn ping(&self) -> Result<u64, NodeError> {
        let ts = self.next_ref.fetch_add(1, Ordering::Relaxed);
        match self
            .request(None, ClientMessage::Ping { ts }, Awaiting::Pong(ts))
            .await?
        {
            Answer::Pong(ts) => Ok(ts),
            _ => Err(NodeError::Malformed),
        }
    }
}

/// `SHA-256(blob) == blob_id` and the blob fits ADR-004's `MAX_BLOB_SIZE`.
fn intact(blob_id: &[u8; 32], blob: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(blob).into();
    blob.len() <= MAX_BLOB_SIZE && &digest == blob_id
}

/// The link's one reader: routes each node frame to the request in flight
/// or to a subscription, never waiting on either, and ends the link on a
/// frame that does not decode or when the link closes.
async fn read(mut source: SplitStream<Socket>, shared: Arc<Shared>) {
    loop {
        let frame = tokio::select! {
            frame = source.next() => frame,
            () = shared.close.notified() => break,
        };
        let bytes = match frame {
            Some(Ok(Message::Binary(bytes))) => bytes,
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            Some(Ok(Message::Text(_))) => {
                fail_pending(&shared, NodeError::Malformed);
                break;
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
        };
        let Ok(msg) = RelayMessage::from_bytes(&bytes) else {
            fail_pending(&shared, NodeError::Malformed);
            break;
        };
        route(&shared, msg);
    }
    shared.closed.store(true, Ordering::SeqCst);
    fail_pending(&shared, NodeError::Closed);
    locked(&shared.subscribers).clear();
}

fn fail_pending(shared: &Shared, error: NodeError) {
    let taken = locked(&shared.pending).take();
    if let Some(pending) = taken {
        let _ = pending.reply.send(Err(error));
    }
}

/// Whether `ref_id` answers the request in flight: equal refs, or an `ERR`
/// without a ref, which the node sends for a frame it could not decode.
fn answers(pending: &Pending, ref_id: Option<&String>) -> bool {
    ref_id.is_none() || ref_id == pending.ref_id.as_ref()
}

fn route(shared: &Shared, msg: RelayMessage) {
    match msg {
        RelayMessage::Blob {
            routing_id,
            blob_id,
            stored_at,
            blob,
            ..
        } => {
            let served = ServedBlob {
                blob_id,
                stored_at,
                blob,
            };
            route_blob(shared, routing_id, served);
        }
        // Routed by the routing id it carries, whatever its `ref`.
        RelayMessage::Event {
            event: NodeEvent::BackfillComplete { routing_id },
            ..
        } => deliver(shared, &routing_id, Ok(SubscriptionEvent::BackfillComplete)),
        RelayMessage::Event {
            ref_id,
            event: NodeEvent::QueryComplete { count },
        } => {
            let taken = locked(&shared.pending)
                .take_if(|p| ref_id.is_some() && answers(p, ref_id.as_ref()));
            let Some(pending) = taken else {
                return;
            };
            let answer = match pending.awaiting {
                Awaiting::Page { blobs, .. } => {
                    let served = u32::try_from(blobs.len()).unwrap_or(u32::MAX);
                    if served == count {
                        Ok(Answer::Page(QueryPage { blobs, count }))
                    } else {
                        Err(NodeError::CountMismatch { served, count })
                    }
                }
                _ => Err(NodeError::Malformed),
            };
            let _ = pending.reply.send(answer);
        }
        RelayMessage::Ok { ref_id, blob_id } => {
            let taken = locked(&shared.pending)
                .take_if(|p| ref_id.is_some() && answers(p, ref_id.as_ref()));
            let Some(pending) = taken else {
                return;
            };
            let answer = match (pending.awaiting, blob_id) {
                (Awaiting::Published(expected), Some(id)) if id == expected => {
                    Ok(Answer::Published(id))
                }
                (Awaiting::Ok, _) => Ok(Answer::Ok),
                _ => Err(NodeError::Malformed),
            };
            let _ = pending.reply.send(answer);
        }
        RelayMessage::Err { ref_id, code, .. } => route_err(shared, ref_id, code),
        RelayMessage::Pong { ts } => {
            let taken = locked(&shared.pending)
                .take_if(|p| matches!(p.awaiting, Awaiting::Pong(sent) if sent == ts));
            if let Some(pending) = taken {
                let _ = pending.reply.send(Ok(Answer::Pong(ts)));
            }
        }
        // The bridge frames belong to another client.
        RelayMessage::BridgeSessionOpen { .. }
        | RelayMessage::BridgeData { .. }
        | RelayMessage::BridgeSessionCredit { .. }
        | RelayMessage::BridgeSessionClose { .. } => {}
    }
}

/// An `ERR` answers the request in flight when its `ref` does; otherwise
/// one carrying a live SUBSCRIBE's `ref` reaches that subscription.
fn route_err(shared: &Shared, ref_id: Option<String>, code: u16) {
    let taken = locked(&shared.pending).take_if(|p| answers(p, ref_id.as_ref()));
    if let Some(pending) = taken {
        let _ = pending.reply.send(Err(NodeError::Refused { code }));
        return;
    }
    let Some(ref_id) = ref_id else {
        return;
    };
    let subscribed = locked(&shared.subscribers)
        .iter()
        .find(|(_, subscriber)| subscriber.ref_id == ref_id)
        .map(|(routing_id, _)| *routing_id);
    if let Some(routing_id) = subscribed {
        deliver(shared, &routing_id, Err(NodeError::Refused { code }));
    }
}

/// Hands a BLOB to the QUERY in flight at its routing id, or else to the
/// subscription there. The link holds no subscription at a routing id a
/// QUERY is in flight for (see [`NodeLink`]).
fn route_blob(shared: &Shared, routing_id: [u8; 32], served: ServedBlob) {
    let intact = intact(&served.blob_id, &served.blob);
    let mut pending = locked(&shared.pending);
    if let Some(Pending {
        awaiting:
            Awaiting::Page {
                routing_id: queried,
                limit,
                blobs,
            },
        ..
    }) = pending.as_mut()
        && *queried == routing_id
    {
        if !intact || u32::try_from(blobs.len()).map_or(true, |held| held >= *limit) {
            if let Some(pending) = pending.take() {
                let _ = pending.reply.send(Err(NodeError::Malformed));
            }
        } else {
            blobs.push(served);
        }
        return;
    }
    drop(pending);
    let event = if intact {
        Ok(SubscriptionEvent::Blob(served))
    } else {
        Err(NodeError::Malformed)
    };
    deliver(shared, &routing_id, event);
}

/// Hands `event` to the subscription at `routing_id` without waiting. A
/// full buffer ends the subscription with [`NodeError::SubscriptionOverflow`],
/// and a dropped holder ends it; the routing id stays held either way.
fn deliver(shared: &Shared, routing_id: &[u8; 32], event: Result<SubscriptionEvent, NodeError>) {
    let mut subscribers = locked(&shared.subscribers);
    let Some(subscriber) = subscribers.get_mut(routing_id) else {
        return;
    };
    let Some(events) = &subscriber.events else {
        return;
    };
    match events.try_send(event) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            subscriber.overflowed.store(true, Ordering::SeqCst);
            subscriber.events = None;
        }
        Err(TrySendError::Closed(_)) => subscriber.events = None,
    }
    drop(subscribers);
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;
    use std::sync::atomic::AtomicUsize;

    use scp_relay_client::PublishTtl;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

    /// A public unicast address no test dials: the connector seam records it.
    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    /// Answers the `n`th lookup with `answers[n]`, repeating the last.
    struct ScriptedResolver {
        answers: Vec<Vec<IpAddr>>,
        calls: AtomicUsize,
    }

    impl ScriptedResolver {
        fn new(answers: Vec<Vec<IpAddr>>) -> Arc<Self> {
            Arc::new(Self {
                answers,
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl NameResolver for ScriptedResolver {
        fn lookup(&self, _host: &str) -> BoxFuture<'_, Result<Vec<IpAddr>, io::ErrorKind>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self
                .answers
                .get(n)
                .or_else(|| self.answers.last())
                .cloned()
                .ok_or(io::ErrorKind::NotFound);
            Box::pin(async move { answer })
        }
    }

    /// Records each address a dial connects to. With no `forward` it
    /// connects nowhere; with one, it refuses each address in `refuse` and
    /// connects every other to `forward`.
    #[derive(Default)]
    struct RecordingConnector {
        seen: std::sync::Mutex<Vec<SocketAddr>>,
        forward: Option<SocketAddr>,
        refuse: Vec<SocketAddr>,
    }

    impl RecordingConnector {
        fn seen(&self) -> Vec<SocketAddr> {
            self.seen.lock().map_or_default(|seen| seen.clone())
        }
    }

    impl Connector for RecordingConnector {
        fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(addr);
            }
            match self.forward {
                Some(to) if !self.refuse.contains(&addr) => Box::pin(TcpStream::connect(to)),
                _ => Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) }),
            }
        }
    }

    fn url(text: &str) -> Result<NodeUrl, Box<dyn std::error::Error + Send + Sync>> {
        Ok(NodeUrl::new(text)?)
    }

    fn recording(
        configured: Vec<NodeUrl>,
        resolver: Arc<dyn NameResolver>,
    ) -> (NodeClient, Arc<RecordingConnector>) {
        let connector = Arc::new(RecordingConnector::default());
        let mut client = NodeClient::new(NodeClientConfig {
            configured,
            resolver,
        });
        client.connector = Arc::clone(&connector) as Arc<dyn Connector>;
        (client, connector)
    }

    fn unconfigured() -> (NodeClient, Arc<RecordingConnector>) {
        recording(Vec::new(), ScriptedResolver::new(Vec::new()))
    }

    async fn refusal(
        client: &NodeClient,
        text: &str,
    ) -> Result<DialError, Box<dyn std::error::Error + Send + Sync>> {
        match client.link(&url(text)?).await {
            Ok(_) => Err(format!("{text} connected").into()),
            Err(e) => Ok(e),
        }
    }

    /// Nothing connects to `listener` within a short wait.
    async fn no_accept(listener: &TcpListener) -> bool {
        tokio::time::timeout(Duration::from_millis(200), listener.accept())
            .await
            .is_err()
    }

    async fn loopback() -> Result<(TcpListener, u16), io::Error> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        Ok((listener, port))
    }

    #[tokio::test]
    async fn dial_refuses_ipv4_loopback() -> TestResult {
        let (listener, port) = loopback().await?;
        let client = NodeClient::new(NodeClientConfig {
            configured: Vec::new(),
            resolver: Arc::new(SystemResolver::new()),
        });
        let refused = refusal(&client, &format!("ws://127.0.0.1:{port}/scp/v1")).await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert!(no_accept(&listener).await, "the node saw a connection");
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_link_local() -> TestResult {
        let (client, connector) = unconfigured();
        let refused = refusal(&client, "ws://169.254.169.254/latest/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_rfc1918() -> TestResult {
        let (client, connector) = unconfigured();
        let refused = refusal(&client, "ws://10.0.0.5:8080/admin/purge/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        Ok(())
    }

    /// An IPv4-mapped loopback literal has no node URL (`09-security-model.md`
    /// §9.18.2 step 5), so no dial can name it; the NAT64 spelling of
    /// loopback, which has one, is refused at dial time.
    #[tokio::test]
    async fn dial_refuses_ipv4_mapped_loopback() -> TestResult {
        assert!(matches!(
            NodeUrl::new("ws://[::ffff:127.0.0.1]/scp/v1"),
            Err(scp_did::DidError::InvalidNodeUrl {
                reason: scp_did::NodeEntryUrlError::Canonical(
                    scp_did::NodeUrlError::Ipv4MappedHost
                ),
                ..
            })
        ));
        let (client, connector) = unconfigured();
        let refused = refusal(&client, "ws://[64:ff9b::7f00:1]/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_ipv6_loopback() -> TestResult {
        let (client, connector) = unconfigured();
        let refused = refusal(&client, "ws://[::1]:2375/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_name_resolving_to_loopback() -> TestResult {
        let resolver = ScriptedResolver::new(vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]]);
        let (client, connector) =
            recording(Vec::new(), Arc::clone(&resolver) as Arc<dyn NameResolver>);
        let refused = refusal(&client, "wss://evil.example/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(resolver.calls(), 1);
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_name_with_any_refused_address() -> TestResult {
        let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let resolver = ScriptedResolver::new(vec![vec![PUBLIC, private]]);
        let (client, connector) = recording(Vec::new(), resolver);
        let refused = refusal(&client, "wss://mixed.example/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        Ok(())
    }

    /// The connect goes to the address the check judged: a resolver that
    /// answers a private address to a second lookup is never asked again.
    #[tokio::test]
    async fn dial_connects_to_the_judged_address() -> TestResult {
        let private = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let resolver = ScriptedResolver::new(vec![vec![PUBLIC], vec![private]]);
        let (client, connector) =
            recording(Vec::new(), Arc::clone(&resolver) as Arc<dyn NameResolver>);
        let failed = refusal(&client, "wss://public.example/scp/v1").await?;
        assert_eq!(failed, DialError::Connect(io::ErrorKind::ConnectionRefused));
        assert_eq!(connector.seen(), vec![SocketAddr::new(PUBLIC, 443)]);
        assert_eq!(resolver.calls(), 1);
        Ok(())
    }

    /// An address under a NAT64 network-specific prefix is judged as the
    /// IPv6 address it is: documentation space and the RFC 8215 local-use
    /// prefix are refused whatever IPv4 address they embed, and a global
    /// unicast address passes though its low 32 bits read as `10.0.0.5`.
    #[tokio::test]
    async fn dial_judges_nsp_address_as_ipv6() -> TestResult {
        let doc_private = IpAddr::V6(Ipv6Addr::from_str("2001:db8:64::a00:5")?);
        let doc_public = IpAddr::V6(Ipv6Addr::from_str("2001:db8:64::808:808")?);
        let global_private = IpAddr::V6(Ipv6Addr::from_str("2a00:1450:4001:64::a00:5")?);
        for refused in [doc_private, doc_public] {
            let (client, connector) =
                recording(Vec::new(), ScriptedResolver::new(vec![vec![refused]]));
            assert_eq!(
                refusal(&client, "wss://nsp.example/scp/v1").await?,
                DialError::Refused(AddressRefusal::NotGloballyReachable),
                "{refused}"
            );
            assert_eq!(connector.seen(), [] as [SocketAddr; 0]);
        }
        let (client, connector) = unconfigured();
        assert_eq!(
            refusal(&client, "ws://[64:ff9b:1::a00:5]/scp/v1").await?,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen(), [] as [SocketAddr; 0]);

        let (client, connector) = recording(
            Vec::new(),
            ScriptedResolver::new(vec![vec![global_private]]),
        );
        assert_eq!(
            refusal(&client, "wss://nsp.example/scp/v1").await?,
            DialError::Connect(io::ErrorKind::ConnectionRefused)
        );
        assert_eq!(connector.seen(), vec![SocketAddr::new(global_private, 443)]);
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_each_class() -> TestResult {
        for (text, expected) in [
            (
                "ws://[fe80::1]/scp/v1",
                AddressRefusal::NotGloballyReachable,
            ),
            (
                "ws://[fc00::1]/scp/v1",
                AddressRefusal::NotGloballyReachable,
            ),
            ("ws://224.0.0.1/scp/v1", AddressRefusal::Multicast),
            ("ws://0.0.0.0/scp/v1", AddressRefusal::Unspecified),
            ("ws://[2002:7f00:1::]/scp/v1", AddressRefusal::SixToFour),
            (
                "ws://192.88.99.1/scp/v1",
                AddressRefusal::ReachabilityUndefined,
            ),
            (
                "ws://[4000::1]/scp/v1",
                AddressRefusal::OutsideGlobalUnicast,
            ),
            (
                "ws://[64:ff9b::7f00:1]/scp/v1",
                AddressRefusal::NotGloballyReachable,
            ),
        ] {
            let (client, connector) = unconfigured();
            assert_eq!(
                refusal(&client, text).await?,
                DialError::Refused(expected),
                "{text}"
            );
            assert!(connector.seen().is_empty(), "{text}");
        }
        Ok(())
    }

    /// A node server on loopback, which only a configured URL reaches.
    async fn loopback_node() -> Result<
        (NodeUrl, crate::native::server::ShutdownHandle),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        use crate::native::server::{RelayConfig, RelayServer};
        use crate::native::storage::BlobStorageBackend;
        let config = RelayConfig {
            bind_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            delivery_jitter_ms: 0,
            ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
        };
        let server = RelayServer::new(config, Arc::new(BlobStorageBackend::in_memory()));
        let (handle, addr) = server.start().await?;
        Ok((url(&format!("ws://{addr}/scp/v1"))?, handle))
    }

    fn configured_client(urls: Vec<NodeUrl>) -> NodeClient {
        NodeClient::new(NodeClientConfig {
            configured: urls,
            resolver: Arc::new(SystemResolver::new()),
        })
    }

    /// A configured loopback URL connects; the link answers PING and serves
    /// a published blob in a page whose count matches.
    #[tokio::test]
    async fn configured_loopback_url_connects() -> TestResult {
        let (node, handle) = loopback_node().await?;
        let client = configured_client(vec![node.clone()]);
        let link = client.link(&node).await?;
        let ts = link.ping().await?;
        assert!(ts > 0);

        let routing_id = [0x31; 32];
        let blob = b"configured".to_vec();
        let blob_id = link
            .publish(Publish {
                routing_id,
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(PublishTtl::of::<3600>()),
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
                blob: blob.clone(),
            })
            .await?;
        let expected: [u8; 32] = Sha256::digest(&blob).into();
        assert_eq!(blob_id, expected);
        let page = link
            .query_page(Query {
                routing_id,
                since: None,
                after_blob: None,
                limit: None,
            })
            .await?;
        assert_eq!(page.count, 1);
        assert_eq!(page.blobs.len(), 1);
        assert_eq!(page.blobs[0].blob, blob);
        handle.shutdown();
        Ok(())
    }

    /// Only a URL whose canonical form equals a configured one skips the
    /// refusal: the host with one trailing dot is that URL (§9.18.2 step 5),
    /// and the same host on another port is judged.
    #[tokio::test]
    async fn configured_exemption_is_exact_canonical_equality() -> TestResult {
        let configured = url("wss://node.example/scp/v1")?;
        assert_eq!(url("wss://node.example./scp/v1")?, configured);
        let resolver = ScriptedResolver::new(vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]]);
        let (client, connector) = recording(vec![configured.clone()], resolver);
        assert_eq!(
            refusal(&client, configured.as_str()).await?,
            DialError::Connect(io::ErrorKind::ConnectionRefused)
        );
        assert_eq!(
            connector.seen(),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 443))]
        );
        assert_eq!(
            refusal(&client, "wss://node.example:8443/scp/v1").await?,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert_eq!(connector.seen().len(), 1);
        Ok(())
    }

    /// Answers the first request on `listener` with `302` to `location`.
    fn redirect_once(listener: TcpListener, location: String) -> JoinHandle<()> {
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        })
    }

    #[tokio::test]
    async fn upgrade_redirect_not_followed() -> TestResult {
        let (first, first_port) = loopback().await?;
        let (second, second_port) = loopback().await?;
        let node = url(&format!("ws://127.0.0.1:{first_port}/scp/v1"))?;
        let target = format!("ws://127.0.0.1:{second_port}/scp/v1");
        let client = configured_client(vec![node.clone(), url(&target)?]);
        let server = redirect_once(first, target);
        assert!(matches!(
            client.link(&node).await,
            Err(DialError::Handshake)
        ));
        assert!(no_accept(&second).await, "the redirect was followed");
        server.abort();
        Ok(())
    }

    /// `.well-known/scp` answering `302` is no document, and the client
    /// fetches nothing else.
    #[tokio::test]
    async fn well_known_redirect_not_followed() -> TestResult {
        use tokio_rustls::rustls;
        let (first, first_port) = loopback().await?;
        let (second, second_port) = loopback().await?;
        let cert = rcgen::generate_simple_self_signed(vec!["node.example".to_owned()])?;
        let server_config = crate::tls::node_server_builder()?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
            )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let location = format!("https://node.example:{second_port}/.well-known/scp");
        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = first.accept().await
                && let Ok(mut stream) = acceptor.accept(tcp).await
            {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        let node = url(&format!("wss://node.example:{first_port}/scp/v1"))?;
        let mut client = NodeClient::new(NodeClientConfig {
            configured: vec![
                node.clone(),
                url(&format!("wss://node.example:{second_port}/scp/v1"))?,
            ],
            resolver: ScriptedResolver::new(vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]]),
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        client.roots = Arc::new(roots);
        assert_eq!(client.well_known(&node).await, Ok(None));
        assert!(no_accept(&second).await, "the redirect was followed");
        server.abort();
        Ok(())
    }

    /// A node that answers each QUERY with `answer`'s frames.
    async fn scripted_node(
        answer: fn(&ClientMessage) -> Vec<RelayMessage>,
    ) -> Result<(NodeUrl, JoinHandle<()>), Box<dyn std::error::Error + Send + Sync>> {
        let (listener, port) = loopback().await?;
        let task = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut socket) = tokio_tungstenite::accept_async(tcp).await else {
                return;
            };
            while let Some(Ok(Message::Binary(bytes))) = socket.next().await {
                let Ok(msg) = ClientMessage::from_bytes(&bytes) else {
                    return;
                };
                for reply in answer(&msg) {
                    let Ok(bytes) = reply.to_bytes() else { return };
                    if socket.send(Message::Binary(bytes)).await.is_err() {
                        return;
                    }
                }
            }
        });
        Ok((url(&format!("ws://127.0.0.1:{port}/scp/v1"))?, task))
    }

    fn query_ref(msg: &ClientMessage) -> Option<(Option<String>, [u8; 32])> {
        match msg {
            ClientMessage::Query {
                ref_id, routing_id, ..
            } => Some((ref_id.clone(), *routing_id)),
            _ => None,
        }
    }

    fn blob(routing_id: [u8; 32], blob_id: [u8; 32], bytes: &[u8]) -> RelayMessage {
        RelayMessage::Blob {
            routing_id,
            blob_id,
            recipient_hint: None,
            blob_ttl: Some(60),
            stored_at: 1,
            blob: bytes.to_vec(),
        }
    }

    async fn first_page(
        node: &NodeUrl,
    ) -> Result<Result<QueryPage, NodeError>, Box<dyn std::error::Error + Send + Sync>> {
        let link = configured_client(vec![node.clone()]).link(node).await?;
        Ok(link
            .query_page(Query {
                routing_id: [0x34; 32],
                since: None,
                after_blob: None,
                limit: Some(10),
            })
            .await)
    }

    #[tokio::test]
    async fn query_blob_id_checked() -> TestResult {
        let (node, task) = scripted_node(|msg| {
            let Some((ref_id, routing_id)) = query_ref(msg) else {
                return Vec::new();
            };
            vec![
                blob(routing_id, [0; 32], b"not this id"),
                RelayMessage::Event {
                    ref_id,
                    event: NodeEvent::QueryComplete { count: 1 },
                },
            ]
        })
        .await?;
        assert_eq!(first_page(&node).await?, Err(NodeError::Malformed));
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn query_count_mismatch_named() -> TestResult {
        let (node, task) = scripted_node(|msg| {
            let Some((ref_id, routing_id)) = query_ref(msg) else {
                return Vec::new();
            };
            let bytes = b"one blob";
            let blob_id: [u8; 32] = Sha256::digest(bytes).into();
            vec![
                blob(routing_id, blob_id, bytes),
                RelayMessage::Event {
                    ref_id,
                    event: NodeEvent::QueryComplete { count: 2 },
                },
            ]
        })
        .await?;
        assert_eq!(
            first_page(&node).await?,
            Err(NodeError::CountMismatch {
                served: 1,
                count: 2
            })
        );
        task.abort();
        Ok(())
    }

    /// An `OK` to a PUBLISH that names another blob is malformed.
    #[tokio::test]
    async fn publish_ok_blob_id_checked() -> TestResult {
        let (node, task) = scripted_node(|msg| match msg {
            ClientMessage::Publish { ref_id, .. } => vec![RelayMessage::Ok {
                ref_id: ref_id.clone(),
                blob_id: Some([0; 32]),
            }],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let published = link
            .publish(Publish {
                routing_id: [0x35; 32],
                recipient_hint: None,
                lifetime: BlobLifetime::Ttl(PublishTtl::of::<60>()),
                delete_token_hash: Some([0xDC; 32]),
                write_key: None,
                blob: b"published".to_vec(),
            })
            .await;
        assert_eq!(published, Err(NodeError::Malformed));
        task.abort();
        Ok(())
    }

    // ---- helpers for the link and the one connect site ----

    /// What a scripted node does for one frame it read.
    enum Step {
        Frame(RelayMessage),
        Pause(Duration),
    }

    /// A node that answers each frame with `answer`'s steps.
    async fn scripted_steps<F>(
        answer: F,
    ) -> Result<(NodeUrl, JoinHandle<()>), Box<dyn std::error::Error + Send + Sync>>
    where
        F: Fn(&ClientMessage) -> Vec<Step> + Send + 'static,
    {
        let (listener, port) = loopback().await?;
        let task = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut socket) = tokio_tungstenite::accept_async(tcp).await else {
                return;
            };
            while let Some(Ok(Message::Binary(bytes))) = socket.next().await {
                let Ok(msg) = ClientMessage::from_bytes(&bytes) else {
                    return;
                };
                for step in answer(&msg) {
                    match step {
                        Step::Pause(wait) => tokio::time::sleep(wait).await,
                        Step::Frame(reply) => {
                            let Ok(bytes) = reply.to_bytes() else { return };
                            if socket.send(Message::Binary(bytes)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        });
        Ok((url(&format!("ws://127.0.0.1:{port}/scp/v1"))?, task))
    }

    fn ok_to(ref_id: Option<&String>) -> Step {
        Step::Frame(RelayMessage::Ok {
            ref_id: ref_id.cloned(),
            blob_id: None,
        })
    }

    fn intact_blob(routing_id: [u8; 32], bytes: &[u8]) -> RelayMessage {
        blob(routing_id, Sha256::digest(bytes).into(), bytes)
    }

    fn short_deadlines(client: &mut NodeClient, request: Duration) {
        client.deadlines = Deadlines {
            dial: Duration::from_secs(5),
            request,
        };
    }

    fn ttl_publish(routing_id: [u8; 32], bytes: &[u8]) -> Publish {
        Publish {
            routing_id,
            recipient_hint: None,
            lifetime: BlobLifetime::Ttl(PublishTtl::of::<3600>()),
            delete_token_hash: Some([0xDC; 32]),
            write_key: None,
            blob: bytes.to_vec(),
        }
    }

    fn page_at(routing_id: [u8; 32]) -> Query {
        Query {
            routing_id,
            since: None,
            after_blob: None,
            limit: None,
        }
    }

    /// The next subscription event within two seconds.
    async fn next_event(
        subscription: &mut Subscription,
    ) -> Result<Option<Result<SubscriptionEvent, NodeError>>, tokio::time::error::Elapsed> {
        tokio::time::timeout(Duration::from_secs(2), subscription.next()).await
    }

    /// A self-signed certificate for `name` and the root store that trusts it.
    fn test_cert(
        name: &str,
    ) -> Result<
        (rcgen::CertifiedKey, rustls::RootCertStore),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()])?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone())?;
        Ok((cert, roots))
    }

    fn acceptor(
        cert: &rcgen::CertifiedKey,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<tokio_rustls::TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
        // A node's one group, under the versions the test picks.
        let config =
            crate::tls::testing::server_builder(vec![crate::tls::X25519MLKEM768], versions)?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
                )?;
        Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
    }

    /// Accepts TLS connections on `listener`, answering a WebSocket upgrade
    /// and serving `document` at `/.well-known/scp`.
    fn tls_node(
        listener: TcpListener,
        acceptor: tokio_rustls::TlsAcceptor,
        document: &'static [u8],
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = [0u8; 4];
                    let Ok(_) = stream.read_exact(&mut head).await else {
                        return;
                    };
                    // `GET /.well-known/scp` and `GET /scp/v1` share the
                    // method; peek the path's first byte after it.
                    let mut next = [0u8; 2];
                    let Ok(_) = stream.read_exact(&mut next).await else {
                        return;
                    };
                    if &next == b"/." {
                        let mut rest = [0u8; 2048];
                        let _ = stream.read(&mut rest).await;
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            document.len()
                        );
                        let _ = stream.write_all(reply.as_bytes()).await;
                        let _ = stream.write_all(document).await;
                        let _ = stream.shutdown().await;
                    } else {
                        let replay = Prefixed {
                            prefix: [head.as_slice(), next.as_slice()].concat(),
                            inner: stream,
                        };
                        let Ok(mut socket) = tokio_tungstenite::accept_async(replay).await else {
                            return;
                        };
                        while let Some(Ok(_)) = socket.next().await {}
                    }
                });
            }
        })
    }

    /// A stream that yields `prefix` before `inner`'s bytes.
    struct Prefixed<S> {
        prefix: Vec<u8>,
        inner: S,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            if !self.prefix.is_empty() {
                let n = self.prefix.len().min(buf.remaining());
                let taken: Vec<u8> = self.prefix.drain(..n).collect();
                buf.put_slice(&taken);
                return std::task::Poll::Ready(Ok(()));
            }
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// A client for `wss://<name>` URLs that resolves every name to
    /// loopback and trusts `roots`.
    fn tls_client(configured: Vec<NodeUrl>, roots: rustls::RootCertStore) -> NodeClient {
        let mut client = NodeClient::new(NodeClientConfig {
            configured,
            resolver: ScriptedResolver::new(vec![vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]]),
        });
        client.roots = Arc::new(roots);
        client
    }

    // ---- E1: one connect site, TLS 1.3 only, no proxy ----

    /// The environment variable that marks the child run of
    /// `well_known_ignores_proxy_variables`.
    const PROXY_CHILD: &str = "SCP_NODE_CLIENT_PROXY_CHILD";

    /// With every proxy variable pointing at a listener that records its
    /// accepts, the GET reaches the node's own listener and the proxy sees
    /// no connection. The variables are set on a child run of this test,
    /// because this crate forbids the `unsafe` that `set_var` needs.
    #[tokio::test]
    async fn well_known_ignores_proxy_variables() -> TestResult {
        if std::env::var_os(PROXY_CHILD).is_some() {
            let (listener, port) = loopback().await?;
            let (cert, roots) = test_cert("node.example")?;
            let server = tls_node(
                listener,
                acceptor(&cert, &[&rustls::version::TLS13])?,
                b"doc",
            );
            let node = url(&format!("wss://node.example:{port}/scp/v1"))?;
            let client = tls_client(vec![node.clone()], roots);
            assert_eq!(client.well_known(&node).await, Ok(Some(b"doc".to_vec())));
            server.abort();
            return Ok(());
        }
        let (proxy, proxy_port) = loopback().await?;
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let mut child = tokio::process::Command::new(std::env::current_exe()?);
        child
            .args([
                "--exact",
                "native::node_client::tests::well_known_ignores_proxy_variables",
                "--test-threads=1",
            ])
            .env(PROXY_CHILD, "1");
        for name in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            child.env(name, &proxy_url);
        }
        child.env_remove("NO_PROXY").env_remove("no_proxy");
        let run = child.output();
        tokio::pin!(run);
        let output = tokio::select! {
            output = &mut run => output?,
            accepted = proxy.accept() => {
                return Err(format!("the proxy saw a connection: {:?}", accepted.map(|(_, a)| a)).into());
            }
        };
        assert!(
            output.status.success(),
            "the child run failed: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("1 passed"),
            "the child ran no test: {stdout}"
        );
        assert!(no_accept(&proxy).await, "the proxy saw a connection");
        Ok(())
    }

    /// A node offering only TLS 1.2 is refused, for the GET and the link.
    #[tokio::test]
    async fn tls12_node_is_refused() -> TestResult {
        let (listener, port) = loopback().await?;
        let (cert, roots) = test_cert("node.example")?;
        let server = tls_node(
            listener,
            acceptor(&cert, &[&rustls::version::TLS12])?,
            b"doc",
        );
        let node = url(&format!("wss://node.example:{port}/scp/v1"))?;
        let client = tls_client(vec![node.clone()], roots);
        assert_eq!(client.well_known(&node).await, Err(DialError::Tls));
        assert!(matches!(client.link(&node).await, Err(DialError::Tls)));
        server.abort();
        Ok(())
    }

    /// The control for the two tests above: TLS 1.3 under the test root
    /// serves the document and opens the link.
    #[tokio::test]
    async fn tls13_node_serves_its_document_and_link() -> TestResult {
        let (listener, port) = loopback().await?;
        let (cert, roots) = test_cert("node.example")?;
        let server = tls_node(
            listener,
            acceptor(&cert, &[&rustls::version::TLS13])?,
            b"doc",
        );
        let node = url(&format!("wss://node.example:{port}/scp/v1"))?;
        let client = tls_client(vec![node.clone()], roots);
        assert_eq!(client.well_known(&node).await, Ok(Some(b"doc".to_vec())));
        assert!(client.link(&node).await.is_ok());
        server.abort();
        Ok(())
    }

    /// §9.13: the client offers X25519MLKEM768 and no other group. The node
    /// reads the `ClientHello` the link sends and reports its group list.
    #[tokio::test]
    async fn link_offers_only_x25519mlkem768() -> TestResult {
        let (listener, port) = loopback().await?;
        let (_cert, roots) = test_cert("node.example")?;
        let (groups_tx, groups_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await
                && let Ok(start) =
                    tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp)
                        .await
            {
                let groups = start.client_hello().named_groups().map(<[_]>::to_vec);
                let _ = groups_tx.send(groups);
            }
        });
        let node = url(&format!("wss://node.example:{port}/scp/v1"))?;
        let client = tls_client(vec![node.clone()], roots);
        assert!(client.link(&node).await.is_err(), "no handshake completed");
        assert_eq!(
            groups_rx.await?,
            Some(vec![rustls::NamedGroup::X25519MLKEM768])
        );
        server.abort();
        Ok(())
    }

    /// The client refuses a node whose `ServerHello` names a group the client
    /// did not offer.
    #[tokio::test]
    async fn node_selecting_x25519_is_refused() -> TestResult {
        let (listener, port) = loopback().await?;
        let (cert, roots) = test_cert("node.example")?;
        let config = crate::tls::testing::server_builder(
            vec![crate::tls::testing::selects_x25519()],
            &[&rustls::version::TLS13],
        )?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into()),
        )?;
        let server = tls_node(
            listener,
            tokio_rustls::TlsAcceptor::from(Arc::new(config)),
            b"doc",
        );
        let node = url(&format!("wss://node.example:{port}/scp/v1"))?;
        let client = tls_client(vec![node.clone()], roots);
        assert_eq!(client.well_known(&node).await, Err(DialError::Tls));
        assert!(matches!(client.link(&node).await, Err(DialError::Tls)));
        server.abort();
        Ok(())
    }

    /// A body cut short is `Closed` and an answer that is not HTTP is
    /// `BadResponse`; neither is reported as TLS.
    #[tokio::test]
    async fn well_known_http_failures_are_not_tls() -> TestResult {
        for (reply, expected) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"[..],
                DialError::Closed,
            ),
            (&b"SMTP ready\r\n\r\n"[..], DialError::BadResponse),
        ] {
            let (listener, port) = loopback().await?;
            let (cert, roots) = test_cert("node.example")?;
            let tls = acceptor(&cert, &[&rustls::version::TLS13])?;
            let server = tokio::spawn(async move {
                if let Ok((tcp, _)) = listener.accept().await
                    && let Ok(mut stream) = tls.accept(tcp).await
                {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(reply).await;
                    let _ = stream.shutdown().await;
                }
            });
            let node = url(&format!("wss://node.example:{port}/scp/v1"))?;
            let client = tls_client(vec![node.clone()], roots);
            assert_eq!(client.well_known(&node).await, Err(expected));
            server.abort();
        }
        Ok(())
    }

    // ---- E2: the lookup runs inside the dial deadline ----

    /// With every lookup permit held by lookups that never answer, a further
    /// dial waits for a permit and ends in `Timeout` at the deadline; once a
    /// permit frees, a dial succeeds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_waits_for_a_lookup_permit_within_its_deadline() -> TestResult {
        let (listener, port) = loopback().await?;
        let (cert, roots) = test_cert("fast.example")?;
        let server = tls_node(
            listener,
            acceptor(&cert, &[&rustls::version::TLS13])?,
            b"doc",
        );

        let (release, gate) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new(StdMutex::new(gate));
        let started = Arc::new(AtomicUsize::new(0));
        let resolver = SystemResolver {
            permits: Arc::new(Semaphore::new(SYSTEM_LOOKUP_PERMITS)),
            lookup: {
                let gate = Arc::clone(&gate);
                let started = Arc::clone(&started);
                Arc::new(move |host: &str| {
                    if host.starts_with("slow") {
                        started.fetch_add(1, Ordering::SeqCst);
                        let _ = locked(&gate).recv();
                        Err(io::ErrorKind::TimedOut)
                    } else {
                        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                    }
                })
            },
        };
        let fast = url(&format!("wss://fast.example:{port}/scp/v1"))?;
        let mut client = NodeClient::new(NodeClientConfig {
            configured: vec![fast.clone()],
            resolver: Arc::new(resolver),
        });
        client.roots = Arc::new(roots);
        client.deadlines = Deadlines {
            dial: Duration::from_secs(1),
            request: REQUEST_TIMEOUT,
        };

        let mut slow = Vec::new();
        for i in 0..SYSTEM_LOOKUP_PERMITS {
            let client = client.clone();
            let name = url(&format!("wss://slow{i}.example/scp/v1"))?;
            slow.push(tokio::spawn(async move { client.link(&name).await.err() }));
        }
        while started.load(Ordering::SeqCst) < SYSTEM_LOOKUP_PERMITS {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let begun = tokio::time::Instant::now();
        let waited = tokio::time::timeout(Duration::from_secs(3), client.link(&fast))
            .await
            .map_err(|_| "the dial outlived its deadline")?;
        assert!(matches!(waited, Err(DialError::Timeout)));
        assert!(begun.elapsed() >= Duration::from_millis(900));

        release.send(())?;
        assert!(
            client.link(&fast).await.is_ok(),
            "a freed permit was not taken"
        );

        for _ in 1..SYSTEM_LOOKUP_PERMITS {
            release.send(())?;
        }
        for task in slow {
            assert_eq!(task.await?, Some(DialError::Timeout));
        }
        server.abort();
        Ok(())
    }

    // ---- E3: a BLOB longer than MAX_BLOB_SIZE ----

    #[tokio::test]
    async fn query_refuses_an_oversized_blob() -> TestResult {
        let (node, task) = scripted_node(|msg| {
            let Some((ref_id, routing_id)) = query_ref(msg) else {
                return Vec::new();
            };
            vec![
                intact_blob(routing_id, &vec![7; MAX_BLOB_SIZE + 1]),
                RelayMessage::Event {
                    ref_id,
                    event: NodeEvent::QueryComplete { count: 1 },
                },
            ]
        })
        .await?;
        assert_eq!(first_page(&node).await?, Err(NodeError::Malformed));
        task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn subscription_refuses_an_oversized_blob() -> TestResult {
        let (node, task) = scripted_steps(|msg| match msg {
            ClientMessage::Subscribe {
                ref_id, routing_id, ..
            } => vec![
                ok_to(ref_id.as_ref()),
                Step::Frame(intact_blob(*routing_id, &vec![7; MAX_BLOB_SIZE + 1])),
                Step::Frame(intact_blob(*routing_id, b"fits")),
            ],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let mut subscription = link.subscribe([0x41; 32], None).await?;
        assert_eq!(
            next_event(&mut subscription).await?,
            Some(Err(NodeError::Malformed))
        );
        assert!(matches!(
            next_event(&mut subscription).await?,
            Some(Ok(SubscriptionEvent::Blob(_)))
        ));
        task.abort();
        Ok(())
    }

    // ---- E4: the link refuses the ambiguous states ----

    /// A QUERY at a subscribed routing id is refused and sends nothing.
    #[tokio::test]
    async fn query_at_a_subscribed_routing_id_is_refused() -> TestResult {
        let queries = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&queries);
        let (node, task) = scripted_steps(move |msg| match msg {
            ClientMessage::Subscribe { ref_id, .. } => vec![ok_to(ref_id.as_ref())],
            ClientMessage::Query { .. } => {
                seen.fetch_add(1, Ordering::SeqCst);
                Vec::new()
            }
            ClientMessage::Ping { ts } => vec![Step::Frame(RelayMessage::Pong { ts: *ts })],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let _subscription = link.subscribe([0x42; 32], None).await?;
        assert_eq!(
            link.query_page(page_at([0x42; 32])).await,
            Err(NodeError::QueryAtSubscribedRoutingId)
        );
        // The node answers a later PING, so it read every frame before it.
        link.ping().await?;
        assert_eq!(queries.load(Ordering::SeqCst), 0);
        task.abort();
        Ok(())
    }

    /// A subscription and a QUERY at two routing ids on one link each
    /// receive their own BLOBs, the live BLOB arriving while the QUERY is in
    /// flight.
    #[tokio::test]
    async fn subscription_and_query_at_two_routing_ids_each_get_their_blobs() -> TestResult {
        let subscribed = [0x43; 32];
        let queried = [0x44; 32];
        let (node, task) = scripted_steps(move |msg| match msg {
            ClientMessage::Subscribe { ref_id, .. } => vec![ok_to(ref_id.as_ref())],
            ClientMessage::Query { ref_id, .. } => vec![
                Step::Frame(intact_blob(queried, b"page")),
                Step::Frame(intact_blob(subscribed, b"live")),
                Step::Frame(RelayMessage::Event {
                    ref_id: ref_id.clone(),
                    event: NodeEvent::QueryComplete { count: 1 },
                }),
            ],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let mut subscription = link.subscribe(subscribed, None).await?;
        let page = link.query_page(page_at(queried)).await?;
        assert_eq!(page.blobs.len(), 1);
        assert_eq!(page.blobs[0].blob, b"page");
        match next_event(&mut subscription).await? {
            Some(Ok(SubscriptionEvent::Blob(served))) => assert_eq!(served.blob, b"live"),
            other => return Err(format!("the subscription got {other:?}").into()),
        }
        task.abort();
        Ok(())
    }

    /// A QUERY that times out closes the link: its late BLOBs cannot be
    /// told from a later page's.
    #[tokio::test]
    async fn a_timed_out_query_closes_the_link() -> TestResult {
        let (node, task) = scripted_steps(|msg| match msg {
            ClientMessage::Ping { ts } => vec![Step::Frame(RelayMessage::Pong { ts: *ts })],
            _ => Vec::new(),
        })
        .await?;
        let mut client = configured_client(vec![node.clone()]);
        short_deadlines(&mut client, Duration::from_millis(200));
        let link = client.link(&node).await?;
        assert_eq!(
            link.query_page(page_at([0x45; 32])).await,
            Err(NodeError::Timeout)
        );
        assert_eq!(link.ping().await, Err(NodeError::Closed));
        task.abort();
        Ok(())
    }

    /// A dropped QUERY future also closes the link, and leaves no pending
    /// request behind.
    #[tokio::test]
    async fn a_dropped_query_closes_the_link() -> TestResult {
        let (node, task) = scripted_steps(|_| Vec::new()).await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let dropped = tokio::time::timeout(
            Duration::from_millis(100),
            link.query_page(page_at([0x46; 32])),
        )
        .await;
        assert!(dropped.is_err());
        assert!(locked(&link.shared.pending).is_none());
        assert_eq!(link.ping().await, Err(NodeError::Closed));
        task.abort();
        Ok(())
    }

    /// A cancelled PING leaves no pending request, and the link stays usable:
    /// its late `PONG` answers nothing.
    #[tokio::test]
    async fn a_cancelled_ping_leaves_no_pending_request() -> TestResult {
        let first = Arc::new(AtomicBool::new(true));
        let (node, task) = scripted_steps(move |msg| match msg {
            ClientMessage::Ping { ts } if first.swap(false, Ordering::SeqCst) => vec![
                Step::Pause(Duration::from_millis(300)),
                Step::Frame(RelayMessage::Pong { ts: *ts }),
            ],
            ClientMessage::Ping { ts } => vec![Step::Frame(RelayMessage::Pong { ts: *ts })],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let cancelled = tokio::time::timeout(Duration::from_millis(50), link.ping()).await;
        assert!(cancelled.is_err());
        assert!(locked(&link.shared.pending).is_none());
        let ts = link.ping().await?;
        assert!(ts > 0);
        task.abort();
        Ok(())
    }

    // ---- E5: the reader never waits on a subscriber ----

    /// A subscriber that reads nothing while 300 BLOBs arrive does not delay
    /// a PING on the same link, and its subscription yields the buffered
    /// BLOBs and then the overflow error.
    #[tokio::test]
    async fn an_unread_subscription_does_not_stall_the_link() -> TestResult {
        let (node, task) = scripted_steps(|msg| match msg {
            ClientMessage::Subscribe {
                ref_id, routing_id, ..
            } => {
                let mut steps = vec![ok_to(ref_id.as_ref())];
                for i in 0..300_u32 {
                    steps.push(Step::Frame(intact_blob(*routing_id, &i.to_be_bytes())));
                }
                steps
            }
            ClientMessage::Ping { ts } => vec![Step::Frame(RelayMessage::Pong { ts: *ts })],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let mut subscription = link.subscribe([0x47; 32], Some(0)).await?;
        tokio::time::timeout(Duration::from_secs(2), link.ping()).await??;
        let mut blobs = 0;
        loop {
            match next_event(&mut subscription).await? {
                Some(Ok(SubscriptionEvent::Blob(_))) => blobs += 1,
                Some(Err(NodeError::SubscriptionOverflow)) => break,
                other => return Err(format!("the subscription got {other:?}").into()),
            }
        }
        assert_eq!(blobs, SUBSCRIPTION_BUFFER);
        assert_eq!(next_event(&mut subscription).await?, None);
        task.abort();
        Ok(())
    }

    // ---- E6: a PONG answers only its PING ----

    #[tokio::test]
    async fn a_pong_answers_only_the_ping_with_its_ts() -> TestResult {
        let sent = Arc::new(StdMutex::new(Vec::new()));
        let record = Arc::clone(&sent);
        let (node, task) = scripted_steps(move |msg| match msg {
            ClientMessage::Ping { ts } => {
                locked(&record).push(*ts);
                vec![
                    Step::Frame(RelayMessage::Pong {
                        ts: ts.wrapping_add(99),
                    }),
                    Step::Frame(RelayMessage::Pong { ts: *ts }),
                ]
            }
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let answered = vec![link.ping().await?, link.ping().await?];
        assert_eq!(answered, *locked(&sent));
        task.abort();
        Ok(())
    }

    // ---- E7: an ERR after a SUBSCRIBE's OK ----

    #[tokio::test]
    async fn an_err_after_a_subscribe_ok_reaches_the_subscription() -> TestResult {
        let (node, task) = scripted_steps(|msg| match msg {
            ClientMessage::Subscribe { ref_id, .. } => vec![
                ok_to(ref_id.as_ref()),
                Step::Frame(RelayMessage::Err {
                    ref_id: ref_id.clone(),
                    code: 5000,
                    msg: "backfill failed".to_owned(),
                }),
            ],
            _ => Vec::new(),
        })
        .await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let mut subscription = link.subscribe([0x48; 32], Some(0)).await?;
        assert_eq!(
            next_event(&mut subscription).await?,
            Some(Err(NodeError::Refused { code: 5000 }))
        );
        task.abort();
        Ok(())
    }

    // ---- E8: every judged address is tried ----

    /// The first judged address refuses the connection and the second
    /// accepts it; both go through the connector, in the resolver's order.
    #[tokio::test]
    async fn dial_tries_each_judged_address_in_order() -> TestResult {
        let (listener, port) = loopback().await?;
        let (cert, roots) = test_cert("dual.example")?;
        let server = tls_node(
            listener,
            acceptor(&cert, &[&rustls::version::TLS13])?,
            b"doc",
        );
        let first = IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4));
        let connector = Arc::new(RecordingConnector {
            forward: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port))),
            refuse: vec![SocketAddr::new(first, port)],
            ..RecordingConnector::default()
        });
        let mut client = NodeClient::new(NodeClientConfig {
            configured: Vec::new(),
            resolver: ScriptedResolver::new(vec![vec![first, PUBLIC]]),
        });
        client.connector = Arc::clone(&connector) as Arc<dyn Connector>;
        client.roots = Arc::new(roots);
        let node = url(&format!("wss://dual.example:{port}/scp/v1"))?;
        assert!(client.link(&node).await.is_ok());
        assert_eq!(
            connector.seen(),
            vec![SocketAddr::new(first, port), SocketAddr::new(PUBLIC, port)]
        );
        server.abort();
        Ok(())
    }

    // ---- E9: subscribe and unsubscribe under the request lock ----

    #[tokio::test]
    async fn a_second_subscribe_of_a_routing_id_is_refused() -> TestResult {
        let (node, handle) = loopback_node().await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let _first = link.subscribe([0x49; 32], None).await?;
        assert!(matches!(
            link.subscribe([0x49; 32], None).await,
            Err(NodeError::AlreadySubscribed)
        ));
        handle.shutdown();
        Ok(())
    }

    /// A SUBSCRIBE sent while an UNSUBSCRIBE of the same routing id is in
    /// flight waits for it, so the UNSUBSCRIBE does not end the new
    /// subscription.
    #[tokio::test]
    async fn a_subscribe_racing_an_unsubscribe_stays_live() -> TestResult {
        let (node, task) = scripted_steps(|msg| match msg {
            ClientMessage::Unsubscribe { ref_id, .. } => {
                vec![
                    Step::Pause(Duration::from_millis(300)),
                    ok_to(ref_id.as_ref()),
                ]
            }
            ClientMessage::Subscribe {
                ref_id, routing_id, ..
            } => vec![
                ok_to(ref_id.as_ref()),
                Step::Frame(intact_blob(*routing_id, b"after the race")),
            ],
            _ => Vec::new(),
        })
        .await?;
        let link = Arc::new(configured_client(vec![node.clone()]).link(&node).await?);
        let unsubscribing = {
            let link = Arc::clone(&link);
            tokio::spawn(async move { link.unsubscribe([0x4a; 32]).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut subscription = link.subscribe([0x4a; 32], None).await?;
        unsubscribing.await??;
        assert!(matches!(
            next_event(&mut subscription).await?,
            Some(Ok(SubscriptionEvent::Blob(_)))
        ));
        task.abort();
        Ok(())
    }

    // ---- E13: subscribe, unsubscribe, delete and ack against a node ----

    /// A SUBSCRIBE with a backfill receives the stored BLOBs and then
    /// `BackfillComplete`; a PUBLISH on a second link arrives live; after
    /// UNSUBSCRIBE nothing more arrives.
    #[tokio::test]
    async fn subscription_backfills_then_streams_until_unsubscribed() -> TestResult {
        let (node, handle) = loopback_node().await?;
        let client = configured_client(vec![node.clone()]);
        let publisher = client.link(&node).await?;
        let reader = client.link(&node).await?;
        let routing_id = [0x4b; 32];
        publisher
            .publish(ttl_publish(routing_id, b"stored one"))
            .await?;
        publisher
            .publish(ttl_publish(routing_id, b"stored two"))
            .await?;

        let mut subscription = reader.subscribe(routing_id, Some(0)).await?;
        let mut stored = Vec::new();
        loop {
            match next_event(&mut subscription).await? {
                Some(Ok(SubscriptionEvent::Blob(served))) => stored.push(served.blob),
                Some(Ok(SubscriptionEvent::BackfillComplete)) => break,
                other => return Err(format!("the subscription got {other:?}").into()),
            }
        }
        stored.sort();
        assert_eq!(stored, vec![b"stored one".to_vec(), b"stored two".to_vec()]);

        publisher.publish(ttl_publish(routing_id, b"live")).await?;
        match next_event(&mut subscription).await? {
            Some(Ok(SubscriptionEvent::Blob(served))) => assert_eq!(served.blob, b"live"),
            other => return Err(format!("the subscription got {other:?}").into()),
        }

        reader.unsubscribe(routing_id).await?;
        publisher.publish(ttl_publish(routing_id, b"after")).await?;
        assert_eq!(next_event(&mut subscription).await?, None);
        handle.shutdown();
        Ok(())
    }

    /// A DELETE the node holds no claim for is refused with `4043`, and an
    /// ACK leaves the link answering.
    #[tokio::test]
    async fn delete_is_refused_and_ack_round_trips() -> TestResult {
        let (node, handle) = loopback_node().await?;
        let link = configured_client(vec![node.clone()]).link(&node).await?;
        let blob_id = link.publish(ttl_publish([0x4c; 32], b"kept")).await?;
        assert_eq!(
            link.delete(DeleteProof::Token {
                blob_id,
                delete_token: [9; 32],
            })
            .await,
            Err(NodeError::Refused {
                code: scp_relay_client::code::DELETE_UNAUTHORIZED
            })
        );
        link.ack(blob_id).await?;
        assert!(link.ping().await? > 0);
        handle.shutdown();
        Ok(())
    }
}
