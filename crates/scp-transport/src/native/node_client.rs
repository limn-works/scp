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
//! (`18-addressability-and-deployment.md` §18.2.1). The WebSocket upgrade and
//! the `.well-known/scp` GET follow no redirect.
//!
//! [`NodeLink`] runs one request at a time over the connection, with one
//! reader task. It checks every BLOB's `blob_id` against SHA-256 of its
//! bytes, a PUBLISH's `OK` `blob_id` against the published blob, and a
//! QUERY page's `query_complete` `count` against the BLOBs the node sent.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use scp_did::NodeUrl;
use scp_relay_client::{
    BlobLifetime, ClientMessage, DEFAULT_QUERY_LIMIT, DeleteProof, MAX_MESSAGE_SIZE,
    MAX_QUERY_LIMIT, NodeEvent, RelayMessage,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use url::{Host, Url};

use crate::address::{AddressRefusal, Nat64Prefixes, check_global};

/// The most system name lookups one [`SystemResolver`] runs at once.
const SYSTEM_LOOKUP_PERMITS: usize = 16;

/// How long a request waits for the node's answer.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a dial waits for the TCP connect, TLS and the upgrade together.
const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

/// The most bytes [`NodeClient::well_known`] reads of a document body.
const WELL_KNOWN_MAX_BYTES: usize = 64 * 1024;

/// The most events a [`Subscription`] buffers before the link's reader waits
/// for its holder.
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

/// The operating system's resolver: `ToSocketAddrs` on a blocking thread,
/// at most `SYSTEM_LOOKUP_PERMITS` (16) at once.
pub struct SystemResolver {
    permits: Arc<Semaphore>,
}

impl SystemResolver {
    /// A resolver with its own pool of lookup permits.
    #[must_use]
    pub fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(SYSTEM_LOOKUP_PERMITS)),
        }
    }
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl NameResolver for SystemResolver {
    /// # Errors
    ///
    /// `WouldBlock` when every permit is held, or the lookup's own kind.
    fn lookup(&self, host: &str) -> BoxFuture<'_, Result<Vec<IpAddr>, io::ErrorKind>> {
        let host = host.to_owned();
        Box::pin(async move {
            let permit = Arc::clone(&self.permits)
                .try_acquire_owned()
                .map_err(|_| io::ErrorKind::WouldBlock)?;
            tokio::task::spawn_blocking(move || {
                let found = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), 0))
                    .map(|addrs| addrs.map(|addr| addr.ip()).collect::<Vec<_>>())
                    .map_err(|e| e.kind());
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
    /// The TCP connection to the judged address failed.
    #[error("the connection to the node failed: {0:?}")]
    Connect(io::ErrorKind),
    /// The TLS handshake or its Web PKI check failed.
    #[error("the TLS handshake with the node failed")]
    Tls,
    /// The WebSocket upgrade did not answer `101`; a `3xx` is not followed.
    #[error("the node refused the WebSocket upgrade")]
    Handshake,
    /// The connection closed before the dial finished.
    #[error("the node closed the connection during the dial")]
    Closed,
    /// The dial did not finish within its deadline.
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
    /// is not SHA-256 of its bytes, an `OK` naming another blob, more BLOBs
    /// than the page's limit, or an answer the request has none of.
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
}

impl Subscription {
    /// The subscribed routing id.
    #[must_use]
    pub const fn routing_id(&self) -> &[u8; 32] {
        &self.routing_id
    }

    /// The next event, or `None` once the link closed or the subscription
    /// ended.
    pub async fn next(&mut self) -> Option<Result<SubscriptionEvent, NodeError>> {
        self.events.recv().await
    }
}

/// The connection a [`Connector`] opens.
type Connection = TcpStream;

/// Opens the TCP connection a dial makes, to the judged address alone.
trait Connector: Send + Sync {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>>;
}

/// The production connector: a TCP connect.
struct TcpConnector;

impl Connector for TcpConnector {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
        Box::pin(TcpStream::connect(addr))
    }
}

/// A byte stream a WebSocket runs over: plain TCP or TLS over it.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

type Socket = WebSocketStream<Box<dyn Io>>;

/// The one dial site for node connections (`09-security-model.md` §9.13).
#[derive(Clone)]
pub struct NodeClient {
    configured: Arc<BTreeSet<String>>,
    resolver: Arc<dyn NameResolver>,
    connector: Arc<dyn Connector>,
    #[cfg(test)]
    https_root: Option<reqwest::Certificate>,
}

/// A dial target the address rule judged.
struct Target {
    url: Url,
    host: Host<String>,
    addr: SocketAddr,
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
            #[cfg(test)]
            https_root: None,
        }
    }

    /// Resolves `url`'s host once, refuses it when the address rule refuses
    /// any returned address (unless `url` is configured), and names the
    /// first address and the URL's port.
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
        let first = *addrs
            .first()
            .ok_or(DialError::Resolve(io::ErrorKind::NotFound))?;
        if !self.configured.contains(url.as_str()) {
            let none = Nat64Prefixes::new([]);
            for addr in &addrs {
                check_global(*addr, &none).map_err(DialError::Refused)?;
            }
        }
        Ok(Target {
            url: parsed,
            host,
            addr: SocketAddr::new(first, port),
        })
    }

    /// Opens one link to the node `url` names: the one dial site.
    ///
    /// # Errors
    ///
    /// The [`DialError`] of the step that failed; [`DialError::Refused`]
    /// before any connection attempt.
    pub async fn link(&self, url: &NodeUrl) -> Result<NodeLink, DialError> {
        let target = self.judge(url).await?;
        let socket = tokio::time::timeout(DIAL_TIMEOUT, self.open(&target))
            .await
            .map_err(|_| DialError::Timeout)??;
        Ok(NodeLink::start(socket))
    }

    async fn open(&self, target: &Target) -> Result<Socket, DialError> {
        let tcp = self
            .connector
            .connect(target.addr)
            .await
            .map_err(|e| DialError::Connect(e.kind()))?;
        let io: Box<dyn Io> = if target.url.scheme() == "wss" {
            Box::new(tls(tcp, &target.host).await?)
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
                    tokio_tungstenite::tungstenite::Error::Io(e) => DialError::Connect(e.kind()),
                    tokio_tungstenite::tungstenite::Error::ConnectionClosed
                    | tokio_tungstenite::tungstenite::Error::AlreadyClosed => DialError::Closed,
                    _ => DialError::Handshake,
                })?;
        Ok(socket)
    }

    /// GETs `https://<authority>/.well-known/scp` for a `wss` URL through
    /// the same checked resolution, following no redirect
    /// (`18-addressability-and-deployment.md` §18.3).
    ///
    /// `Ok(None)` for a `ws` URL, whose host serves no domain document, and
    /// for a `3xx` or `404` answer.
    ///
    /// # Errors
    ///
    /// The [`DialError`] of the step that failed, [`DialError::Status`] for
    /// another non-success status, or [`DialError::BodyTooLarge`].
    pub async fn well_known(&self, url: &NodeUrl) -> Result<Option<Vec<u8>>, DialError> {
        let target = self.judge(url).await?;
        if target.url.scheme() != "wss" {
            return Ok(None);
        }
        let mut document = target.url.clone();
        document
            .set_scheme("https")
            .map_err(|()| DialError::InvalidUrl)?;
        document.set_path("/.well-known/scp");
        self.fetch(&target, document).await
    }

    async fn fetch(&self, target: &Target, document: Url) -> Result<Option<Vec<u8>>, DialError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .timeout(REQUEST_TIMEOUT);
        if let Host::Domain(name) = &target.host {
            builder = builder.resolve(name, target.addr);
        }
        #[cfg(test)]
        if let Some(root) = &self.https_root {
            builder = builder.add_root_certificate(root.clone());
        }
        let client = builder.build().map_err(|_| DialError::Tls)?;
        let mut response = client
            .get(document)
            .send()
            .await
            .map_err(|e| request_error(&e))?;
        let status = response.status();
        if status.is_redirection() || status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(DialError::Status(status.as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| request_error(&e))? {
            if body.len().saturating_add(chunk.len()) > WELL_KNOWN_MAX_BYTES {
                return Err(DialError::BodyTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }
}

/// The [`DialError`] a failed `.well-known/scp` request maps to.
fn request_error(e: &reqwest::Error) -> DialError {
    if e.is_timeout() {
        DialError::Timeout
    } else if e.is_connect() {
        DialError::Connect(io::ErrorKind::ConnectionRefused)
    } else {
        DialError::Tls
    }
}

/// TLS 1.3 over `tcp` to `host`, under the Web PKI roots (§9.13).
async fn tls(
    tcp: Connection,
    host: &Host<String>,
) -> Result<tokio_rustls::client::TlsStream<Connection>, DialError> {
    use tokio_rustls::rustls;
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| DialError::Tls)?
    .with_root_certificates(roots)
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
        .map_err(|_| DialError::Tls)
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

type Subscribers = HashMap<[u8; 32], mpsc::Sender<Result<SubscriptionEvent, NodeError>>>;

struct Shared {
    pending: Mutex<Option<Pending>>,
    subscribers: Mutex<Subscribers>,
}

/// One link to a node (ADR-004): one request at a time, one reader task.
pub struct NodeLink {
    sink: Mutex<SplitSink<Socket, Message>>,
    request: Mutex<()>,
    shared: Arc<Shared>,
    next_ref: AtomicU64,
    reader: JoinHandle<()>,
}

impl Drop for NodeLink {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl NodeLink {
    fn start(socket: Socket) -> Self {
        let (sink, source) = socket.split();
        let shared = Arc::new(Shared {
            pending: Mutex::new(None),
            subscribers: Mutex::new(HashMap::new()),
        });
        let reader = tokio::spawn(read(source, Arc::clone(&shared)));
        Self {
            sink: Mutex::new(sink),
            request: Mutex::new(()),
            shared,
            next_ref: AtomicU64::new(1),
            reader,
        }
    }

    fn reference(&self) -> String {
        format!("n{}", self.next_ref.fetch_add(1, Ordering::Relaxed))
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

    /// Sends `msg` and waits for the answer `awaiting` names, one request at
    /// a time.
    async fn request(
        &self,
        ref_id: Option<String>,
        msg: ClientMessage,
        awaiting: Awaiting,
    ) -> Result<Answer, NodeError> {
        let _one = self.request.lock().await;
        if self.reader.is_finished() {
            return Err(NodeError::Closed);
        }
        let (reply, answer) = oneshot::channel();
        *self.shared.pending.lock().await = Some(Pending {
            ref_id,
            awaiting,
            reply,
        });
        if let Err(e) = self.send(&msg).await {
            self.shared.pending.lock().await.take();
            return Err(e);
        }
        match tokio::time::timeout(REQUEST_TIMEOUT, answer).await {
            Ok(Ok(answer)) => answer,
            Ok(Err(_)) => Err(NodeError::Closed),
            Err(_) => {
                self.shared.pending.lock().await.take();
                Err(NodeError::Timeout)
            }
        }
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

    /// Asks for one QUERY page.
    ///
    /// # Errors
    ///
    /// [`NodeError::CountMismatch`] when `query_complete`'s `count` differs
    /// from the BLOBs sent, [`NodeError::Malformed`] for a BLOB whose
    /// `blob_id` is not SHA-256 of its bytes or for more BLOBs than the
    /// limit, [`NodeError::Refused`] for an `ERR`, or the link's failure.
    pub async fn query_page(&self, query: Query) -> Result<QueryPage, NodeError> {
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
        match self.request(Some(ref_id), msg, awaiting).await? {
            Answer::Page(page) => Ok(page),
            _ => Err(NodeError::Malformed),
        }
    }

    /// Subscribes to `routing_id`, with a backfill from `since` when given.
    ///
    /// # Errors
    ///
    /// [`NodeError::Refused`] for an `ERR`, or the link's failure.
    pub async fn subscribe(
        &self,
        routing_id: [u8; 32],
        since: Option<u64>,
    ) -> Result<Subscription, NodeError> {
        let (tx, events) = mpsc::channel(SUBSCRIPTION_BUFFER);
        self.shared.subscribers.lock().await.insert(routing_id, tx);
        let ref_id = self.reference();
        let msg = ClientMessage::Subscribe {
            ref_id: Some(ref_id.clone()),
            routing_id,
            since,
        };
        match self.request(Some(ref_id), msg, Awaiting::Ok).await {
            Ok(Answer::Ok) => Ok(Subscription { routing_id, events }),
            outcome => {
                self.shared.subscribers.lock().await.remove(&routing_id);
                match outcome {
                    Err(e) => Err(e),
                    Ok(_) => Err(NodeError::Malformed),
                }
            }
        }
    }

    /// Ends the subscription to `routing_id`.
    ///
    /// # Errors
    ///
    /// [`NodeError::Refused`] for an `ERR`, or the link's failure.
    pub async fn unsubscribe(&self, routing_id: [u8; 32]) -> Result<(), NodeError> {
        let ref_id = self.reference();
        let msg = ClientMessage::Unsubscribe {
            ref_id: Some(ref_id.clone()),
            routing_id,
        };
        let outcome = self.request(Some(ref_id), msg, Awaiting::Ok).await;
        self.shared.subscribers.lock().await.remove(&routing_id);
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
        self.send(&ClientMessage::Ack { blob_id }).await
    }

    /// Sends a PING and returns the `ts` the node's `PONG` echoes.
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

/// `SHA-256(blob) == blob_id`.
fn names_its_bytes(blob_id: &[u8; 32], blob: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(blob).into();
    &digest == blob_id
}

/// The link's one reader: routes each node frame to the request in flight
/// or to a subscription, and ends the link on a frame that does not decode.
async fn read(mut source: SplitStream<Socket>, shared: Arc<Shared>) {
    while let Some(frame) = source.next().await {
        let bytes = match frame {
            Ok(Message::Binary(bytes)) => bytes,
            Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => continue,
            Ok(Message::Text(_)) => {
                fail_pending(&shared, NodeError::Malformed).await;
                break;
            }
            Ok(Message::Close(_)) | Err(_) => break,
        };
        let Ok(msg) = RelayMessage::from_bytes(&bytes) else {
            fail_pending(&shared, NodeError::Malformed).await;
            break;
        };
        route(&shared, msg).await;
    }
    fail_pending(&shared, NodeError::Closed).await;
    shared.subscribers.lock().await.clear();
}

async fn fail_pending(shared: &Shared, error: NodeError) {
    let taken = shared.pending.lock().await.take();
    if let Some(pending) = taken {
        let _ = pending.reply.send(Err(error));
    }
}

/// Whether `ref_id` answers the request in flight: equal refs, or an `ERR`
/// without a ref, which the node sends for a frame it could not decode.
fn answers(pending: &Pending, ref_id: Option<&String>) -> bool {
    ref_id.is_none() || ref_id == pending.ref_id.as_ref()
}

async fn route(shared: &Shared, msg: RelayMessage) {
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
            route_blob(shared, routing_id, served).await;
        }
        // Routed by the routing id it carries, whatever its `ref`.
        RelayMessage::Event {
            event: NodeEvent::BackfillComplete { routing_id },
            ..
        } => {
            deliver(shared, &routing_id, Ok(SubscriptionEvent::BackfillComplete)).await;
        }
        RelayMessage::Event {
            ref_id,
            event: NodeEvent::QueryComplete { count },
        } => {
            let taken = shared
                .pending
                .lock()
                .await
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
            let taken = shared
                .pending
                .lock()
                .await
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
        RelayMessage::Err { ref_id, code, .. } => {
            let taken = shared
                .pending
                .lock()
                .await
                .take_if(|p| answers(p, ref_id.as_ref()));
            if let Some(pending) = taken {
                let _ = pending.reply.send(Err(NodeError::Refused { code }));
            }
        }
        RelayMessage::Pong { ts } => {
            let taken = shared
                .pending
                .lock()
                .await
                .take_if(|p| matches!(p.awaiting, Awaiting::Pong(_)));
            if let Some(pending) = taken {
                let answer = match pending.awaiting {
                    Awaiting::Pong(sent) if sent == ts => Ok(Answer::Pong(ts)),
                    _ => Err(NodeError::Malformed),
                };
                let _ = pending.reply.send(answer);
            }
        }
        // The bridge frames belong to another client.
        RelayMessage::BridgeData { .. } => {}
    }
}

/// Hands a BLOB to the QUERY in flight at its routing id, or else to the
/// subscription there.
async fn route_blob(shared: &Shared, routing_id: [u8; 32], served: ServedBlob) {
    let intact = names_its_bytes(&served.blob_id, &served.blob);
    let mut pending = shared.pending.lock().await;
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
    deliver(shared, &routing_id, event).await;
}

/// Hands `event` to the subscription at `routing_id`, waiting while its
/// buffer is full; a subscription whose holder dropped it is removed.
async fn deliver(
    shared: &Shared,
    routing_id: &[u8; 32],
    event: Result<SubscriptionEvent, NodeError>,
) {
    let tx = shared.subscribers.lock().await.get(routing_id).cloned();
    if let Some(tx) = tx
        && tx.send(event).await.is_err()
    {
        shared.subscribers.lock().await.remove(routing_id);
    }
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

    /// Records each address a dial connects to and connects nowhere.
    #[derive(Default)]
    struct RecordingConnector {
        seen: std::sync::Mutex<Vec<SocketAddr>>,
    }

    impl RecordingConnector {
        fn seen(&self) -> Vec<SocketAddr> {
            self.seen
                .lock()
                .map(|seen| seen.clone())
                .unwrap_or_default()
        }
    }

    impl Connector for RecordingConnector {
        fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
            if let Ok(mut seen) = self.seen.lock() {
                seen.push(addr);
            }
            Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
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
        assert!(connector.seen().is_empty());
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
        assert!(connector.seen().is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn dial_refuses_ipv4_mapped_loopback() -> TestResult {
        let (client, connector) = unconfigured();
        let refused = refusal(&client, "ws://[::ffff:127.0.0.1]/scp/v1").await?;
        assert_eq!(
            refused,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert!(connector.seen().is_empty());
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
        assert!(connector.seen().is_empty());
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
        assert!(connector.seen().is_empty());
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
        assert!(connector.seen().is_empty());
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
            assert!(connector.seen().is_empty());
        }
        let (client, connector) = unconfigured();
        assert_eq!(
            refusal(&client, "ws://[64:ff9b:1::a00:5]/scp/v1").await?,
            DialError::Refused(AddressRefusal::NotGloballyReachable)
        );
        assert!(connector.seen().is_empty());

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
                delete_token_hash: None,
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

    /// Only a URL byte-equal to a configured one skips the refusal: the same
    /// host with a trailing dot, or on another port, is judged.
    #[tokio::test]
    async fn configured_exemption_is_exact_canonical_equality() -> TestResult {
        let configured = url("wss://node.example/scp/v1")?;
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
        for other in [
            "wss://node.example./scp/v1",
            "wss://node.example:8443/scp/v1",
        ] {
            assert_eq!(
                refusal(&client, other).await?,
                DialError::Refused(AddressRefusal::NotGloballyReachable),
                "{other}"
            );
        }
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
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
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
        client.https_root = Some(reqwest::Certificate::from_der(cert.cert.der())?);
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
                delete_token_hash: None,
                write_key: None,
                blob: b"published".to_vec(),
            })
            .await;
        assert_eq!(published, Err(NodeError::Malformed));
        task.abort();
        Ok(())
    }
}
