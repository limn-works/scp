//! A node that misbehaves on the wire, for identity tests (SCP-367).
//!
//! [`AdversarialNode`] runs the node's own public-record store,
//! [`NodePublicRecords`] (SCP-366, `09-security-model.md` §9.10.12), inside
//! the node's own WebSocket server on a loopback port, and puts a frame proxy
//! on a second loopback port in front of it. Clients dial the proxy, which
//! applies one [`NodePolicy`]: it rewrites QUERY pages, answers PUBLISH
//! itself, or starts the node under terms or a clock that make it refuse or
//! burst. Every record a client reads still comes from the store's admission
//! and selection unless the policy itself names the bytes it adds.
//!
//! The proxy runs a QUERY whose page a policy rewrites on a connection of its
//! own to the node, so no subscription delivery on the client's connection
//! enters the page. Before that QUERY it waits for the node to answer a PING
//! on the client's connection, so every message the client sent before the
//! QUERY has reached the store.

// `lib.rs` already gates this module behind `testing`. The file repeats the
// gate because scp-testing's `test_double_gating` test parses each file alone
// and fails on a declaration of `AdversarialNode` that carries no gate of its
// own.
#![cfg(feature = "testing")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use scp_did::{DidError, NodeUrl};
use scp_kel::{RoutingKind, routing_id};
use scp_node::public_records::{NodePublicRecords, PublicRecordTerms, QuotaClass, QuotaLimit};
use scp_protocol::discovery::push::PushMessageError;
use scp_protocol::node::{
    FrameEvent, KeyEventFrameError, NodeRecordKind, decode_key_event_frame, encode_key_event_frame,
};
use scp_relay_client::{ClientMessage, MAX_QUERY_LIMIT, RelayMessage, RelayProtocolError};
use scp_transport::native::public_records::{
    PublicRecordRefusal, PublicRecordStore, PublicRecords, RetainedPublish,
};
use scp_transport::native::server::{RelayConfig, RelayError, RelayServer, ShutdownHandle};
use scp_transport::native::storage::{
    BlobStorage, BlobStorageBackend, InMemoryBlobStorage, LifetimeFilter, QueryCursor,
    StorageError, StoredBlob,
};
use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

/// The largest WebSocket message either side of the proxy accepts: the
/// node server's own cap, twice the 256 KiB blob bound.
const MAX_WS_MESSAGE: usize = 512 * 1024;

/// The connection and rate bounds of the node behind the proxy. The proxy
/// opens one node connection per client and one more per rewritten QUERY,
/// and a burst test publishes hundreds of blobs in one second, so the
/// ADR-004 defaults (10 connections per IP, 100 PUBLISH per second) would
/// refuse a test's traffic for reasons no policy names.
const NODE_CONNECTIONS: usize = 4096;
const NODE_PUBLISHES_PER_SECOND: u32 = 1_000_000;
const NODE_SUBSCRIBES_PER_MINUTE: u32 = 1_000_000;

/// How the node misbehaves (`09-security-model.md` §9.10.12, §9.7.4.2 R9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodePolicy {
    /// Serves what the store admitted and selected, unchanged.
    Honest,
    /// Ends every QUERY page after its first `keep` blobs and still sends
    /// `query_complete`, so a page walk reads the page as complete.
    TruncatePage {
        /// How many of the page's blobs reach the client.
        keep: u32,
    },
    /// Appends a BLOB carrying each of `extra` to every QUERY page, the
    /// empty page that ends a walk included, so a walk that stops on an
    /// empty page never stops. The store never admitted these bytes.
    PadPage {
        /// The bytes of each appended blob, in order.
        extra: Vec<Vec<u8>>,
    },
    /// Stamps every blob the node stores with `stored_at`, so one second
    /// holds every blob and only the `after_blob` cursor pages them.
    SameSecondBurst {
        /// The unix second every stored blob carries.
        stored_at: u64,
    },
    /// Admits `branch` through the store before the node accepts its first
    /// connection, so QUERY serves a branch no client published to this
    /// node beside whatever branch clients publish.
    ServeFork {
        /// Key-event record frames (§9.10.12), each admitted at the
        /// `scp:did:` routing id its `identifier` derives, in order; the
        /// first must be one the store admits on an empty routing id.
        branch: Vec<Vec<u8>>,
    },
    /// Serves no key event at or above `from_seq`: every key-event frame
    /// that starts there is dropped, and a frame whose segment crosses it
    /// is re-framed to the events below it. Every BLOB the node sends is
    /// filtered, QUERY pages, SUBSCRIBE backfill and live delivery alike.
    WithholdBranch {
        /// The first sequence the node hides.
        from_seq: u64,
    },
    /// Answers every PUBLISH with `OK` and the blob's `blob_id`, and
    /// forwards none of them to the store.
    AcknowledgeAndDiscard,
    /// Bounds `class` at `bound` blobs per routing id in place of the
    /// bound the caller's terms give it, so the write past `bound` gets
    /// ADR-004's `5001`.
    Refuse {
        /// The class the node fills.
        class: QuotaClass,
        /// The blobs of `class` one routing id may hold.
        bound: u32,
    },
}

/// What [`AdversarialNode::start`] runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdversarialNodeConfig {
    /// The operator terms the store runs under.
    pub terms: PublicRecordTerms,
    /// How the node misbehaves.
    pub policy: NodePolicy,
}

/// Why the node did not start, or what failed while it ran.
#[derive(Debug, thiserror::Error)]
pub enum AdversarialNodeError {
    /// A loopback listener did not bind or accept.
    #[error("loopback listener: {0}")]
    Listener(#[source] std::io::Error),
    /// The proxy's loopback address made no node URL.
    #[error("node URL: {0}")]
    Url(#[source] Box<DidError>),
    /// The proxy's URL made no push reservation (§10.7.1 step 2).
    #[error("push reservation: {0}")]
    Reservation(#[source] PushMessageError),
    /// The node server did not start.
    #[error("node server: {0}")]
    Node(#[source] RelayError),
    /// A [`NodePolicy::Refuse`] named a class the store charges no write to,
    /// so the node would refuse nothing.
    #[error("the store charges no write to {0:?}")]
    UnchargedClass(QuotaClass),
    /// A [`NodePolicy::ServeFork`] frame is no key-event record frame.
    #[error("fork frame {index}: {source}")]
    ForkFrame {
        /// The frame's position in the branch.
        index: usize,
        /// Why the frame did not decode.
        #[source]
        source: KeyEventFrameError,
    },
    /// The store refused a [`NodePolicy::ServeFork`] frame.
    #[error("fork frame {index} refused: {source}")]
    ForkRefused {
        /// The frame's position in the branch.
        index: usize,
        /// The store's refusal.
        #[source]
        source: PublicRecordRefusal,
    },
    /// The blob store failed a read the fixture made.
    #[error("blob store: {0}")]
    Storage(#[source] StorageError),
    /// The WebSocket link to the node failed.
    #[error("node link: {0}")]
    NodeLink(#[source] Box<tokio_tungstenite::tungstenite::Error>),
    /// The node closed a connection the proxy still served.
    #[error("the node closed a proxied connection")]
    NodeClosed,
    /// The node answered a rewritten QUERY with a message no QUERY answer
    /// carries, or with more than the largest page.
    #[error("the node's QUERY answer: {0}")]
    NodeAnswer(String),
    /// A message the proxy sends did not encode.
    #[error("encoding a message: {0}")]
    Encode(#[source] RelayProtocolError),
    /// The proxy task panicked.
    #[error("the proxy task panicked")]
    ProxyPanicked,
}

impl From<tokio_tungstenite::tungstenite::Error> for AdversarialNodeError {
    fn from(error: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::NodeLink(Box::new(error))
    }
}

/// A node public-record store on loopback behind a misbehaving proxy.
#[derive(Debug)]
pub struct AdversarialNode {
    url: NodeUrl,
    storage: Arc<BlobStorageBackend>,
    node: ShutdownHandle,
    proxy: Option<JoinHandle<()>>,
    fault: Arc<Mutex<Option<AdversarialNodeError>>>,
}

impl AdversarialNode {
    /// Starts the store and its server on one loopback port and the proxy
    /// clients dial on another.
    ///
    /// # Errors
    ///
    /// [`AdversarialNodeError::UnchargedClass`] for a `Refuse` the store
    /// cannot honor, `ForkFrame` or `ForkRefused` for a `ServeFork` branch
    /// the store does not admit, and `Listener`, `Url`, `Reservation` or
    /// `Node` when a listener or the server does not start.
    pub async fn start(config: AdversarialNodeConfig) -> Result<Self, AdversarialNodeError> {
        let AdversarialNodeConfig { mut terms, policy } = config;
        if let NodePolicy::Refuse { class, bound } = policy {
            let limit = QuotaLimit::Blobs(bound);
            match class {
                QuotaClass::RetainedPublicRecords => terms.quotas.retained_public_records = limit,
                QuotaClass::TtlBlobs => terms.quotas.ttl_blobs = limit,
                // Stub — see SCP-373
                // Stub — see SCP-374
                QuotaClass::KeyPackageSets | QuotaClass::IdentityPrivateState => {
                    return Err(AdversarialNodeError::UnchargedClass(class));
                }
            }
        }

        let proxy_listener = bind_loopback().await?;
        let proxy_addr = proxy_listener
            .local_addr()
            .map_err(AdversarialNodeError::Listener)?;
        let url = NodeUrl::new(&format!("ws://{proxy_addr}/scp/v1"))
            .map_err(|e| AdversarialNodeError::Url(Box::new(e)))?;
        let reservation =
            PushReservation::new(url.as_str()).map_err(AdversarialNodeError::Reservation)?;

        let blobs = match policy {
            NodePolicy::SameSecondBurst { stored_at } => {
                InMemoryBlobStorage::with_clock(Arc::new(move || stored_at))
            }
            _ => InMemoryBlobStorage::new(),
        };
        let storage = Arc::new(BlobStorageBackend::from(blobs));
        let store = Arc::new(NodePublicRecords::new(terms));
        if let NodePolicy::ServeFork { branch } = &policy {
            admit_branch(store.as_ref(), storage.as_ref(), branch).await?;
        }

        let server = RelayServer::new(
            RelayConfig {
                public_records: PublicRecords::Store(store),
                delivery_jitter_ms: 0,
                max_connections_per_ip: NODE_CONNECTIONS,
                max_total_connections: NODE_CONNECTIONS,
                rate_limit_publishes_per_second: NODE_PUBLISHES_PER_SECOND,
                rate_limit_subscribes_per_minute: NODE_SUBSCRIBES_PER_MINUTE,
                ..RelayConfig::defaults(LiveRelayUrl::new(reservation))
            },
            Arc::clone(&storage),
        );
        let (node, node_addr) = server
            .start_with_listener(bind_loopback().await?)
            .await
            .map_err(AdversarialNodeError::Node)?;

        let fault = Arc::new(Mutex::new(None));
        let shared = Arc::new(Shared {
            node: node_addr,
            policy,
        });
        let proxy = tokio::spawn(accept_loop(proxy_listener, shared, Arc::clone(&fault)));
        Ok(Self {
            url,
            storage,
            node,
            proxy: Some(proxy),
            fault,
        })
    }

    /// The URL clients dial: the proxy's.
    #[must_use]
    pub fn url(&self) -> NodeUrl {
        self.url.clone()
    }

    /// Every blob the store holds at `routing_id`, in ascending
    /// (`stored_at`, `blob_id`) order, read from the blob store and never
    /// through the proxy.
    ///
    /// # Errors
    ///
    /// [`AdversarialNodeError::Storage`] when the blob store fails the read.
    pub async fn held(
        &self,
        routing_id: &[u8; 32],
    ) -> Result<Vec<StoredBlob>, AdversarialNodeError> {
        self.storage
            .query(routing_id, QueryCursor::All, LifetimeFilter::Any, u32::MAX)
            .await
            .map_err(AdversarialNodeError::Storage)
    }

    /// Stops the proxy, then the node server.
    ///
    /// # Errors
    ///
    /// The first failure on the node's side of the proxy while it ran: a
    /// link to the node that failed or closed, a node answer no QUERY
    /// carries, a message that did not encode, or a proxy panic. A client
    /// that hangs up is no failure.
    pub async fn stop(mut self) -> Result<(), AdversarialNodeError> {
        if let Some(proxy) = self.proxy.take() {
            proxy.abort();
            if proxy.await.is_err_and(|e| e.is_panic()) {
                record(&self.fault, AdversarialNodeError::ProxyPanicked);
            }
        }
        self.node.shutdown();
        self.fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map_or(Ok(()), Err)
    }
}

impl Drop for AdversarialNode {
    fn drop(&mut self) {
        if let Some(proxy) = &self.proxy {
            proxy.abort();
        }
        self.node.shutdown();
    }
}

/// What every proxied connection reads.
#[derive(Debug)]
struct Shared {
    node: SocketAddr,
    policy: NodePolicy,
}

type ClientSink = SplitSink<WebSocketStream<TcpStream>, Message>;
type NodeStream = WebSocketStream<MaybeTlsStream<TcpStream>>;
type NodeSink = SplitSink<NodeStream, Message>;
type NodeSource = SplitStream<NodeStream>;

fn ws_config() -> WebSocketConfig {
    WebSocketConfig {
        max_message_size: Some(MAX_WS_MESSAGE),
        max_frame_size: Some(MAX_WS_MESSAGE),
        ..WebSocketConfig::default()
    }
}

async fn bind_loopback() -> Result<TcpListener, AdversarialNodeError> {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(AdversarialNodeError::Listener)
}

/// Keeps the first failure; a later one adds nothing a caller acts on.
fn record(fault: &Mutex<Option<AdversarialNodeError>>, error: AdversarialNodeError) {
    fault
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert(error);
}

/// Admits each frame of `branch` through the store, as a retained PUBLISH
/// at the routing id the frame's identifier derives.
async fn admit_branch(
    store: &NodePublicRecords,
    storage: &BlobStorageBackend,
    branch: &[Vec<u8>],
) -> Result<(), AdversarialNodeError> {
    for (index, frame) in branch.iter().enumerate() {
        let identifier = decode_key_event_frame(frame)
            .map_err(|source| AdversarialNodeError::ForkFrame { index, source })?
            .identifier();
        store
            .admit(
                storage,
                RetainedPublish {
                    kind: NodeRecordKind::KeyEvents,
                    routing_id: routing_id(RoutingKind::KeyEvents, &identifier),
                    recipient_hint: None,
                    blob_id: Sha256::digest(frame).into(),
                    blob: frame.clone(),
                },
            )
            .await
            .map_err(|source| AdversarialNodeError::ForkRefused { index, source })?;
    }
    Ok(())
}

/// Accepts client connections until the task is aborted. Dropping the join
/// set on abort aborts every connection with it.
async fn accept_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    fault: Arc<Mutex<Option<AdversarialNodeError>>>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve(stream, Arc::clone(&shared)));
                }
                Err(error) => {
                    record(&fault, AdversarialNodeError::Listener(error));
                    return;
                }
            },
            Some(done) = connections.join_next() => match done {
                Ok(Ok(())) => {}
                Ok(Err(error)) => record(&fault, error),
                Err(join) => {
                    if join.is_panic() {
                        record(&fault, AdversarialNodeError::ProxyPanicked);
                    }
                }
            },
        }
    }
}

/// Opens one connection to the node.
async fn dial(node: SocketAddr) -> Result<NodeStream, AdversarialNodeError> {
    let (stream, _) = tokio_tungstenite::connect_async_with_config(
        format!("ws://{node}/scp/v1"),
        Some(ws_config()),
        false,
    )
    .await?;
    Ok(stream)
}

/// Proxies one client connection. A client that hangs up or breaks its
/// side ends the connection with `Ok`; a failure on the node's side is the
/// error.
async fn serve(stream: TcpStream, shared: Arc<Shared>) -> Result<(), AdversarialNodeError> {
    let Ok(client) = tokio_tungstenite::accept_async_with_config(stream, Some(ws_config())).await
    else {
        return Ok(());
    };
    let (mut to_client, mut from_client) = client.split();
    let (mut to_node, mut from_node) = dial(shared.node).await?.split();
    loop {
        tokio::select! {
            message = from_client.next() => {
                let Some(Ok(message)) = message else { return Ok(()) };
                if matches!(message, Message::Close(_)) {
                    return Ok(());
                }
                let link = Link {
                    shared: &shared,
                    to_client: &mut to_client,
                    to_node: &mut to_node,
                    from_node: &mut from_node,
                };
                if !link.client_message(message).await? {
                    return Ok(());
                }
            }
            message = from_node.next() => {
                let Some(message) = message else { return Err(AdversarialNodeError::NodeClosed) };
                if !to_client_from_node(&shared.policy, &mut to_client, message?).await? {
                    return Ok(());
                }
            }
        }
    }
}

/// One proxied connection's four halves, for handling one client message.
struct Link<'a> {
    shared: &'a Shared,
    to_client: &'a mut ClientSink,
    to_node: &'a mut NodeSink,
    from_node: &'a mut NodeSource,
}

impl Link<'_> {
    /// Handles one client message; `false` once the client is gone.
    async fn client_message(mut self, message: Message) -> Result<bool, AdversarialNodeError> {
        let Message::Binary(bytes) = message else {
            self.to_node.send(message).await?;
            return Ok(true);
        };
        // A frame that does not decode goes to the node unchanged, which
        // answers it with its own decode refusal.
        let Ok(decoded) = ClientMessage::from_bytes(&bytes) else {
            self.to_node.send(Message::Binary(bytes)).await?;
            return Ok(true);
        };
        match (&self.shared.policy, decoded) {
            (NodePolicy::AcknowledgeAndDiscard, ClientMessage::Publish { ref_id, blob, .. }) => {
                let ok = RelayMessage::Ok {
                    ref_id,
                    blob_id: Some(Sha256::digest(&blob).into()),
                };
                Ok(send_client(self.to_client, &ok).await?)
            }
            (
                NodePolicy::TruncatePage { .. } | NodePolicy::PadPage { .. },
                ClientMessage::Query {
                    routing_id, since, ..
                },
            ) => {
                self.barrier().await?;
                let page = query_page(self.shared.node, bytes).await?;
                let page = rewrite_page(&self.shared.policy, page, routing_id, since);
                for message in &page {
                    if !send_client(self.to_client, message).await? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => {
                self.to_node.send(Message::Binary(bytes)).await?;
                Ok(true)
            }
        }
    }

    /// Returns once the node has handled every message this connection sent
    /// it, forwarding what the node sends meanwhile: the node handles one
    /// connection's messages in order, so its PONG to a PING sent now
    /// follows its answer to each earlier message.
    async fn barrier(&mut self) -> Result<(), AdversarialNodeError> {
        let ts = rand::random::<u64>();
        let ping = ClientMessage::Ping { ts }
            .to_bytes()
            .map_err(AdversarialNodeError::Encode)?;
        self.to_node.send(Message::Binary(ping)).await?;
        loop {
            let message = self
                .from_node
                .next()
                .await
                .ok_or(AdversarialNodeError::NodeClosed)??;
            if let Message::Binary(bytes) = &message
                && matches!(RelayMessage::from_bytes(bytes), Ok(RelayMessage::Pong { ts: answered }) if answered == ts)
            {
                return Ok(());
            }
            // A client gone mid-barrier gets nothing; the page's first send
            // then reports it gone and ends the connection.
            to_client_from_node(&self.shared.policy, self.to_client, message).await?;
        }
    }
}

/// Runs one QUERY on a connection of its own and returns the node's answer:
/// the BLOBs, then the `query_complete` EVENT or the ERR.
async fn query_page(
    node: SocketAddr,
    query: Vec<u8>,
) -> Result<Vec<RelayMessage>, AdversarialNodeError> {
    let (mut to_node, mut from_node) = dial(node).await?.split();
    to_node.send(Message::Binary(query)).await?;
    let largest = usize::try_from(MAX_QUERY_LIMIT).unwrap_or(usize::MAX);
    let mut page = Vec::new();
    loop {
        let message = from_node
            .next()
            .await
            .ok_or(AdversarialNodeError::NodeClosed)??;
        let Message::Binary(bytes) = message else {
            continue;
        };
        let answer = RelayMessage::from_bytes(&bytes)
            .map_err(|e| AdversarialNodeError::NodeAnswer(e.to_string()))?;
        match answer {
            RelayMessage::Blob { .. } if page.len() < largest => page.push(answer),
            RelayMessage::Event { .. } | RelayMessage::Err { .. } => {
                page.push(answer);
                return Ok(page);
            }
            other => {
                return Err(AdversarialNodeError::NodeAnswer(format!(
                    "{other:?} after {} blobs",
                    page.len()
                )));
            }
        }
    }
}

/// The page `policy` serves in place of the node's `page`, whose last
/// message is its EVENT or ERR. A page the node refused passes unchanged.
fn rewrite_page(
    policy: &NodePolicy,
    mut page: Vec<RelayMessage>,
    routing_id: [u8; 32],
    since: Option<u64>,
) -> Vec<RelayMessage> {
    let Some(end) = page.pop() else {
        return page;
    };
    if matches!(end, RelayMessage::Err { .. }) {
        page.push(end);
        return page;
    }
    match policy {
        NodePolicy::TruncatePage { keep } => {
            page.truncate(usize::try_from(*keep).unwrap_or(usize::MAX));
        }
        NodePolicy::PadPage { extra } => {
            // The padding sorts at the page's last second, or at the
            // cursor's second on an empty page, so it reads as part of the
            // page's walk.
            let stored_at = page
                .iter()
                .rev()
                .find_map(|message| match message {
                    RelayMessage::Blob { stored_at, .. } => Some(*stored_at),
                    _ => None,
                })
                .or(since)
                .unwrap_or(0);
            page.extend(extra.iter().map(|blob| RelayMessage::Blob {
                routing_id,
                blob_id: Sha256::digest(blob).into(),
                recipient_hint: None,
                blob_ttl: None,
                stored_at,
                blob: blob.clone(),
            }));
        }
        _ => {}
    }
    page.push(end);
    page
}

/// Forwards one node message to the client, withholding key events under
/// [`NodePolicy::WithholdBranch`]; `false` once the client is gone.
async fn to_client_from_node(
    policy: &NodePolicy,
    to_client: &mut ClientSink,
    message: Message,
) -> Result<bool, AdversarialNodeError> {
    let NodePolicy::WithholdBranch { from_seq } = policy else {
        return Ok(to_client.send(message).await.is_ok());
    };
    let Message::Binary(bytes) = &message else {
        return Ok(to_client.send(message).await.is_ok());
    };
    let Ok(RelayMessage::Blob {
        routing_id,
        recipient_hint,
        blob_ttl,
        stored_at,
        blob,
        ..
    }) = RelayMessage::from_bytes(bytes)
    else {
        return Ok(to_client.send(message).await.is_ok());
    };
    let Some(blob) = withhold(blob, *from_seq)? else {
        return Ok(true);
    };
    let served = RelayMessage::Blob {
        routing_id,
        blob_id: Sha256::digest(&blob).into(),
        recipient_hint,
        blob_ttl,
        stored_at,
        blob,
    };
    send_client(to_client, &served).await
}

/// `blob` without its key events at or above `from_seq`: `None` when none
/// is below it, and `blob` itself when it is no key-event frame or holds
/// none at or above it.
fn withhold(blob: Vec<u8>, from_seq: u64) -> Result<Option<Vec<u8>>, AdversarialNodeError> {
    // `None` keeps `blob`; `Some(served)` replaces it.
    let reframed = match decode_key_event_frame(&blob) {
        Err(_) => None,
        Ok(frame) => {
            let kept: Vec<&[u8]> = frame
                .events()
                .iter()
                .take_while(|event| event.sequence() < from_seq)
                .map(FrameEvent::unit)
                .collect();
            match frame.first() {
                _ if kept.len() == frame.events().len() => None,
                Some(first) if !kept.is_empty() => Some(Some(
                    encode_key_event_frame(&frame.identifier(), first.sequence(), &kept).map_err(
                        |e| AdversarialNodeError::NodeAnswer(format!("re-framing a segment: {e}")),
                    )?,
                )),
                _ => Some(None),
            }
        }
    };
    Ok(reframed.unwrap_or(Some(blob)))
}

/// Sends `message` to the client; `false` once the client is gone.
async fn send_client(
    to_client: &mut ClientSink,
    message: &RelayMessage,
) -> Result<bool, AdversarialNodeError> {
    let bytes = message.to_bytes().map_err(AdversarialNodeError::Encode)?;
    Ok(to_client.send(Message::Binary(bytes)).await.is_ok())
}
