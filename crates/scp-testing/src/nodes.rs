//! A node that misbehaves on the wire, for identity tests (SCP-367).
//!
//! [`AdversarialNode`] runs the node's own public-record store,
//! [`NodePublicRecords`] (SCP-366, `09-security-model.md` §9.10.12), inside
//! the node's own WebSocket server on a loopback port, and puts a frame proxy
//! on a second loopback port in front of it. Clients dial the proxy, which
//! applies one [`NodePolicy`]: it rewrites QUERY pages, answers PUBLISH or
//! QUERY itself, holds or delays answers, or starts the node over a store
//! seeded, bounded or clocked so that it serves what the policy names. Every
//! record a client reads comes from the store's selection unless the policy
//! itself names the bytes it adds, drops or changes.
//!
//! **The page walk.** A policy that changes which frames a QUERY page holds
//! ([`NodePolicy::TruncatePage`], [`NodePolicy::PadPage`],
//! [`NodePolicy::WithholdBranch`], [`NodePolicy::WithholdSuffix`],
//! [`NodePolicy::CorruptRecords`]) answers QUERY on the proxy and owns the
//! walk's cursor (`09-security-model.md` §9.7.4.2 R9: the cursor is the
//! (`stored_at`, `blob_id`) of the last frame a page returned, and a source
//! is exhausted when a page returns no frame). The proxy builds the routing
//! id's served sequence from the store's own selection, keeps a map from
//! each cursor it served that the store does not hold to the store position
//! it stands for, and pages that sequence. Every cursor the proxy serves
//! names one store position for the node's lifetime, whichever connection
//! presents it, so a walk to exhaustion ends, serves every stored blob the
//! policy does not withhold exactly once, and serves no withheld one, also
//! while other walks run against the same node. Before it answers, the proxy
//! sends the client's QUERY to the node on a second node connection that
//! the client's connection keeps for its QUERYs, and a QUERY the node
//! refuses gets the node's ERR unchanged.
//!
//! **Ordering.** Before the proxy answers a message itself, it waits for the
//! node to answer a PING on the client's connection, so every message the
//! client sent earlier has reached the store and its answer has reached the
//! client.

// `lib.rs` already gates this module behind `testing`. The file repeats the
// gate because scp-testing's `test_double_gating` test parses each file alone
// and fails on a declaration of `AdversarialNode` that carries no gate of its
// own.
#![cfg(feature = "testing")]

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures::stream::{SplitSink, SplitStream};
use futures::{SinkExt, StreamExt};
use scp_did::{DidError, NodeUrl};
use scp_kel::{RoutingKind, routing_id};
use scp_node::public_records::{NodePublicRecords, PublicRecordTerms, QuotaLimit};
use scp_protocol::discovery::push::PushMessageError;
use scp_protocol::node::{
    FrameEvent, KeyEventFrameError, NodeRecordKind, decode_key_event_frame, encode_key_event_frame,
};
use scp_relay_client::{
    ClientMessage, DEFAULT_QUERY_LIMIT, MAX_QUERY_LIMIT, NodeEvent, RelayMessage,
    RelayProtocolError,
};
use scp_transport::native::public_records::{
    PublicRecordRefusal, PublicRecordStore, PublicRecords, RetainedPublish, blob_message,
    query_blobs,
};
use scp_transport::native::server::{RelayConfig, RelayError, RelayServer, ShutdownHandle};
use scp_transport::native::storage::{
    BlobStorage, BlobStorageBackend, InMemoryBlobStorage, LifetimeFilter, QueryCursor,
    StorageError, StoredBlob, StoredLifetime,
};
use scp_transport::relay::push_gate::{LiveRelayUrl, PushReservation};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;

/// The largest WebSocket message either side of the proxy accepts: the
/// node server's own cap, twice the 256 KiB blob bound.
const MAX_WS_MESSAGE: usize = 512 * 1024;

/// The connection and rate bounds of the node behind the proxy. The proxy
/// opens one node connection per client and one more per QUERY it answers,
/// and a burst test publishes hundreds of blobs in one second, so the
/// ADR-004 defaults (10 connections per IP, 100 PUBLISH per second) would
/// refuse a test's traffic for reasons no policy names.
const NODE_CONNECTIONS: usize = 4096;
const NODE_PUBLISHES_PER_SECOND: u32 = 1_000_000;
const NODE_SUBSCRIBES_PER_MINUTE: u32 = 1_000_000;

/// The most cursors the proxy keeps for frames the store does not hold, and
/// the most client messages one connection holds under
/// [`NodePolicy::DelayAnswers`]. A test that passes either fails with
/// [`AdversarialNodeError::ProxyBound`] in place of a growing proxy.
const MAX_SERVED_CURSORS: usize = 65_536;
const MAX_DELAYED_MESSAGES: usize = 4096;

/// How long the accept loop waits after a failed `accept` before it accepts
/// again, so a listener out of descriptors does not spin.
const ACCEPT_RETRY: Duration = Duration::from_millis(10);

/// The longest close reason a WebSocket Close frame carries (RFC 6455
/// §5.5: a 125-byte control payload less the 2-byte code).
const MAX_CLOSE_REASON: usize = 123;

/// How the node misbehaves (`09-security-model.md` §9.10.12, §9.9.1,
/// §9.7.4.2 R9 and R10, §9.7.4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodePolicy {
    /// Serves what the store admitted and selected, unchanged.
    Honest,
    /// Ends every QUERY page that holds two or more blobs `drop_last` blobs
    /// early, keeping at least one, and still sends `query_complete`. The
    /// next page resumes after the last blob served, so a walk to an empty
    /// page reads every blob, and a client that stops on a short page does
    /// not. A page of one blob, which every page at QUERY limit 1 is,
    /// passes unchanged: no page shorter than one blob is a page.
    TruncatePage {
        /// How many blobs to drop from the end of each page.
        drop_last: NonZeroU32,
    },
    /// Appends a BLOB carrying each of `extra`, with `blob_id` its
    /// SHA-256, to every QUERY page that holds a stored blob. The store
    /// never admitted these bytes. An empty page gets no padding, so a walk
    /// still ends. The padding carries the page's last `stored_at` unless
    /// an earlier page that ends at another store position already served
    /// that cursor; it then carries the lowest later second whose cursor
    /// no other page and no stored blob holds, so each page's padding
    /// cursor names that page's end alone.
    PadPage {
        /// The bytes of each appended blob, in order.
        extra: Vec<Vec<u8>>,
    },
    /// Stamps every blob the node stores with `stored_at`, so one second
    /// holds every blob and only the `after_blob` cursor pages them.
    FixedClock {
        /// The unix second every stored blob carries.
        stored_at: u64,
    },
    /// Admits each of `frames` through the store before the node accepts
    /// its first connection, so QUERY serves records no client published
    /// to this node: a chain ahead of a client's, or a fork beside it.
    Preload {
        /// Key-event record frames (§9.10.12), each admitted at the
        /// `scp:did:` routing id its `identifier` derives, in order; the
        /// store must admit each one.
        frames: Vec<Vec<u8>>,
    },
    /// Writes each of `records` to blob storage as a retained record
    /// without the store's admission check, before the node accepts its
    /// first connection, so QUERY serves bytes an honest store refuses: an
    /// illegal event, a mangled unit, another identity's record at an
    /// address, or a node-list record no pin names. The store replays every
    /// stored frame at a `scp:did:` routing id when it admits a PUBLISH
    /// there, so after this policy writes a record that does not decode as
    /// a key-event frame at such a routing id, a later honest PUBLISH at it
    /// gets `5000`.
    ServeUnadmitted {
        /// The records, in write order.
        records: Vec<UnadmittedRecord>,
    },
    /// Serves no key event named in `events` and no event that descends
    /// from one, while the store holds them: one branch of a fork withheld
    /// (§9.9.1, §9.7.4.3). A frame whose first event is withheld is
    /// dropped; a frame that holds a withheld event after a served one is
    /// cut to the events before it. Every BLOB the node sends is filtered:
    /// QUERY pages, SUBSCRIBE backfill and live delivery. Only a key-event
    /// log is filtered: a retained key-event frame at the `scp:did:` routing
    /// id its identifier derives. Any other blob passes uncut.
    WithholdBranch {
        /// Preimage digests of the events to withhold.
        events: Vec<[u8; 32]>,
    },
    /// Serves no key event at or above `from_seq`: a genuine prefix
    /// truncated before a compromise marking (§9.7.4.3). A frame that
    /// starts there is dropped and a frame that crosses it is cut to the
    /// events below it, on every BLOB the node sends. As for
    /// [`NodePolicy::WithholdBranch`], only a retained key-event frame at
    /// its `scp:did:` routing id is cut.
    WithholdSuffix {
        /// The first sequence the node hides.
        from_seq: u64,
    },
    /// Serves every blob with its last byte changed, so the bytes a client
    /// reads differ from the bytes the store holds (the read probe of
    /// §9.7.4.2 R10), on every BLOB the node sends.
    CorruptRecords,
    /// Answers every PUBLISH with `OK` and the blob's `blob_id`, and
    /// forwards none of them to the store.
    AcknowledgeAndDiscard,
    /// Answers every PUBLISH with an ERR carrying `code`, a legal frame
    /// included, and forwards none of them to the store.
    RejectPublish {
        /// The ADR-004 error code each PUBLISH gets.
        code: u16,
    },
    /// Forwards the first `pages` QUERYs the node receives, counted across
    /// every connection and routing id, and never answers a later one, so a
    /// page walk reads its first pages and then stalls: a source that
    /// answered and was not read to exhaustion (`09-security-model.md`
    /// §9.7.4.2 R11).
    StallQueriesAfter {
        /// How many QUERYs the node answers.
        pages: NonZeroU32,
    },
    /// Never answers the messages `messages` names and keeps the connection
    /// open.
    Silence {
        /// Which client messages go unanswered.
        messages: Silenced,
    },
    /// Forwards each client message to the node `by` after it arrived, in
    /// arrival order, so every answer reaches the client `by` late.
    DelayAnswers {
        /// How late each message reaches the node: not zero, and short
        /// enough that the clock can add it to the present instant.
        by: Duration,
    },
    /// Bounds `class` at `bound` blobs per routing id, below the bound the
    /// caller's terms give it and below `u32::MAX`, so the write past
    /// `bound` gets ADR-004's `5001`.
    Refuse {
        /// The class the node fills.
        class: RefusedClass,
        /// The blobs of `class` one routing id may hold.
        bound: u32,
    },
}

/// A record [`NodePolicy::ServeUnadmitted`] writes past the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnadmittedRecord {
    /// The routing id the record is stored at.
    pub routing_id: [u8; 32],
    /// The record's bytes.
    pub blob: Vec<u8>,
}

/// The client messages [`NodePolicy::Silence`] leaves unanswered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Silenced {
    /// Every QUERY; every other message is answered.
    Queries,
    /// Every message.
    Everything,
}

/// The quota classes the store charges a write to today, which
/// [`NodePolicy::Refuse`] can fill (`09-security-model.md` §9.10.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusedClass {
    /// Retained public records.
    RetainedPublicRecords,
    /// TTL blobs.
    TtlBlobs,
}

/// What [`AdversarialNode::start`] runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdversarialNodeConfig {
    /// The operator terms the store runs under;
    /// [`PublicRecordTerms::UNCONFIGURED`] for a node with no quota and no
    /// pinned node list.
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
    /// The policy changes no frame, so the node would behave as
    /// [`NodePolicy::Honest`]: an empty list, or a zero delay.
    #[error("the policy changes nothing on the wire: {0:?}")]
    InertPolicy(Box<NodePolicy>),
    /// A [`NodePolicy::Refuse`] bound is not below the bound the terms give
    /// its class, or is `u32::MAX`, so the policy refuses nothing a test
    /// can write.
    #[error("refuse bound {bound} on {class:?} is not below the terms' {terms:?}")]
    RefuseNotBelowTerms {
        /// The class the policy names.
        class: RefusedClass,
        /// The policy's bound.
        bound: u32,
        /// The terms' bound on the class.
        terms: QuotaLimit,
    },
    /// A [`NodePolicy::DelayAnswers`] delay that the clock cannot add to
    /// the present instant.
    #[error("a delay of {0:?} passes the clock's range")]
    DelayTooLong(Duration),
    /// A [`NodePolicy::Preload`] frame is no key-event record frame.
    #[error("preload frame {index}: {source}")]
    PreloadFrame {
        /// The frame's position in the list.
        index: usize,
        /// Why the frame did not decode.
        #[source]
        source: KeyEventFrameError,
    },
    /// The store refused a [`NodePolicy::Preload`] frame.
    #[error("preload frame {index} refused: {source}")]
    PreloadRefused {
        /// The frame's position in the list.
        index: usize,
        /// The store's refusal.
        #[source]
        source: PublicRecordRefusal,
    },
    /// Blob storage failed a [`NodePolicy::ServeUnadmitted`] write.
    #[error("unadmitted record {index}: {source}")]
    Unadmitted {
        /// The record's position in the list.
        index: usize,
        /// The storage failure.
        #[source]
        source: StorageError,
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
    /// The node answered a QUERY with a message no QUERY answer carries,
    /// or a stored frame did not re-frame.
    #[error("the node's answer: {0}")]
    NodeAnswer(String),
    /// A message the proxy sends did not encode.
    #[error("encoding a message: {0}")]
    Encode(#[source] RelayProtocolError),
    /// A client QUERY named a cursor (`since`, `after_blob`) that the
    /// proxy never served, under a policy that owns the walk's cursor.
    #[error("never served the QUERY cursor ({since}, {after_blob:02x?})")]
    UnservedCursor {
        /// The cursor's `since`.
        since: u64,
        /// The cursor's `after_blob`.
        after_blob: [u8; 32],
    },
    /// A served cursor would name a second store position: the proxy
    /// would have moved its entry, or the store now holds a blob at the
    /// cursor whose entry names another position.
    #[error("a served cursor would name a second position: ({since}, {blob_id:02x?})")]
    CursorCollision {
        /// The cursor's `stored_at`.
        since: u64,
        /// The cursor's `blob_id`.
        blob_id: [u8; 32],
    },
    /// A test passed one of the proxy's bounds on what it keeps.
    #[error("proxy bound passed: {0}")]
    ProxyBound(&'static str),
    /// A proxy task panicked.
    #[error("a proxy task panicked")]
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
    /// Every PUBLISH the proxy received from a client.
    publishes: Arc<AtomicU64>,
    node: ShutdownHandle,
    proxy: Option<JoinHandle<()>>,
    stop: CancellationToken,
    cut_links: CancellationToken,
    fault: Arc<Mutex<Option<AdversarialNodeError>>>,
}

impl AdversarialNode {
    /// Starts the store and its server on one loopback port and the proxy
    /// clients dial on another.
    ///
    /// # Errors
    ///
    /// `InertPolicy` for a policy that changes nothing, `RefuseNotBelowTerms`
    /// for a `Refuse` the terms already impose, `PreloadFrame` or
    /// `PreloadRefused` for a `Preload` frame the store does not admit,
    /// `Unadmitted` for a `ServeUnadmitted` write storage fails, and
    /// `Listener`, `Url`, `Reservation` or `Node` when a listener or the
    /// server does not start.
    pub async fn start(config: AdversarialNodeConfig) -> Result<Self, AdversarialNodeError> {
        let AdversarialNodeConfig { mut terms, policy } = config;
        refuse_inert(&policy)?;
        if let NodePolicy::Refuse { class, bound } = policy {
            let limit = match class {
                RefusedClass::RetainedPublicRecords => &mut terms.quotas.retained_public_records,
                RefusedClass::TtlBlobs => &mut terms.quotas.ttl_blobs,
            };
            let below_terms = match *limit {
                QuotaLimit::Blobs(held) => bound < held,
                QuotaLimit::Unbounded => true,
            };
            if !below_terms || bound == u32::MAX {
                return Err(AdversarialNodeError::RefuseNotBelowTerms {
                    class,
                    bound,
                    terms: *limit,
                });
            }
            *limit = QuotaLimit::Blobs(bound);
        }

        let proxy_listener = bind_loopback().await?;
        let proxy_addr = proxy_listener
            .local_addr()
            .map_err(AdversarialNodeError::Listener)?;
        let url = NodeUrl::new(&format!("ws://{proxy_addr}/scp/v1"))
            .map_err(|e| AdversarialNodeError::Url(Box::new(e)))?;
        let live = LiveRelayUrl::new(
            PushReservation::new(url.as_str()).map_err(AdversarialNodeError::Reservation)?,
        );

        let blobs = match policy {
            NodePolicy::FixedClock { stored_at } => {
                InMemoryBlobStorage::with_clock(Arc::new(move || stored_at))
            }
            _ => InMemoryBlobStorage::new(),
        };
        let storage = Arc::new(BlobStorageBackend::from(blobs));
        let store = Arc::new(NodePublicRecords::new(terms));
        match &policy {
            NodePolicy::Preload { frames } => {
                preload(store.as_ref(), storage.as_ref(), frames).await?;
            }
            NodePolicy::ServeUnadmitted { records } => {
                write_unadmitted(storage.as_ref(), records).await?;
            }
            _ => {}
        }

        let server = RelayServer::new(
            RelayConfig {
                public_records: PublicRecords::Store(store),
                delivery_jitter_ms: 0,
                max_connections_per_ip: NODE_CONNECTIONS,
                max_total_connections: NODE_CONNECTIONS,
                rate_limit_publishes_per_second: NODE_PUBLISHES_PER_SECOND,
                rate_limit_subscribes_per_minute: NODE_SUBSCRIBES_PER_MINUTE,
                ..RelayConfig::defaults(live.clone())
            },
            Arc::clone(&storage),
        );
        let (node, node_addr) = server
            .start_with_listener(bind_loopback().await?)
            .await
            .map_err(AdversarialNodeError::Node)?;

        let fault = Arc::new(Mutex::new(None));
        let stop = CancellationToken::new();
        let cut_links = CancellationToken::new();
        let publishes = Arc::new(AtomicU64::new(0));
        let shared = Arc::new(Shared {
            node: node_addr,
            policy,
            storage: Arc::clone(&storage),
            live,
            cursors: Mutex::new(HashMap::new()),
            cut_links: cut_links.clone(),
            publishes: Arc::clone(&publishes),
            queries: AtomicU32::new(0),
        });
        let proxy = tokio::spawn(accept_loop(
            proxy_listener,
            shared,
            Arc::clone(&fault),
            stop.clone(),
        ));
        Ok(Self {
            url,
            storage,
            publishes,
            node,
            proxy: Some(proxy),
            stop,
            cut_links,
            fault,
        })
    }

    /// The URL clients dial: the proxy's.
    #[must_use]
    pub fn url(&self) -> NodeUrl {
        self.url.clone()
    }

    /// How many PUBLISH messages the proxy received from clients since the
    /// node started, whatever the node or the policy then did with each:
    /// a refused or discarded PUBLISH counts.
    #[must_use]
    pub fn publishes_received(&self) -> u64 {
        self.publishes.load(Ordering::SeqCst)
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

    /// Deletes `blob_id` from the blob store, never through the proxy or
    /// the node's DELETE, which deletes no blob while the node stores no
    /// delete claim (ADR-004 operation 5). Returns whether the store held it.
    ///
    /// # Errors
    ///
    /// [`AdversarialNodeError::Storage`] when the blob store fails the delete.
    pub async fn delete_held(&self, blob_id: &[u8; 32]) -> Result<bool, AdversarialNodeError> {
        self.storage
            .delete(blob_id)
            .await
            .map_err(AdversarialNodeError::Storage)
    }

    /// Makes the node close every proxied link, open now or opened later,
    /// by sending it a message past its size bound, which the node answers
    /// by dropping the connection. Each proxied connection then records
    /// the fault, sends its client a Close frame carrying it, and ends, and
    /// [`stop`](Self::stop) returns the first such fault.
    pub fn close_node_links(&self) {
        self.cut_links.cancel();
    }

    /// Stops the proxy, waits for every proxied connection to end, then
    /// stops the node server.
    ///
    /// # Errors
    ///
    /// The first failure on the node's side of the proxy while it ran: a
    /// link to the node that failed or closed, a node answer no QUERY
    /// carries, a message that did not encode, a proxy bound passed, a
    /// listener failure no client caused, or a proxy panic. A client that
    /// hangs up is no failure.
    pub async fn stop(mut self) -> Result<(), AdversarialNodeError> {
        self.stop.cancel();
        if let Some(proxy) = self.proxy.take()
            && proxy.await.is_err_and(|e| e.is_panic())
        {
            record(&self.fault, AdversarialNodeError::ProxyPanicked);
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
        self.stop.cancel();
        if let Some(proxy) = &self.proxy {
            proxy.abort();
        }
        self.node.shutdown();
    }
}

/// Refuses a policy value under which the proxy changes nothing.
fn refuse_inert(policy: &NodePolicy) -> Result<(), AdversarialNodeError> {
    let inert = match policy {
        NodePolicy::PadPage { extra } => extra.is_empty(),
        NodePolicy::Preload { frames } => frames.is_empty(),
        NodePolicy::ServeUnadmitted { records } => records.is_empty(),
        NodePolicy::WithholdBranch { events } => events.is_empty(),
        NodePolicy::DelayAnswers { by } => by.is_zero(),
        _ => false,
    };
    if inert {
        return Err(AdversarialNodeError::InertPolicy(Box::new(policy.clone())));
    }
    if let NodePolicy::DelayAnswers { by } = policy {
        delayed_until(*by)?;
    }
    Ok(())
}

/// The instant `by` from now.
fn delayed_until(by: Duration) -> Result<Instant, AdversarialNodeError> {
    Instant::now()
        .checked_add(by)
        .ok_or(AdversarialNodeError::DelayTooLong(by))
}

/// What every proxied connection reads.
#[derive(Debug)]
struct Shared {
    node: SocketAddr,
    policy: NodePolicy,
    storage: Arc<BlobStorageBackend>,
    /// The node's own reservation, so the proxy selects what the node's
    /// QUERY selects.
    live: LiveRelayUrl,
    /// Every cursor the proxy served under a page policy, keyed by
    /// (routing id, `stored_at`, served `blob_id`), to the store position
    /// (`stored_at`, `blob_id`) it stands for: itself for a blob served
    /// unchanged, the blob it stands for when cut or changed, and the
    /// page's last blob for padding. Kept across connections, so a walk
    /// that reconnects keeps its place, and kept after the store deletes or
    /// expires the blob, so a served cursor is never refused.
    ///
    /// Invariant: an entry, once written, never changes, so every cursor
    /// the proxy serves names exactly one store position for the node's
    /// lifetime, whichever connection presents it. A cut or changed blob's
    /// cursor is unique because each stored blob it stands for rewrites to
    /// distinct bytes; a padding cursor is unique because the proxy picks
    /// its `stored_at` so that no entry and no stored blob holds it, under
    /// the same lock acquisition that writes it ([`serve_page`]). A write
    /// that would move an entry, and a QUERY whose cursor's entry names
    /// another position than the blob the store now holds at that cursor,
    /// end the connection with [`AdversarialNodeError::CursorCollision`]; a
    /// cursor with no entry ends it with
    /// [`AdversarialNodeError::UnservedCursor`].
    cursors: Mutex<HashMap<CursorKey, Position>>,
    cut_links: CancellationToken,
    /// Every PUBLISH a client sent, counted before any policy reads it.
    publishes: Arc<AtomicU64>,
    /// Every QUERY a client sent, across connections, for
    /// [`NodePolicy::StallQueriesAfter`].
    queries: AtomicU32,
}

type Position = (u64, [u8; 32]);
type CursorKey = ([u8; 32], u64, [u8; 32]);
type ClientSink = SplitSink<WebSocketStream<TcpStream>, Message>;
type ClientSource = SplitStream<WebSocketStream<TcpStream>>;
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

/// Admits each frame through the store, as a retained PUBLISH at the
/// routing id the frame's identifier derives.
async fn preload(
    store: &NodePublicRecords,
    storage: &BlobStorageBackend,
    frames: &[Vec<u8>],
) -> Result<(), AdversarialNodeError> {
    for (index, frame) in frames.iter().enumerate() {
        let identifier = decode_key_event_frame(frame)
            .map_err(|source| AdversarialNodeError::PreloadFrame { index, source })?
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
            .map_err(|source| AdversarialNodeError::PreloadRefused { index, source })?;
    }
    Ok(())
}

/// Writes each record to blob storage as a retained record, at the
/// admission counter one above every counter its routing id holds, as the
/// store numbers the records it admits.
async fn write_unadmitted(
    storage: &BlobStorageBackend,
    records: &[UnadmittedRecord],
) -> Result<(), AdversarialNodeError> {
    for (index, record) in records.iter().enumerate() {
        let failed = |source| AdversarialNodeError::Unadmitted { index, source };
        let held = storage
            .query(
                &record.routing_id,
                QueryCursor::All,
                LifetimeFilter::Any,
                u32::MAX,
            )
            .await
            .map_err(failed)?;
        let admission = held
            .iter()
            .filter_map(|stored| stored.lifetime.admission())
            .max()
            .map_or(0, |highest| highest.saturating_add(1));
        storage
            .store(
                record.routing_id,
                Sha256::digest(&record.blob).into(),
                None,
                StoredLifetime::Retained {
                    admission,
                    branches: 0,
                },
                record.blob.clone(),
            )
            .await
            .map_err(failed)?;
    }
    Ok(())
}

/// Accepts client connections until `stop` is cancelled, then aborts every
/// connection still open and records what each ended with.
async fn accept_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    fault: Arc<Mutex<Option<AdversarialNodeError>>>,
    stop: CancellationToken,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            () = stop.cancelled() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve(stream, Arc::clone(&shared)));
                }
                Err(error) => {
                    // A client that resets before `accept` returns is the
                    // client's doing; any other error is the listener's.
                    if !matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionAborted
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::Interrupted
                    ) {
                        record(&fault, AdversarialNodeError::Listener(error));
                    }
                    tokio::time::sleep(ACCEPT_RETRY).await;
                }
            },
            Some(done) = connections.join_next() => settle(&fault, done),
        }
    }
    connections.abort_all();
    while let Some(done) = connections.join_next().await {
        settle(&fault, done);
    }
}

/// Records what one connection task ended with; a task `stop` aborted
/// ended with nothing to record.
fn settle(
    fault: &Mutex<Option<AdversarialNodeError>>,
    done: Result<Result<(), AdversarialNodeError>, JoinError>,
) {
    match done {
        Ok(Ok(())) => {}
        Ok(Err(error)) => record(fault, error),
        Err(join) => {
            if join.is_panic() {
                record(fault, AdversarialNodeError::ProxyPanicked);
            }
        }
    }
}

/// Opens one connection to the node.
async fn dial(node: SocketAddr) -> Result<NodeStream, AdversarialNodeError> {
    let (stream, _) = tokio_tungstenite::connect_async_with_config(
        format!("ws://{node}/scp/v1"),
        Some(ws_config()),
        true,
    )
    .await?;
    Ok(stream)
}

/// Proxies one client connection. A client that hangs up or breaks its
/// side ends the connection with `Ok`; a failure on the node's side is the
/// error, which the client also receives as the reason of a Close frame.
async fn serve(stream: TcpStream, shared: Arc<Shared>) -> Result<(), AdversarialNodeError> {
    // A client already gone fails its handshake next.
    let _ = stream.set_nodelay(true);
    let Ok(client) = tokio_tungstenite::accept_async_with_config(stream, Some(ws_config())).await
    else {
        return Ok(());
    };
    let (mut to_client, from_client) = client.split();
    let result = proxy(&shared, &mut to_client, from_client).await;
    if let Err(error) = &result {
        let reason = close_reason(&error.to_string());
        let close = Message::Close(Some(CloseFrame {
            code: CloseCode::Error,
            reason: Cow::Owned(reason),
        }));
        // A client already gone cannot read the reason; `stop` still
        // returns the fault.
        let _delivered = to_client.send(close).await.is_ok();
    }
    result
}

/// `text` cut to the longest prefix a Close frame carries, at a character
/// boundary.
fn close_reason(text: &str) -> String {
    let mut end = text.len().min(MAX_CLOSE_REASON);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// The body of [`serve`] once the client's handshake is done.
async fn proxy(
    shared: &Shared,
    to_client: &mut ClientSink,
    mut from_client: ClientSource,
) -> Result<(), AdversarialNodeError> {
    let (mut to_node, mut from_node) = dial(shared.node).await?.split();
    let mut delayed: VecDeque<(Instant, Message)> = VecDeque::new();
    let mut query_conn: Option<NodeStream> = None;
    let mut severed = false;
    loop {
        let due = delayed.front().map(|(at, _)| *at);
        tokio::select! {
            message = from_client.next() => {
                let Some(Ok(message)) = message else { return Ok(()) };
                if matches!(message, Message::Close(_)) {
                    return Ok(());
                }
                let link = Link {
                    shared,
                    to_client: &mut *to_client,
                    to_node: &mut to_node,
                    from_node: &mut from_node,
                    delayed: &mut delayed,
                    query_conn: &mut query_conn,
                };
                if !link.client_message(message).await? {
                    return Ok(());
                }
            }
            message = from_node.next() => {
                let Some(message) = message else { return Err(AdversarialNodeError::NodeClosed) };
                if !to_client_from_node(shared, to_client, message?).await? {
                    return Ok(());
                }
            }
            () = sleep_until(due), if due.is_some() => {
                if let Some((_, message)) = delayed.pop_front() {
                    to_node.send(message).await?;
                }
            }
            () = shared.cut_links.cancelled(), if !severed => {
                severed = true;
                to_node.send(Message::Binary(vec![0; MAX_WS_MESSAGE + 1])).await?;
            }
        }
    }
}

async fn sleep_until(due: Option<Instant>) {
    if let Some(due) = due {
        tokio::time::sleep_until(due).await;
    }
}

/// One proxied connection's halves, for handling one client message.
struct Link<'a> {
    shared: &'a Shared,
    to_client: &'a mut ClientSink,
    to_node: &'a mut NodeSink,
    from_node: &'a mut NodeSource,
    delayed: &'a mut VecDeque<(Instant, Message)>,
    /// The node connection this client's connection keeps for the QUERYs
    /// the proxy answers, dialled at the first one. It carries no
    /// subscription, so no delivery enters a page.
    query_conn: &'a mut Option<NodeStream>,
}

impl Link<'_> {
    /// Handles one client message; `false` once the client is gone.
    async fn client_message(mut self, message: Message) -> Result<bool, AdversarialNodeError> {
        if let Message::Binary(bytes) = &message
            && matches!(
                ClientMessage::from_bytes(bytes),
                Ok(ClientMessage::Publish { .. })
            )
        {
            self.shared.publishes.fetch_add(1, Ordering::SeqCst);
        }
        match &self.shared.policy {
            NodePolicy::Silence {
                messages: Silenced::Everything,
            } => return Ok(true),
            NodePolicy::DelayAnswers { by } => {
                if self.delayed.len() >= MAX_DELAYED_MESSAGES {
                    return Err(AdversarialNodeError::ProxyBound(
                        "client messages held under DelayAnswers",
                    ));
                }
                self.delayed.push_back((delayed_until(*by)?, message));
                return Ok(true);
            }
            _ => {}
        }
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
                self.barrier().await?;
                let ok = RelayMessage::Ok {
                    ref_id,
                    blob_id: Some(Sha256::digest(&blob).into()),
                };
                send_client(self.to_client, &ok).await
            }
            (NodePolicy::RejectPublish { code }, ClientMessage::Publish { ref_id, .. }) => {
                self.barrier().await?;
                let err = RelayMessage::Err {
                    ref_id,
                    code: *code,
                    msg: "refused".to_owned(),
                };
                send_client(self.to_client, &err).await
            }
            (
                NodePolicy::Silence {
                    messages: Silenced::Queries,
                },
                ClientMessage::Query { .. },
            ) => Ok(true),
            (NodePolicy::StallQueriesAfter { pages }, ClientMessage::Query { .. }) => {
                if self.shared.queries.fetch_add(1, Ordering::SeqCst) < pages.get() {
                    self.to_node.send(Message::Binary(bytes)).await?;
                }
                Ok(true)
            }
            (
                policy,
                ClientMessage::Query {
                    routing_id,
                    since,
                    after_blob,
                    limit,
                    ..
                },
            ) if rewrites_pages(policy) => {
                self.barrier().await?;
                let page = answer_query(
                    self.shared,
                    self.query_conn,
                    bytes,
                    PageRequest {
                        routing_id,
                        since,
                        after_blob,
                        limit,
                    },
                )
                .await?;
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
            // A client gone mid-barrier gets nothing; the answer's first
            // send then reports it gone and ends the connection.
            to_client_from_node(self.shared, self.to_client, message).await?;
        }
    }
}

/// Whether `policy` answers QUERY on the proxy and owns the walk's cursor.
const fn rewrites_pages(policy: &NodePolicy) -> bool {
    matches!(
        policy,
        NodePolicy::TruncatePage { .. }
            | NodePolicy::PadPage { .. }
            | NodePolicy::WithholdBranch { .. }
            | NodePolicy::WithholdSuffix { .. }
            | NodePolicy::CorruptRecords
    )
}

/// Whether `policy` changes the blobs a BLOB message carries, on every path
/// a BLOB reaches the client.
const fn rewrites_blobs(policy: &NodePolicy) -> bool {
    matches!(
        policy,
        NodePolicy::WithholdBranch { .. }
            | NodePolicy::WithholdSuffix { .. }
            | NodePolicy::CorruptRecords
    )
}

/// A client QUERY's fields.
struct PageRequest {
    routing_id: [u8; 32],
    since: Option<u64>,
    after_blob: Option<[u8; 32]>,
    limit: Option<u32>,
}

/// One blob of a routing id's served sequence: the blob served and the
/// store position it stands for.
struct Item {
    store: Position,
    served: StoredBlob,
}

/// The page the proxy serves for one QUERY: the node's ERR when the node
/// refuses the QUERY, otherwise a page of the routing id's served sequence
/// after the client's cursor, then the node's `query_complete` with its
/// `count` set to the BLOBs the page holds. A node that misbehaves on
/// purpose sends a count that matches what it sent, so no policy is
/// visible in the count alone (ADR-004 operation 4).
async fn answer_query(
    shared: &Shared,
    query_conn: &mut Option<NodeStream>,
    query: Vec<u8>,
    request: PageRequest,
) -> Result<Vec<RelayMessage>, AdversarialNodeError> {
    let link = match query_conn {
        Some(link) => link,
        None => query_conn.insert(dial(shared.node).await?),
    };
    let mut checked = query_node(link, query).await?;
    let end = match checked.pop() {
        Some(end @ RelayMessage::Event { .. }) => end,
        Some(refused @ RelayMessage::Err { .. }) => return Ok(vec![refused]),
        other => {
            return Err(AdversarialNodeError::NodeAnswer(format!(
                "a QUERY answer ending in {other:?}"
            )));
        }
    };
    let PageRequest {
        routing_id,
        since,
        after_blob,
        limit,
    } = request;
    let limit = usize::try_from(limit.unwrap_or(DEFAULT_QUERY_LIMIT)).unwrap_or(usize::MAX);
    let sequence = served_sequence(shared, routing_id).await?;
    // The node accepted the QUERY, so its cursor and limit are valid.
    let cursor = match (since, after_blob) {
        (Some(since), Some(after)) => {
            let mapped = shared
                .cursors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(routing_id, since, after))
                .copied();
            let Some(position) = mapped else {
                return Err(AdversarialNodeError::UnservedCursor {
                    since,
                    after_blob: after,
                });
            };
            // A blob the store came to hold at a cursor that stands for
            // another position would give the cursor two meanings.
            let stored_here = || sequence.iter().any(|item| item.store == (since, after));
            if position != (since, after) && stored_here() {
                return Err(AdversarialNodeError::CursorCollision {
                    since,
                    blob_id: after,
                });
            }
            QueryCursor::After {
                since: position.0,
                blob_id: position.1,
            }
        }
        (Some(since), None) => QueryCursor::Since(since),
        (None, _) => QueryCursor::All,
    };
    let mut page: Vec<&Item> = sequence
        .iter()
        .filter(|item| cursor.admits(item.store.0, &item.store.1))
        .take(limit)
        .collect();
    if let NodePolicy::TruncatePage { drop_last } = &shared.policy {
        let dropped = usize::try_from(drop_last.get()).unwrap_or(usize::MAX);
        let kept = page.len().saturating_sub(dropped).max(1).min(page.len());
        page.truncate(kept);
    }
    let mut answer: Vec<RelayMessage> = serve_page(shared, routing_id, &sequence, &page)?
        .into_iter()
        .map(blob_message)
        .collect();
    let end = match end {
        RelayMessage::Event {
            ref_id,
            event: NodeEvent::QueryComplete { .. },
        } => RelayMessage::Event {
            ref_id,
            event: NodeEvent::QueryComplete {
                count: u32::try_from(answer.len())
                    .map_err(|_| AdversarialNodeError::ProxyBound("page count"))?,
            },
        },
        other => other,
    };
    answer.push(end);
    Ok(answer)
}

/// The blobs of one page: `page`, then any `PadPage` padding, with every
/// cursor among them written to [`Shared::cursors`]. The padding's cursor
/// is chosen and written under one acquisition of the map's lock, held
/// from the choice to the last write, so two pages that end in one second
/// never choose one padding cursor, on any runtime. The guard is a
/// `std::sync::MutexGuard`, which is not `Send`, so the function cannot
/// await while it holds the lock.
fn serve_page(
    shared: &Shared,
    routing_id: [u8; 32],
    sequence: &[Item],
    page: &[&Item],
) -> Result<Vec<StoredBlob>, AdversarialNodeError> {
    let mut cursors = shared
        .cursors
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let mut padding = Vec::new();
    if let (NodePolicy::PadPage { extra }, Some(last)) = (&shared.policy, page.last()) {
        let ids: Vec<[u8; 32]> = extra
            .iter()
            .map(|blob| Sha256::digest(blob).into())
            .collect();
        let stored_at = padding_second(&cursors, routing_id, sequence, last.store, &ids)?;
        padding.extend(extra.iter().zip(ids).map(|(blob, blob_id)| Item {
            store: last.store,
            served: StoredBlob {
                blob_id,
                stored_at,
                lifetime: StoredLifetime::Retained {
                    admission: 0,
                    branches: 0,
                },
                recipient_hint: None,
                blob: blob.clone(),
                ..last.served.clone()
            },
        }));
    }
    let served: Vec<&Item> = page.iter().copied().chain(padding.iter()).collect();
    remember(&mut cursors, routing_id, &served)?;
    drop(cursors);
    Ok(served.into_iter().map(|item| item.served.clone()).collect())
}

/// Writes the store position of every served blob's cursor, never moving
/// an entry already written.
fn remember(
    cursors: &mut HashMap<CursorKey, Position>,
    routing_id: [u8; 32],
    served: &[&Item],
) -> Result<(), AdversarialNodeError> {
    for item in served {
        let key = (routing_id, item.served.stored_at, item.served.blob_id);
        match cursors.get(&key) {
            Some(position) if *position == item.store => {}
            Some(_) => {
                return Err(AdversarialNodeError::CursorCollision {
                    since: key.1,
                    blob_id: key.2,
                });
            }
            None if cursors.len() >= MAX_SERVED_CURSORS => {
                return Err(AdversarialNodeError::ProxyBound("served cursors"));
            }
            None => {
                cursors.insert(key, item.store);
            }
        }
    }
    Ok(())
}

/// The `stored_at` a page's padding carries: the page's last second when
/// each padding cursor there is free or already names the page's end
/// `last`, otherwise the lowest later second where it is. A cursor is free
/// when the cursor map holds no entry for it and no stored blob sits at
/// it, so no two pages that end at different store positions share a
/// padding cursor.
fn padding_second(
    cursors: &HashMap<CursorKey, Position>,
    routing_id: [u8; 32],
    sequence: &[Item],
    last: Position,
    ids: &[[u8; 32]],
) -> Result<u64, AdversarialNodeError> {
    let mut second = last.0;
    // Each second skipped is one an entry or a stored blob holds, so the
    // search ends within the map's size plus the sequence's length.
    for _ in 0..=MAX_SERVED_CURSORS.saturating_add(sequence.len()) {
        let fits = ids.iter().all(|id| {
            let names_last = cursors
                .get(&(routing_id, second, *id))
                .is_none_or(|position| *position == last);
            names_last && !sequence.iter().any(|item| item.store == (second, *id))
        });
        if fits {
            return Ok(second);
        }
        second = second
            .checked_add(1)
            .ok_or(AdversarialNodeError::ProxyBound("padding seconds"))?;
    }
    Err(AdversarialNodeError::ProxyBound("padding seconds"))
}

/// Runs one QUERY on `link`, a node connection that carries nothing else,
/// and returns the node's answer: the BLOBs, then the `query_complete`
/// EVENT or the ERR.
async fn query_node(
    link: &mut NodeStream,
    query: Vec<u8>,
) -> Result<Vec<RelayMessage>, AdversarialNodeError> {
    link.send(Message::Binary(query)).await?;
    let largest = usize::try_from(MAX_QUERY_LIMIT).unwrap_or(usize::MAX);
    let mut page = Vec::new();
    loop {
        let message = link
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

/// Every blob the policy serves at `routing_id`, in the store's
/// (`stored_at`, `blob_id`) order: the node's own selection, each blob
/// rewritten by the policy, with a dropped blob left out. No two served
/// blobs carry one `blob_id`. The withholding policies cut only a retained
/// key-event frame at the `scp:did:` routing id its identifier derives
/// ([`in_key_event_log`]), where the store refuses a frame whose first
/// event it already holds, so no two stored frames there cut to one
/// prefix; a TTL blob, or a frame at any other routing id, passes uncut.
/// Changing the last byte maps distinct blobs to distinct blobs.
async fn served_sequence(
    shared: &Shared,
    routing_id: [u8; 32],
) -> Result<Vec<Item>, AdversarialNodeError> {
    let held = held_at(shared, routing_id).await?;
    sequence_of(&shared.policy, held)
}

/// Every blob the node's QUERY selects at `routing_id`.
async fn held_at(
    shared: &Shared,
    routing_id: [u8; 32],
) -> Result<Vec<StoredBlob>, AdversarialNodeError> {
    query_blobs(
        &shared.live,
        shared.storage.as_ref(),
        routing_id,
        QueryCursor::All,
        u32::MAX,
    )
    .await
    .map_err(AdversarialNodeError::Storage)
}

/// The served sequence `policy` makes of `held`, the blobs of one routing
/// id in the store's order.
fn sequence_of(
    policy: &NodePolicy,
    held: Vec<StoredBlob>,
) -> Result<Vec<Item>, AdversarialNodeError> {
    let rewrite = Rewrite::new(policy, &held);
    let mut sequence = Vec::with_capacity(held.len());
    for stored in held {
        let store = (stored.stored_at, stored.blob_id);
        if let Some(served) = rewrite.apply(stored)? {
            sequence.push(Item { store, served });
        }
    }
    Ok(sequence)
}

/// How a policy rewrites one stored blob.
enum Rewrite {
    /// Serves the blob unchanged.
    Keep,
    /// Drops key events whose digest the set holds.
    Withhold(HashSet<[u8; 32]>),
    /// Drops key events at or above the sequence.
    Below(u64),
    /// Changes the blob's last byte.
    Corrupt,
}

impl Rewrite {
    /// The rewrite `policy` applies to the blobs of one routing id, `held`
    /// being every blob the store holds there.
    fn new(policy: &NodePolicy, held: &[StoredBlob]) -> Self {
        match policy {
            NodePolicy::WithholdBranch { events } => Self::Withhold(withheld(events, held)),
            NodePolicy::WithholdSuffix { from_seq } => Self::Below(*from_seq),
            NodePolicy::CorruptRecords => Self::Corrupt,
            _ => Self::Keep,
        }
    }

    /// `stored` as the policy serves it, its `blob_id` the digest of the
    /// bytes served; `None` when the policy serves none of it.
    fn apply(&self, stored: StoredBlob) -> Result<Option<StoredBlob>, AdversarialNodeError> {
        let blob = match self {
            Self::Keep => return Ok(Some(stored)),
            Self::Withhold(_) | Self::Below(_) if !in_key_event_log(&stored) => {
                return Ok(Some(stored));
            }
            Self::Withhold(withheld) => {
                cut_frame(&stored.blob, |event| !withheld.contains(&event.digest()))?
            }
            Self::Below(from_seq) => cut_frame(&stored.blob, |event| event.sequence() < *from_seq)?,
            Self::Corrupt => {
                let mut blob = stored.blob.clone();
                match blob.last_mut() {
                    Some(last) => *last ^= 0x01,
                    None => blob.push(0x01),
                }
                Some(blob)
            }
        };
        Ok(blob.map(|blob| StoredBlob {
            blob_id: Sha256::digest(&blob).into(),
            blob,
            ..stored
        }))
    }
}

/// Whether `stored` is part of a key-event log: a retained key-event frame
/// at the `scp:did:` routing id its identifier derives. Only there does the
/// store refuse a frame whose first event it already holds, so only there
/// do no two stored frames cut to one prefix.
fn in_key_event_log(stored: &StoredBlob) -> bool {
    stored.lifetime.admission().is_some()
        && decode_key_event_frame(&stored.blob).is_ok_and(|frame| {
            routing_id(RoutingKind::KeyEvents, &frame.identifier()) == stored.routing_id
        })
}

/// `named` and the digest of every event of the key-event log in `held`
/// that descends from a named event.
fn withheld(named: &[[u8; 32]], held: &[StoredBlob]) -> HashSet<[u8; 32]> {
    let mut withheld: HashSet<[u8; 32]> = named.iter().copied().collect();
    let edges: Vec<([u8; 32], [u8; 32])> = held
        .iter()
        .filter(|stored| in_key_event_log(stored))
        .filter_map(|stored| decode_key_event_frame(&stored.blob).ok())
        .flat_map(|frame| {
            frame
                .events()
                .map(|event| (event.digest(), *event.predecessor()))
                .collect::<Vec<_>>()
        })
        .collect();
    loop {
        let mut grew = false;
        for (digest, predecessor) in &edges {
            if withheld.contains(predecessor) && withheld.insert(*digest) {
                grew = true;
            }
        }
        if !grew {
            return withheld;
        }
    }
}

/// `blob` cut to its leading key events that `served` admits: the bytes
/// unchanged when it is no key-event frame or every event is served,
/// `None` when its first event is not served, and a frame of the served
/// prefix otherwise.
fn cut_frame(
    blob: &[u8],
    served: impl Fn(&FrameEvent<'_>) -> bool,
) -> Result<Option<Vec<u8>>, AdversarialNodeError> {
    let Ok(frame) = decode_key_event_frame(blob) else {
        return Ok(Some(blob.to_vec()));
    };
    let kept: Vec<&[u8]> = frame
        .events()
        .take_while(|event| served(event))
        .map(FrameEvent::unit)
        .collect();
    if kept.len() == frame.event_count() {
        return Ok(Some(blob.to_vec()));
    }
    if kept.is_empty() {
        return Ok(None);
    }
    encode_key_event_frame(&frame.identifier(), frame.first().sequence(), &kept)
        .map(Some)
        .map_err(|e| AdversarialNodeError::NodeAnswer(format!("re-framing a segment: {e}")))
}

/// Forwards one node message to the client, rewritten under a policy that
/// rewrites blobs; `false` once the client is gone.
async fn to_client_from_node(
    shared: &Shared,
    to_client: &mut ClientSink,
    message: Message,
) -> Result<bool, AdversarialNodeError> {
    if !rewrites_blobs(&shared.policy) {
        return Ok(to_client.send(message).await.is_ok());
    }
    let Message::Binary(bytes) = &message else {
        return Ok(to_client.send(message).await.is_ok());
    };
    let Ok(RelayMessage::Blob {
        routing_id,
        blob_id,
        recipient_hint,
        blob_ttl,
        stored_at,
        blob,
    }) = RelayMessage::from_bytes(bytes)
    else {
        return Ok(to_client.send(message).await.is_ok());
    };
    // A blob the store holds is served as the routing id's served sequence
    // serves it, so SUBSCRIBE and QUERY agree; one the store no longer
    // holds is rewritten alone.
    let held = held_at(shared, routing_id).await?;
    let served = if held.iter().any(|stored| stored.blob_id == blob_id) {
        sequence_of(&shared.policy, held)?
            .into_iter()
            .find(|item| item.store.1 == blob_id)
            .map(|item| item.served)
    } else {
        Rewrite::new(&shared.policy, &held).apply(StoredBlob {
            routing_id,
            blob_id,
            recipient_hint,
            lifetime: blob_ttl.map_or(
                StoredLifetime::Retained {
                    admission: 0,
                    branches: 0,
                },
                StoredLifetime::Ttl,
            ),
            stored_at,
            blob,
        })?
    };
    match served {
        Some(served) => send_client(to_client, &blob_message(served)).await,
        None => Ok(true),
    }
}

/// Sends `message` to the client; `false` once the client is gone.
async fn send_client(
    to_client: &mut ClientSink,
    message: &RelayMessage,
) -> Result<bool, AdversarialNodeError> {
    let bytes = message.to_bytes().map_err(AdversarialNodeError::Encode)?;
    Ok(to_client.send(Message::Binary(bytes)).await.is_ok())
}
