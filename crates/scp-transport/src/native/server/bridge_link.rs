//! A self-hosted node's side of node bridging
//! (`10-infrastructure-and-self-hosting.md` §10.12.4 **Sessions**).
//!
//! [`RelayServer::serve_bridge`] dials a bridge node, sends the
//! `BRIDGE_REGISTER` it is given, and, once the bridge answers `OK`, serves
//! every session the bridge opens on that connection as one connection of
//! the node's frame handling: the session gets its own subscriptions and
//! its own per-connection limits, its per-source limits key on the session's
//! `source_tag`, and every frame that handling writes goes back as a
//! `BRIDGE_DATA` with the session's ID, in order. The node multiplexes every
//! session over that one connection, and sends session frames on no other.
//!
//! Every byte the node holds for the connection is counted by the node
//! itself (§10.12.4 **Backpressure**):
//!
//! - **Inbound, per session.** The node grants `max_blob_size` plus 1,024
//!   bytes when the session opens, before any other frame for it, and grants
//!   back what it handled. It admits a `BRIDGE_DATA` only within that grant
//!   and refuses an empty one, closing the session with `4035` otherwise, so
//!   a session holds at most the grant in payload bytes and at most as many
//!   frames as bytes, in a [`FrameQueue`] that costs one to three bytes per
//!   frame beyond its payload.
//! - **Outbound, per session.** A frame the session's handling writes is
//!   encoded and counted when it is written. A frame that waits for the
//!   bridge's credit counts against
//!   [`RelayConfig::bridged_session_held_bytes`] alone: a delivery past it
//!   closes that session with `4012`, and an answer waits while the session
//!   holds one grant's worth, so a peer that grants no credit fills and
//!   stalls only its own session.
//! - **Outbound, per connection.** A frame the bridge's credit covers moves
//!   to the writer's queue only while its session's frames there and in the
//!   writer stay within one opening grant, whatever credit the bridge
//!   granted, so the connection's credited bytes stay within
//!   [`credited_bound`] by construction and no byte bound closes the
//!   connection. One writer writes the queue one frame at a time; a frame
//!   stays counted until its write completes, and a write that does
//!   not complete within [`RelayConfig::bridged_write_timeout`] closes the
//!   connection, which frees every session (**Connection loss**). The close
//!   frames the node queues for sessions it holds no state for are bounded
//!   by [`control_bound`]; past it the connection closes.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use tokio::sync::{Notify, RwLock};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use scp_relay_client::{ClientMessage, RelayMessage, code};

use super::{
    BlobStorageBackend, BridgeHub, BridgeRegistry, PAYLOAD_OVERHEAD, RelayConfig, RelayPersistence,
    RelayServer, cleanup_connection_subscriptions, handle_client_message, public_records,
};
use crate::native::bridge_session::FrameQueue;
use crate::relay::bridge::BridgeRegistration;
use crate::relay::rate_limit::{PublishRateLimiter, RateSource, SubscribeRateLimiter};
use crate::relay::subscription::{
    self, CountedSink, FrameSink, FrameSinkError, SubscriptionRegistry,
};

/// How long [`RelayServer::serve_bridge`] waits for the connection to the
/// bridge to open, and then for the bridge's answer to its
/// `BRIDGE_REGISTER`.
const BRIDGE_ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// The `ref` of the `BRIDGE_REGISTER` the node sends.
const REGISTER_REF: &str = "bridge-register";

/// The close frames the node queues at once for one bridge connection.
///
/// The bound is one per session it may serve, and 64 for opens it refuses;
/// each is a few dozen bytes. A bridge that leaves more unread is not reading, and the
/// node closes the connection.
#[must_use]
pub const fn control_bound(bridged_sessions: usize) -> usize {
    bridged_sessions.saturating_add(64)
}

/// What [`RelayServer::serve_bridge`] dials and sends (ADR-052 flat
/// configuration).
#[derive(Debug, Clone)]
pub struct BridgeLinkConfig {
    /// The bridge node's URL, `ws://` or `wss://`. The bridge is untrusted
    /// (§10.12.4 **What the bridge can do**): a member authenticates every
    /// record it reads through it, so the node authenticates no bridge.
    pub bridge_url: String,
    /// The signed `BRIDGE_REGISTER` registration (SCP-247). The node holds
    /// no identity: the operator whose identity owns `routing_id` signs it.
    pub registration: BridgeRegistration,
    /// The URL hint the registration carries, when the node has one.
    pub target_node_hint: Option<String>,
}

/// Why [`RelayServer::serve_bridge`] serves no sessions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeLinkError {
    /// The WebSocket connection to the bridge did not open.
    #[error("the bridge node could not be reached: {0}")]
    Connect(String),
    /// The bridge answered the `BRIDGE_REGISTER` with `ERR` (`4030`,
    /// `4031`, `4034` or another code).
    #[error("the bridge node refused the registration with code {code}")]
    Refused {
        /// The bridge's `ERR` code.
        code: u16,
    },
    /// The connection to the bridge did not open, or the bridge answered the
    /// `BRIDGE_REGISTER` with neither `OK` nor `ERR`, within 30 seconds.
    #[error("the bridge node did not answer the registration")]
    Timeout,
    /// The connection closed before the bridge answered.
    #[error("the bridge connection closed before the registration was answered")]
    Closed,
    /// The `BRIDGE_REGISTER` frame did not serialize or could not be written.
    #[error("the registration could not be sent: {0}")]
    Send(String),
}

/// A running registration with one bridge node. Dropping or
/// [`close`](Self::close)-ing it closes the bridge connection, which ends
/// every session the node serves on it (§10.12.4 **Connection loss**).
#[derive(Debug)]
pub struct BridgeLink {
    shared: Arc<LinkState>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BridgeLink {
    /// The sessions the node serves on this bridge connection now.
    #[must_use]
    pub fn served_sessions(&self) -> usize {
        self.shared.table().sessions.len()
    }

    /// The bytes the bridge granted credit for that the connection has not
    /// taken, at most [`credited_bound`].
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.shared.table().unsent
    }

    /// The most credited bytes the connection has left untaken at once.
    #[must_use]
    pub fn peak_held_bytes(&self) -> usize {
        self.shared.table().peak_unsent
    }

    /// The frames the node wrote and could not encode; each closed its
    /// session with `5000` when the node still served it, and a close frame
    /// for a session it no longer serves is only counted.
    #[must_use]
    pub fn encode_failures(&self) -> u64 {
        self.shared.encode_failures.load(Ordering::Relaxed)
    }

    /// Closes the bridge connection and waits until the node has freed every
    /// session it served on it.
    pub async fn close(mut self) {
        self.shared.stop.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }

    /// Waits until the bridge connection closes, from either end, and the
    /// node has freed every session it served on it.
    pub async fn closed(&mut self) {
        if let Some(task) = self.task.as_mut() {
            let _ = task.await;
            self.task = None;
        }
    }
}

impl Drop for BridgeLink {
    fn drop(&mut self) {
        self.shared.stop.cancel();
    }
}

impl RelayServer {
    /// Registers this node with a bridge node and serves every session the
    /// bridge opens to it (§10.12.4 **Sessions**, **Bridge establishment**
    /// steps 1 and 2).
    ///
    /// # Errors
    ///
    /// [`BridgeLinkError::Connect`] when the bridge cannot be reached,
    /// [`BridgeLinkError::Refused`] with the bridge's code when it refuses
    /// the registration, and [`BridgeLinkError::Timeout`],
    /// [`BridgeLinkError::Closed`] or [`BridgeLinkError::Send`] when no
    /// answer arrives.
    pub async fn serve_bridge(
        &self,
        link: BridgeLinkConfig,
    ) -> Result<BridgeLink, BridgeLinkError> {
        let ws_config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
            max_message_size: Some(512 * 1024),
            max_frame_size: Some(512 * 1024),
            ..Default::default()
        };
        let connect =
            tokio_tungstenite::connect_async_with_config(&link.bridge_url, Some(ws_config), true);
        let (ws, _) = tokio::time::timeout(BRIDGE_ANSWER_TIMEOUT, connect)
            .await
            .map_err(|_| BridgeLinkError::Timeout)?
            .map_err(|e| BridgeLinkError::Connect(e.to_string()))?;
        let (mut sink, mut source) = ws.split();

        let registration = link.registration;
        let register = ClientMessage::BridgeRegister {
            ref_id: Some(REGISTER_REF.to_string()),
            routing_id: registration.routing_id,
            public_key: registration.public_key,
            signature: registration.signature,
            timestamp: registration.timestamp,
            target_node_hint: link.target_node_hint,
        };
        let bytes = register
            .to_bytes()
            .map_err(|e| BridgeLinkError::Send(e.to_string()))?;
        sink.send(Message::Binary(bytes))
            .await
            .map_err(|e| BridgeLinkError::Send(e.to_string()))?;
        tokio::time::timeout(BRIDGE_ANSWER_TIMEOUT, registration_answer(&mut source))
            .await
            .map_err(|_| BridgeLinkError::Timeout)??;

        let shared = Arc::new(LinkState::new(self.shared_state()));
        let writer = tokio::spawn(write_frames(sink, Arc::clone(&shared)));
        let task = tokio::spawn(read_frames(source, Arc::clone(&shared), writer));
        Ok(BridgeLink {
            shared,
            task: Some(task),
        })
    }

    /// Clones of the state every connection handler reads.
    fn shared_state(&self) -> NodeState {
        NodeState {
            storage: Arc::clone(&self.storage),
            subscriptions: Arc::clone(&self.subscriptions),
            config: self.config.clone(),
            rate_limiter: self.publish_rate_limiter.clone(),
            persistence: self.persistence.clone(),
            bridge_registry: Arc::clone(&self.bridge_registry),
            bridge_hub: Arc::clone(&self.bridge_hub),
        }
    }
}

type BridgeSource = futures::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

type BridgeSink = futures::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    Message,
>;

/// Reads frames until the bridge answers the `BRIDGE_REGISTER`.
async fn registration_answer(source: &mut BridgeSource) -> Result<(), BridgeLinkError> {
    while let Some(frame) = source.next().await {
        let Ok(Message::Binary(data)) = frame else {
            if frame.is_err() {
                return Err(BridgeLinkError::Closed);
            }
            continue;
        };
        match RelayMessage::from_bytes(&data) {
            Ok(RelayMessage::Ok { ref_id, .. }) if ref_id.as_deref() == Some(REGISTER_REF) => {
                return Ok(());
            }
            Ok(RelayMessage::Err {
                ref_id,
                code: refused,
                ..
            }) if ref_id.as_deref() == Some(REGISTER_REF) => {
                return Err(BridgeLinkError::Refused { code: refused });
            }
            _ => {}
        }
    }
    Err(BridgeLinkError::Closed)
}

/// The node's state that every connection handler, a bridged session's
/// included, reads.
#[derive(Clone)]
struct NodeState {
    storage: Arc<BlobStorageBackend>,
    subscriptions: SubscriptionRegistry,
    config: RelayConfig,
    rate_limiter: PublishRateLimiter,
    persistence: Option<Arc<dyn RelayPersistence>>,
    bridge_registry: Arc<BridgeRegistry>,
    bridge_hub: Arc<BridgeHub>,
}

/// One session the node serves.
struct Served {
    /// Frames the bridge sent and the session's handling has not read.
    inbound: FrameQueue,
    /// Payload bytes the bridge may still send before it exceeds the credit
    /// this node granted.
    window: u64,
    /// Credit to grant the bridge at the writer's next turn.
    grant: u64,
    /// Encoded node frames, in the order the handling wrote them, that wait
    /// for the bridge's credit; they count against this session's bound
    /// only.
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    /// The credit the bridge granted this node and no frame has taken.
    credit: u64,
    /// Payload bytes of this session's frames in `ready` and in the writer,
    /// at most one opening grant whatever credit the bridge granted.
    outstanding: usize,
    /// Wakes the session's handling when a frame arrives.
    arrived: Arc<Notify>,
    stop: CancellationToken,
}

/// The sessions one bridge connection carries, and what the writer owes.
#[derive(Default)]
struct Table {
    /// The highest session ID the bridge opened on the connection, `None`
    /// before the first: the bridge's first ID may be `0` (§10.12.4
    /// **Session identifiers**).
    last_id: Option<u64>,
    sessions: BTreeMap<u64, Served>,
    /// Close frames for sessions the node holds no state for, at most
    /// [`control_bound`].
    closes: VecDeque<(u64, u16)>,
    /// Frames the bridge granted credit for, in the order their credit
    /// arrived, with their session IDs, that the writer has not taken.
    ready: VecDeque<(u64, Vec<u8>)>,
    /// Bytes of the frames in `ready` plus the frame being written: the sum
    /// of every session's `outstanding`, so at most [`credited_bound`].
    unsent: usize,
    peak_unsent: usize,
}

impl Table {
    /// Moves `sid`'s held frames that its credit covers to `ready`, in
    /// order, while the session's outstanding bytes stay within `window`.
    fn promote(&mut self, sid: u64, window: usize) {
        let Self {
            sessions,
            ready,
            unsent,
            peak_unsent,
            ..
        } = self;
        let Some(session) = sessions.get_mut(&sid) else {
            return;
        };
        while let Some(front) = session.held.front() {
            let len = front.len();
            let cost = u64::try_from(len).unwrap_or(u64::MAX);
            if cost > session.credit || session.outstanding.saturating_add(len) > window {
                break;
            }
            let Some(frame) = session.held.pop_front() else {
                break;
            };
            session.credit -= cost;
            session.held_bytes -= len;
            session.outstanding += len;
            ready.push_back((sid, frame));
            *unsent += len;
            *peak_unsent = (*peak_unsent).max(*unsent);
        }
    }
}

/// The most credited bytes a self-hosted node holds for one bridge
/// connection (§10.12.4 **Backpressure**).
///
/// It is one opening grant (`max_blob_size` plus 1,024 bytes) per session
/// the node may serve, 67,371,008 bytes under the defaults, and is derived,
/// not set: each session passes frames to the writer only within one
/// opening grant, whatever credit the bridge grants.
#[must_use]
pub const fn credited_bound(config: &RelayConfig) -> usize {
    config
        .bridged_sessions
        .saturating_mul(config.max_blob_size.saturating_add(PAYLOAD_OVERHEAD))
}

/// One bridge connection's shared state.
struct LinkState {
    node: NodeState,
    /// The owner ID of the bridge connection, which keys its sessions'
    /// source tags in the publish rate limiter.
    bridge: u64,
    /// The credit the node grants a session when it opens, and the most
    /// payload bytes it holds unread for one: room for a frame that carries
    /// a blob of `max_blob_size` (§10.12.4 **Opening grant**).
    window: usize,
    table: StdMutex<Table>,
    /// Wakes the writer.
    work: Notify,
    /// Wakes the handlers that wait for room.
    room: Notify,
    encode_failures: AtomicU64,
    stop: CancellationToken,
}

impl std::fmt::Debug for LinkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkState")
            .field("bridge", &self.bridge)
            .finish_non_exhaustive()
    }
}

/// One frame the writer sends, and the session and payload bytes it frees
/// once sent.
struct Next {
    bytes: Vec<u8>,
    frees: Option<(u64, usize)>,
}

/// What [`LinkState::take`] found for a session's handling.
enum Inbound {
    /// The oldest unread frame, and whether more wait.
    Frame(Vec<u8>, bool),
    /// None waits.
    Empty,
    /// The session is gone.
    Gone,
}

/// How [`LinkState::admit`] answered a frame a session's handling wrote.
enum Admitted {
    Held,
    Wait,
    Refused(FrameSinkError),
}

impl LinkState {
    fn new(node: NodeState) -> Self {
        let window = node.config.max_blob_size.saturating_add(PAYLOAD_OVERHEAD);
        Self {
            node,
            bridge: subscription::next_owner_id(),
            window,
            table: StdMutex::new(Table::default()),
            work: Notify::new(),
            room: Notify::new(),
            encode_failures: AtomicU64::new(0),
            stop: CancellationToken::new(),
        }
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn window_u64(&self) -> u64 {
        u64::try_from(self.window).unwrap_or(u64::MAX)
    }

    /// Frees `sid`, when the node still serves it, with its held frames and
    /// its frames in `ready`; queues a `BRIDGE_SESSION_CLOSE` with `close`
    /// when it is `Some`.
    fn free(&self, sid: u64, close: Option<u16>) {
        let mut table = self.table();
        let Some(session) = table.sessions.remove(&sid) else {
            return;
        };
        let mut dropped = 0;
        table.ready.retain(|(owner, frame)| {
            let keep = *owner != sid;
            if !keep {
                dropped += frame.len();
            }
            keep
        });
        table.unsent = table.unsent.saturating_sub(dropped);
        let overflow = close.is_some_and(|close| self.queue_close(&mut table, sid, close));
        drop(table);
        session.stop.cancel();
        session.arrived.notify_one();
        self.room.notify_waiters();
        self.work.notify_one();
        if overflow {
            self.stop.cancel();
        }
    }

    /// Queues a close; `true` when the queue was already at its bound.
    fn queue_close(&self, table: &mut Table, sid: u64, close: u16) -> bool {
        if table.closes.len() >= control_bound(self.node.config.bridged_sessions) {
            return true;
        }
        table.closes.push_back((sid, close));
        false
    }

    /// Counts a frame that did not encode and closes its session with
    /// `5000` (`INTERNAL_ERROR`): the node never drops a frame unseen.
    fn unencodable(&self, sid: u64, error: &dyn std::fmt::Display) {
        self.encode_failures.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(session_id = sid, %error, "a bridged session's frame did not encode");
        self.free(sid, Some(code::INTERNAL_ERROR));
    }

    /// Takes a frame of `sid`'s handling, or says why not (§10.12.4
    /// **Backpressure**).
    ///
    /// A frame the bridge's credit covers, behind no held frame, goes to
    /// `ready` while the session's outstanding bytes stay within one opening
    /// grant, so the connection's credited bytes stay within
    /// [`credited_bound`] and no byte bound closes the connection. Every
    /// other frame waits in the session's `held` and counts against the
    /// session's bound alone: a delivery past it closes the session with
    /// `4012`, and an answer (`wait`) waits while the session holds a
    /// grant's worth, so it waits only on its own session's credit. A frame
    /// larger than one opening grant, which no session can carry, is counted
    /// with the frames that do not encode and closes its session with
    /// `5000` (`INTERNAL_ERROR`).
    fn admit(&self, sid: u64, bytes: Vec<u8>, wait: bool) -> Admitted {
        let len = bytes.len();
        if len > self.window {
            self.unencodable(
                sid,
                &format_args!("a {len}-byte frame exceeds one opening grant"),
            );
            return Admitted::Refused(FrameSinkError::Full);
        }
        let cost = u64::try_from(len).unwrap_or(u64::MAX);
        let session_bound = self.node.config.bridged_session_held_bytes;
        let mut table = self.table();
        let Table {
            sessions,
            ready,
            unsent,
            peak_unsent,
            ..
        } = &mut *table;
        let Some(session) = sessions.get_mut(&sid) else {
            return Admitted::Refused(FrameSinkError::Closed);
        };
        if session.held.is_empty()
            && cost <= session.credit
            && session.outstanding.saturating_add(len) <= self.window
        {
            session.credit -= cost;
            session.outstanding += len;
            ready.push_back((sid, bytes));
            *unsent += len;
            *peak_unsent = (*peak_unsent).max(*unsent);
            drop(table);
            self.work.notify_one();
            return Admitted::Held;
        }
        if wait && session.held_bytes > 0 && session.held_bytes.saturating_add(len) > self.window {
            return Admitted::Wait;
        }
        if session.held_bytes.saturating_add(len) > session_bound {
            drop(table);
            self.free(sid, Some(code::LIMIT_EXCEEDED));
            return Admitted::Refused(FrameSinkError::Full);
        }
        session.held_bytes += len;
        session.held.push_back(bytes);
        Admitted::Held
    }

    /// Adds the bridge's `bytes` of credit to `sid` and moves the held
    /// frames it covers to the writer.
    fn credit(&self, sid: u64, bytes: u32) {
        let mut table = self.table();
        let Some(session) = table.sessions.get_mut(&sid) else {
            return;
        };
        session.credit = session.credit.saturating_add(u64::from(bytes));
        table.promote(sid, self.window);
        drop(table);
        self.room.notify_waiters();
        self.work.notify_one();
    }

    /// The next frame the writer sends: a queued close first, then a credit
    /// grant, then the next session's held frame that fits the bridge's
    /// credit, each session in turn.
    fn next_frame(&self) -> Option<Result<Next, (u64, String)>> {
        let mut table = self.table();
        if let Some((session_id, close)) = table.closes.pop_front() {
            drop(table);
            let frame = ClientMessage::BridgeSessionClose {
                ref_id: None,
                session_id,
                code: close,
            };
            return Some(
                frame
                    .to_bytes()
                    .map(|bytes| Next { bytes, frees: None })
                    .map_err(|e| (session_id, e.to_string())),
            );
        }
        let granting = table
            .sessions
            .iter_mut()
            .find(|(_, session)| session.grant > 0)
            .map(|(sid, session)| {
                let bytes = u32::try_from(session.grant).unwrap_or(u32::MAX);
                session.grant -= u64::from(bytes);
                session.window = session.window.saturating_add(u64::from(bytes));
                (*sid, bytes)
            });
        if let Some((session_id, bytes)) = granting {
            drop(table);
            let frame = ClientMessage::BridgeSessionCredit {
                ref_id: None,
                session_id,
                bytes,
            };
            return Some(
                frame
                    .to_bytes()
                    .map(|bytes| Next { bytes, frees: None })
                    .map_err(|e| (session_id, e.to_string())),
            );
        }
        let (pick, payload) = table.ready.pop_front()?;
        let len = payload.len();
        drop(table);
        // The frame stays in `unsent` until its write completes.
        let frame = ClientMessage::BridgeData {
            ref_id: None,
            session_id: pick,
            payload,
        };
        Some(
            frame
                .to_bytes()
                .map(|bytes| Next {
                    bytes,
                    frees: Some((pick, len)),
                })
                .map_err(|e| {
                    self.sent(Some((pick, len)));
                    (pick, e.to_string())
                }),
        )
    }

    /// The writer finished with a frame of session `sid` that held `len`
    /// payload bytes: the session may pass its next held frames.
    fn sent(&self, frees: Option<(u64, usize)>) {
        let Some((sid, len)) = frees else {
            return;
        };
        let mut table = self.table();
        table.unsent = table.unsent.saturating_sub(len);
        let Some(session) = table.sessions.get_mut(&sid) else {
            return;
        };
        session.outstanding = session.outstanding.saturating_sub(len);
        table.promote(sid, self.window);
        drop(table);
        self.room.notify_waiters();
        self.work.notify_one();
    }

    /// Hands a `BRIDGE_DATA` payload to session `sid`'s handling when it
    /// fits the credit this node granted; an empty payload or one beyond
    /// that credit closes the session with `4035`. A session the node holds
    /// none for changes nothing.
    fn arrive(&self, sid: u64, payload: &[u8]) {
        let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        let mut table = self.table();
        let Some(session) = table.sessions.get_mut(&sid) else {
            return;
        };
        if payload.is_empty() || len > session.window {
            drop(table);
            self.free(sid, Some(code::BRIDGE_FLOW_VIOLATION));
            return;
        }
        session.window -= len;
        session.inbound.push(payload);
        let arrived = Arc::clone(&session.arrived);
        drop(table);
        arrived.notify_one();
    }

    /// The oldest frame `sid`'s handling has not read and whether more wait.
    fn take(&self, sid: u64) -> Inbound {
        let mut table = self.table();
        let Some(session) = table.sessions.get_mut(&sid) else {
            return Inbound::Gone;
        };
        let popped = session.inbound.pop();
        let more = !session.inbound.is_empty();
        drop(table);
        popped.map_or(Inbound::Empty, |payload| Inbound::Frame(payload, more))
    }

    /// Grants the bridge `bytes` more on `sid` at the writer's next turn;
    /// `false` when the session is gone.
    fn grant_back(&self, sid: u64, bytes: u64) -> bool {
        let mut table = self.table();
        let Some(session) = table.sessions.get_mut(&sid) else {
            return false;
        };
        session.grant = session.grant.saturating_add(bytes);
        drop(table);
        self.work.notify_one();
        true
    }

    /// Takes every session and every frame waiting for the writer, once the
    /// connection is gone.
    fn take_all(&self) -> BTreeMap<u64, Served> {
        let mut table = self.table();
        table.ready.clear();
        table.unsent = 0;
        std::mem::take(&mut table.sessions)
    }

    /// The frames and payload bytes `sid` holds unread.
    #[cfg(test)]
    fn inbound(&self, sid: u64) -> Option<(usize, usize)> {
        self.table()
            .sessions
            .get(&sid)
            .map(|session| (session.inbound.frames(), session.inbound.bytes()))
    }
}

/// What a bridged session's handling and subscriptions write to: each frame
/// is encoded and counted when written (§10.12.4 **Backpressure**).
struct SessionSink {
    link: Arc<LinkState>,
    sid: u64,
}

impl SessionSink {
    fn encode(&self, msg: &RelayMessage) -> Result<Vec<u8>, FrameSinkError> {
        msg.to_bytes().map_err(|e| {
            self.link.unencodable(self.sid, &e);
            FrameSinkError::Closed
        })
    }
}

#[async_trait::async_trait]
impl CountedSink for SessionSink {
    fn try_write(&self, msg: RelayMessage) -> Result<(), FrameSinkError> {
        let bytes = self.encode(&msg)?;
        match self.link.admit(self.sid, bytes, false) {
            Admitted::Held => Ok(()),
            Admitted::Wait => Err(FrameSinkError::Full),
            Admitted::Refused(why) => Err(why),
        }
    }

    async fn write(&self, msg: RelayMessage) -> Result<(), FrameSinkError> {
        let bytes = self.encode(&msg)?;
        // A waiting answer holds its frame once, encoded.
        drop(msg);
        loop {
            // Created before the check, so room made between the check and
            // the wait wakes it (`Notify::notify_waiters`).
            let room = self.link.room.notified();
            match self.link.admit(self.sid, bytes.clone(), true) {
                Admitted::Held => return Ok(()),
                Admitted::Refused(why) => return Err(why),
                Admitted::Wait => room.await,
            }
        }
    }
}

/// Writes the sessions' frames to the bridge, one at a time, until the
/// link stops; a write that fails or outlasts
/// [`RelayConfig::bridged_write_timeout`] stops the link.
///
/// The closing handshake is itself a write, bounded by the same timeout,
/// and is skipped after a write failed, timed out or was abandoned when the
/// link stopped: a bridge that takes no frame takes no close either, and
/// the connection drops with the sink.
async fn write_frames(mut sink: BridgeSink, link: Arc<LinkState>) {
    let timeout = link.node.config.bridged_write_timeout;
    let mut writable = true;
    loop {
        // Created before the check, so work queued between the check and
        // the wait wakes it.
        let work = link.work.notified();
        match link.next_frame() {
            Some(Ok(next)) => {
                let written = tokio::select! {
                    // A write abandoned mid-frame leaves nothing a close
                    // could follow.
                    () = link.stop.cancelled() => {
                        writable = false;
                        break;
                    }
                    written = tokio::time::timeout(timeout, sink.send(Message::Binary(next.bytes))) => written,
                };
                link.sent(next.frees);
                if !matches!(written, Ok(Ok(()))) {
                    tracing::warn!(
                        timed_out = written.is_err(),
                        "the bridge connection took no frame; closing it"
                    );
                    writable = false;
                    break;
                }
            }
            Some(Err((sid, error))) => link.unencodable(sid, &error),
            None => tokio::select! {
                () = link.stop.cancelled() => break,
                () = work => {}
            },
        }
    }
    link.stop.cancel();
    if writable {
        let _ = tokio::time::timeout(timeout, sink.close()).await;
    }
}

/// Reads the bridge's frames until the connection closes or the link stops,
/// then frees every session (§10.12.4 **Connection loss**).
async fn read_frames(
    mut source: BridgeSource,
    link: Arc<LinkState>,
    writer: tokio::task::JoinHandle<()>,
) {
    loop {
        let frame = tokio::select! {
            () = link.stop.cancelled() => break,
            frame = source.next() => frame,
        };
        match frame {
            Some(Ok(Message::Binary(data))) => {
                if let Ok(msg) = RelayMessage::from_bytes(&data) {
                    on_frame(&link, msg);
                }
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    link.stop.cancel();
    let sessions = link.take_all();
    for session in sessions.into_values() {
        session.stop.cancel();
        session.arrived.notify_one();
    }
    link.room.notify_waiters();
    let _ = writer.await;
}

/// Acts on one frame the bridge sent. A frame naming a session the node
/// holds none for changes nothing (§10.12.4 **Closing**); so does every frame
/// other than a session frame, which the bridge sends a registered node only
/// in answer to its own frames.
fn on_frame(link: &Arc<LinkState>, msg: RelayMessage) {
    match msg {
        RelayMessage::BridgeSessionOpen {
            session_id,
            source_tag,
            ..
        } => open_session(link, session_id, source_tag),
        RelayMessage::BridgeData {
            session_id,
            payload,
            ..
        } => link.arrive(session_id, &payload),
        RelayMessage::BridgeSessionCredit {
            session_id, bytes, ..
        } => link.credit(session_id, bytes),
        RelayMessage::BridgeSessionClose { session_id, .. } => link.free(session_id, None),
        _ => {}
    }
}

/// Starts session `sid` with its opening grant queued before any other
/// frame for it, or queues `BRIDGE_SESSION_CLOSE` `4012` beyond the session
/// bound. An ID not above every ID the bridge opened changes nothing.
fn open_session(link: &Arc<LinkState>, sid: u64, source_tag: [u8; 16]) {
    let arrived = Arc::new(Notify::new());
    let stop = CancellationToken::new();
    let mut table = link.table();
    if table.last_id.is_some_and(|last| sid <= last) {
        return;
    }
    table.last_id = Some(sid);
    if table.sessions.len() >= link.node.config.bridged_sessions {
        let overflow = link.queue_close(&mut table, sid, code::LIMIT_EXCEEDED);
        drop(table);
        link.work.notify_one();
        if overflow {
            link.stop.cancel();
        }
        return;
    }
    table.sessions.insert(
        sid,
        Served {
            inbound: FrameQueue::default(),
            window: 0,
            grant: link.window_u64(),
            held: VecDeque::new(),
            held_bytes: 0,
            credit: 0,
            outstanding: 0,
            arrived: Arc::clone(&arrived),
            stop: stop.clone(),
        },
    );
    drop(table);
    link.work.notify_one();
    tokio::spawn(serve_session(
        Arc::clone(link),
        sid,
        source_tag,
        arrived,
        stop,
    ));
}

/// Serves one session as one connection of the node's frame handling, then
/// ends its subscriptions.
async fn serve_session(
    link: Arc<LinkState>,
    sid: u64,
    source_tag: [u8; 16],
    arrived: Arc<Notify>,
    stop: CancellationToken,
) {
    let node = &link.node;
    let owner = subscription::next_owner_id();
    let source = RateSource::BridgeSession {
        bridge: link.bridge,
        source_tag,
    };
    let sink = FrameSink::Counted(Arc::new(SessionSink {
        link: Arc::clone(&link),
        sid,
    }));
    let my_subscriptions: Arc<RwLock<HashSet<[u8; 32]>>> = Arc::new(RwLock::new(HashSet::new()));
    let mut subscribe_rate_limiter =
        SubscribeRateLimiter::new(node.config.rate_limit_subscribes_per_minute);
    let half = link.window_u64() / 2;
    let mut consumed = 0u64;
    loop {
        let wake = arrived.notified();
        let (payload, more) = match link.take(sid) {
            Inbound::Gone => break,
            Inbound::Frame(payload, more) => (payload, more),
            Inbound::Empty => {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    () = wake => continue,
                }
            }
        };
        consumed = consumed.saturating_add(u64::try_from(payload.len()).unwrap_or(u64::MAX));
        match ClientMessage::from_bytes(&payload) {
            Ok(msg) => {
                handle_client_message(
                    msg,
                    owner,
                    source,
                    &sink,
                    &node.storage,
                    &node.subscriptions,
                    &my_subscriptions,
                    &node.config,
                    &node.rate_limiter,
                    &mut subscribe_rate_limiter,
                    node.persistence.as_ref(),
                    &node.bridge_registry,
                    &node.bridge_hub,
                )
                .await;
            }
            Err(e) => {
                let _ = sink.send(public_records::decode_refusal(&e)).await;
            }
        }
        // Grant the handled bytes back once nothing else waits, or once half
        // the window is handled, so a burst of small frames costs one credit
        // frame and the bridge never waits on a frame the node already took.
        if !more || consumed >= half {
            if !link.grant_back(sid, consumed) {
                break;
            }
            consumed = 0;
        }
    }
    cleanup_connection_subscriptions(
        owner,
        &my_subscriptions,
        &node.subscriptions,
        node.persistence.as_ref(),
    )
    .await;
}

#[cfg(test)]
mod tests;
