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
//! Per session the node grants the bridge `max_blob_size` plus 1,024 bytes
//! when the session opens, before any other frame for it, and grants the
//! bytes of each frame back once it has handled the frame. It sends no
//! `BRIDGE_DATA` beyond the credit the bridge granted, holds at most
//! [`RelayConfig::bridged_session_held_bytes`] of written frames that wait for
//! credit, and serves at most [`RelayConfig::bridged_sessions`] sessions;
//! it closes a session over either bound with `BRIDGE_SESSION_CLOSE` `4012`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use tokio::sync::{Notify, RwLock, mpsc};
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

use scp_relay_client::{ClientMessage, RelayMessage, code};

use super::{
    BlobStorageBackend, BridgeHub, BridgeRegistry, PAYLOAD_OVERHEAD, RelayConfig, RelayPersistence,
    RelayServer, cleanup_connection_subscriptions, handle_client_message, public_records,
};
use crate::relay::bridge::BridgeRegistration;
use crate::relay::rate_limit::{PublishRateLimiter, RateSource, SubscribeRateLimiter};
use crate::relay::subscription::{self, SubscriptionRegistry};

/// How long [`RelayServer::serve_bridge`] waits for the connection to the
/// bridge to open, and then for the bridge's answer to its
/// `BRIDGE_REGISTER`.
const BRIDGE_ANSWER_TIMEOUT: Duration = Duration::from_secs(30);

/// The frames queued for the bridge connection's writer. A session handler
/// waits when the queue is full, so the connection's socket paces every
/// session.
const OUTBOUND_QUEUE: usize = 1024;

/// The frames one session's handling queues before its pump takes them, as
/// a listener connection's writer queue holds 256.
const SESSION_QUEUE: usize = 256;

/// The `ref` of the `BRIDGE_REGISTER` the node sends.
const REGISTER_REF: &str = "bridge-register";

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
    stop: CancellationToken,
    shared: Arc<LinkState>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl BridgeLink {
    /// The sessions the node serves on this bridge connection now.
    #[must_use]
    pub fn served_sessions(&self) -> usize {
        self.shared.table().sessions.len()
    }

    /// Closes the bridge connection and waits until the node has freed every
    /// session it served on it.
    pub async fn close(mut self) {
        self.stop.cancel();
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
        self.stop.cancel();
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

        let stop = CancellationToken::new();
        let (out, out_rx) = mpsc::channel(OUTBOUND_QUEUE);
        let shared = Arc::new(LinkState {
            node: self.shared_state(),
            bridge: subscription::next_owner_id(),
            out,
            served: StdMutex::new(Served::default()),
        });
        let writer = tokio::spawn(write_frames(sink, out_rx, stop.clone()));
        let task = tokio::spawn(read_frames(
            source,
            Arc::clone(&shared),
            stop.clone(),
            writer,
        ));
        Ok(BridgeLink {
            stop,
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

/// One bridge connection's shared state.
struct LinkState {
    node: NodeState,
    /// The owner ID of the bridge connection, which keys its sessions'
    /// source tags in the publish rate limiter.
    bridge: u64,
    /// The writer's queue.
    out: mpsc::Sender<ClientMessage>,
    served: StdMutex<Served>,
}

impl std::fmt::Debug for LinkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkState")
            .field("bridge", &self.bridge)
            .finish_non_exhaustive()
    }
}

/// The sessions one bridge connection carries.
#[derive(Default)]
struct Served {
    /// The highest session ID the bridge opened on the connection.
    last_id: u64,
    sessions: HashMap<u64, ServedSession>,
}

/// What the reader holds for one session.
struct ServedSession {
    /// The session's payloads, in order, to its handler. The handler grants
    /// back only what it consumed, so this holds at most the window.
    inbound: mpsc::UnboundedSender<Vec<u8>>,
    /// The credit the bridge granted this node on the session.
    credit: Arc<Credit>,
    /// Payload bytes the bridge may still send before it exceeds the credit
    /// this node granted.
    window: u64,
    stop: CancellationToken,
}

/// Credit the bridge granted on one session, counted in payload bytes.
#[derive(Default)]
struct Credit {
    bytes: StdMutex<u64>,
    changed: Notify,
}

impl Credit {
    fn add(&self, bytes: u32) {
        let mut held = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        *held = held.saturating_add(u64::from(bytes));
        drop(held);
        self.changed.notify_waiters();
    }

    /// Takes `len` bytes when the bridge granted that many.
    fn try_take(&self, len: usize) -> bool {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        let mut held = self.bytes.lock().unwrap_or_else(PoisonError::into_inner);
        if *held < len {
            return false;
        }
        *held -= len;
        true
    }
}

impl LinkState {
    fn table(&self) -> MutexGuard<'_, Served> {
        self.served.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The credit this node grants each session when it opens, and the most
    /// payload bytes it holds unhandled for one: room for a frame that
    /// carries a blob of `max_blob_size` (§10.12.4 **Opening grant**).
    const fn window(&self) -> usize {
        self.node
            .config
            .max_blob_size
            .saturating_add(PAYLOAD_OVERHEAD)
    }

    /// Hands a `BRIDGE_DATA` payload to session `sid`'s handler when it fits
    /// the window this node granted: `Some(true)` when it does, `Some(false)`
    /// for a flow violation, `None` for a session the node holds none for.
    fn take_data(&self, sid: u64, payload: Vec<u8>) -> Option<bool> {
        let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        self.table().sessions.get_mut(&sid).map(|session| {
            if len > session.window {
                return false;
            }
            session.window -= len;
            let _ = session.inbound.send(payload);
            true
        })
    }

    /// Widens the window the bridge may fill on `sid` by `bytes`; `false`
    /// when the session closed.
    fn widen(&self, sid: u64, bytes: u64) -> bool {
        self.table()
            .sessions
            .get_mut(&sid)
            .map(|session| session.window = session.window.saturating_add(bytes))
            .is_some()
    }

    /// Frees `sid` and sends `BRIDGE_SESSION_CLOSE` with `close`, when the
    /// session is still open.
    async fn close_session(&self, sid: u64, close: u16) {
        let Some(session) = self.table().sessions.remove(&sid) else {
            return;
        };
        session.stop.cancel();
        let _ = self
            .out
            .send(ClientMessage::BridgeSessionClose {
                ref_id: None,
                session_id: sid,
                code: close,
            })
            .await;
    }
}

/// Writes the queued frames to the bridge until the queue closes, the link
/// stops or a write fails.
async fn write_frames(
    mut sink: BridgeSink,
    mut out: mpsc::Receiver<ClientMessage>,
    stop: CancellationToken,
) {
    loop {
        let frame = tokio::select! {
            () = stop.cancelled() => break,
            frame = out.recv() => frame,
        };
        let Some(frame) = frame else { break };
        let Ok(bytes) = frame.to_bytes() else {
            continue;
        };
        if sink.send(Message::Binary(bytes)).await.is_err() {
            break;
        }
    }
    let _ = sink.close().await;
}

/// Reads the bridge's frames until the connection closes or the link stops,
/// then frees every session (§10.12.4 **Connection loss**).
async fn read_frames(
    mut source: BridgeSource,
    link: Arc<LinkState>,
    stop: CancellationToken,
    writer: tokio::task::JoinHandle<()>,
) {
    loop {
        let frame = tokio::select! {
            () = stop.cancelled() => break,
            frame = source.next() => frame,
        };
        match frame {
            Some(Ok(Message::Binary(data))) => {
                if let Ok(msg) = RelayMessage::from_bytes(&data) {
                    on_frame(&link, msg).await;
                }
            }
            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
            Some(Ok(_)) => {}
        }
    }
    stop.cancel();
    let sessions = std::mem::take(&mut link.table().sessions);
    for session in sessions.into_values() {
        session.stop.cancel();
    }
    let _ = writer.await;
}

/// Acts on one frame the bridge sent. A frame naming a session the node
/// holds none for changes nothing (§10.12.4 **Closing**); so does every frame
/// other than a session frame, which the bridge sends a registered node only
/// in answer to its own frames.
async fn on_frame(link: &Arc<LinkState>, msg: RelayMessage) {
    match msg {
        RelayMessage::BridgeSessionOpen {
            session_id,
            source_tag,
            ..
        } => open_session(link, session_id, source_tag).await,
        RelayMessage::BridgeData {
            session_id,
            payload,
            ..
        } => {
            if link.take_data(session_id, payload) == Some(false) {
                link.close_session(session_id, code::BRIDGE_FLOW_VIOLATION)
                    .await;
            }
        }
        RelayMessage::BridgeSessionCredit {
            session_id, bytes, ..
        } => {
            let credit = link
                .table()
                .sessions
                .get(&session_id)
                .map(|session| Arc::clone(&session.credit));
            if let Some(credit) = credit {
                credit.add(bytes);
            }
        }
        RelayMessage::BridgeSessionClose { session_id, .. } => {
            let closed = link.table().sessions.remove(&session_id);
            if let Some(session) = closed {
                session.stop.cancel();
            }
        }
        _ => {}
    }
}

/// Starts session `sid`: grants the opening credit before any other frame
/// for it, or answers `BRIDGE_SESSION_CLOSE` `4012` beyond the session
/// bound. An ID not above every ID the bridge opened changes nothing.
async fn open_session(link: &Arc<LinkState>, sid: u64, source_tag: [u8; 16]) {
    let window = link.window();
    let (inbound, inbound_rx) = mpsc::unbounded_channel();
    let credit = Arc::new(Credit::default());
    let stop = CancellationToken::new();
    let admitted = {
        let mut table = link.table();
        if sid <= table.last_id {
            return;
        }
        table.last_id = sid;
        if table.sessions.len() >= link.node.config.bridged_sessions {
            false
        } else {
            table.sessions.insert(
                sid,
                ServedSession {
                    inbound,
                    credit: Arc::clone(&credit),
                    window: u64::try_from(window).unwrap_or(u64::MAX),
                    stop: stop.clone(),
                },
            );
            true
        }
    };
    if !admitted {
        let _ = link
            .out
            .send(ClientMessage::BridgeSessionClose {
                ref_id: None,
                session_id: sid,
                code: code::LIMIT_EXCEEDED,
            })
            .await;
        return;
    }
    let _ = link
        .out
        .send(ClientMessage::BridgeSessionCredit {
            ref_id: None,
            session_id: sid,
            bytes: u32::try_from(window).unwrap_or(u32::MAX),
        })
        .await;
    let (tx, rx) = mpsc::channel(SESSION_QUEUE);
    tokio::spawn(pump(Arc::clone(link), sid, rx, credit, stop.clone()));
    tokio::spawn(serve_session(
        Arc::clone(link),
        sid,
        source_tag,
        inbound_rx,
        tx,
        stop,
    ));
}

/// Serves one session as one connection of the node's frame handling, then
/// ends its subscriptions.
async fn serve_session(
    link: Arc<LinkState>,
    sid: u64,
    source_tag: [u8; 16],
    mut inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    tx: mpsc::Sender<RelayMessage>,
    stop: CancellationToken,
) {
    let node = &link.node;
    let owner = subscription::next_owner_id();
    let source = RateSource::BridgeSession {
        bridge: link.bridge,
        source_tag,
    };
    let my_subscriptions: Arc<RwLock<HashSet<[u8; 32]>>> = Arc::new(RwLock::new(HashSet::new()));
    let mut subscribe_rate_limiter =
        SubscribeRateLimiter::new(node.config.rate_limit_subscribes_per_minute);
    let half = u64::try_from(link.window() / 2).unwrap_or(u64::MAX);
    let mut consumed = 0u64;
    loop {
        let payload = tokio::select! {
            biased;
            () = stop.cancelled() => break,
            payload = inbound.recv() => payload,
        };
        let Some(payload) = payload else { break };
        consumed = consumed.saturating_add(u64::try_from(payload.len()).unwrap_or(u64::MAX));
        match ClientMessage::from_bytes(&payload) {
            Ok(msg) => {
                handle_client_message(
                    msg,
                    owner,
                    source,
                    &tx,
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
                let _ = tx.send(public_records::decode_refusal(&e)).await;
            }
        }
        // Grant the handled bytes back once nothing else waits, or once half
        // the window is handled, so a burst of small frames costs one credit
        // frame and the bridge never waits on a frame the node already took.
        if inbound.is_empty() || consumed >= half {
            let grant = std::mem::take(&mut consumed);
            if !grant_back(&link, sid, grant).await {
                break;
            }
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

/// Widens the window the bridge may fill on `sid` by `bytes` and grants the
/// bridge that credit; `false` when the session closed meanwhile.
async fn grant_back(link: &LinkState, sid: u64, bytes: u64) -> bool {
    if !link.widen(sid, bytes) {
        return false;
    }
    link.out
        .send(ClientMessage::BridgeSessionCredit {
            ref_id: None,
            session_id: sid,
            bytes: u32::try_from(bytes).unwrap_or(u32::MAX),
        })
        .await
        .is_ok()
}

/// Carries the frames one session's handling writes to the bridge as
/// `BRIDGE_DATA`, in order and within the credit the bridge granted, and
/// closes the session with `4012` when the frames that wait for credit
/// exceed the node's held-frame bound (§10.12.4 **Backpressure**).
async fn pump(
    link: Arc<LinkState>,
    sid: u64,
    mut frames: mpsc::Receiver<RelayMessage>,
    credit: Arc<Credit>,
    stop: CancellationToken,
) {
    let bound = link.node.config.bridged_session_held_bytes;
    let mut held: VecDeque<Vec<u8>> = VecDeque::new();
    let mut held_bytes = 0usize;
    loop {
        // Created before the flush, so a grant during it wakes the wait.
        let granted = credit.changed.notified();
        while held
            .front()
            .is_some_and(|front| credit.try_take(front.len()))
        {
            let Some(payload) = held.pop_front() else {
                break;
            };
            held_bytes -= payload.len();
            let data = ClientMessage::BridgeData {
                ref_id: None,
                session_id: sid,
                payload,
            };
            if link.out.send(data).await.is_err() {
                return;
            }
        }
        // Only frames the flush could not send count against the bound.
        if held_bytes > bound {
            link.close_session(sid, code::LIMIT_EXCEEDED).await;
            return;
        }
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            frame = frames.recv() => {
                let Some(frame) = frame else { return };
                if let Ok(bytes) = frame.to_bytes() {
                    held_bytes = held_bytes.saturating_add(bytes.len());
                    held.push_back(bytes);
                }
            }
            () = granted => {}
        }
    }
}

#[cfg(test)]
mod tests;
