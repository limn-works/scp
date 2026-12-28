//! A peer's session through a bridge node to a self-hosted node
//! (`10-infrastructure-and-self-hosting.md` §10.12.4 **Sessions**).
//!
//! [`NativeRelayAdapter::open_bridge_session`] opens a session on the
//! adapter's connection to a bridge node and returns a [`BridgeSession`].
//! The caller sends ADR-004 client frames on it and receives the self-hosted
//! node's frames in the order the node wrote them. The handle grants and
//! honours credit itself (§10.12.4 **Backpressure**): it grants
//! [`SESSION_WINDOW`] bytes when the bridge's `OK` arrives, grants the
//! bytes of each frame back as the caller consumes it, and sends a frame
//! only within the credit the bridge granted. Dropping or closing the handle
//! sends `BRIDGE_SESSION_CLOSE` with code `0`.
//!
//! [`NativeRelayAdapter::open_bridge_session`]: super::adapter::NativeRelayAdapter::open_bridge_session

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard, PoisonError};

use tokio::sync::Notify;

use scp_relay_client::{ClientMessage, MAX_BLOB_SIZE, RelayMessage, code};

use super::client::NativeRelayClient;
use crate::error::TransportError;
use crate::relay::bridge_sessions::PAYLOAD_OVERHEAD;

/// The most payload bytes one session frame carries, and the credit a peer
/// grants when the bridge's `OK` arrives.
///
/// The value leaves room for a frame that carries a blob of the protocol's
/// `max_blob_size` (§10.12.4 **Data**, **Opening grant**). The peer never
/// holds more unconsumed bytes than this per session, because it grants
/// back only what the caller consumed.
pub const SESSION_WINDOW: usize = MAX_BLOB_SIZE + PAYLOAD_OVERHEAD;

/// Why a bridge session could not open, or ended (§10.12.4 **Opening**,
/// **Closing**, **Connection loss**).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BridgeSessionError {
    /// `ERR` `4030`: the bridge node brokers no bridging.
    #[error("the bridge node brokers no bridging (4030)")]
    BridgingNotSupported,
    /// `ERR` `4031`: the session would exceed a session cap of the bridge.
    #[error("the bridge node refused the session at a session cap (4031)")]
    SessionLimitExceeded,
    /// `ERR` `4032`: the bridge holds no registration for the target.
    #[error("the bridge node holds no registration for the target (4032)")]
    TargetNotFound,
    /// `ERR` `4003`: the bridge refused the session ID as not greater than
    /// every ID this connection used.
    #[error("the bridge node refused the session ID (4003)")]
    InvalidSessionId,
    /// The bridge refused the open with another `ERR` code, or answered it
    /// with a frame that is neither `OK` nor `ERR`.
    #[error("the bridge node refused the session open with code {code}")]
    OpenRefused {
        /// The `ERR` code, or `4000` for an answer of another kind.
        code: u16,
    },
    /// The bridge answered no `OK` or `ERR` to the open in time.
    #[error("the bridge node did not answer the session open")]
    OpenTimedOut,
    /// The bridge or the self-hosted node closed the session with
    /// `BRIDGE_SESSION_CLOSE`, or this peer closed it for a flow violation
    /// (`4035`).
    #[error("the session closed with code {code}")]
    Closed {
        /// The `BRIDGE_SESSION_CLOSE` code.
        code: u16,
    },
    /// The connection to the bridge node dropped, which ends every session
    /// on it (§10.12.4 **Connection loss**).
    #[error("the connection to the bridge node dropped")]
    ConnectionLost,
    /// A client frame serializes to more bytes than one session frame
    /// carries, so the bridge would close the session with `4010`.
    #[error("a frame of {len} bytes exceeds the session payload limit of {max}")]
    FrameTooLarge {
        /// The serialized frame's length.
        len: usize,
        /// [`SESSION_WINDOW`].
        max: usize,
    },
    /// A client frame did not serialize.
    #[error("the frame did not serialize: {0}")]
    Encode(String),
    /// A session payload did not decode as a node-to-client frame. The
    /// session stays open.
    #[error("a session payload is not a node frame")]
    MalformedFrame,
}

/// The frames one session holds unhandled, kept compactly in one byte
/// buffer: each frame is its length as a base-128 varint, then its payload
/// (§10.12.4 **Backpressure**). The prefix takes one byte below 128, two
/// below 16,384, three below 2,097,152, and four from there up to
/// 268,435,455, so it takes one to three bytes for every frame while the
/// session window is below 2,097,152 bytes, as it is under the defaults,
/// and four beyond.
///
/// The holder admits a frame only within the credit it granted and refuses
/// an empty one, so a queue holds at most as many payload bytes as that
/// credit, at most as many frames as payload bytes, and at most twice the
/// credit in all for one-byte frames.
#[derive(Debug, Default)]
pub(crate) struct FrameQueue {
    bytes: VecDeque<u8>,
    frames: usize,
    payload: usize,
}

impl FrameQueue {
    /// Appends one frame.
    pub(crate) fn push(&mut self, payload: &[u8]) {
        let mut len = payload.len();
        loop {
            let low = u8::try_from(len & 0x7F).unwrap_or(0);
            len >>= 7;
            if len == 0 {
                self.bytes.push_back(low);
                break;
            }
            self.bytes.push_back(low | 0x80);
        }
        self.bytes.extend(payload);
        self.frames += 1;
        self.payload += payload.len();
    }

    /// Takes the oldest frame.
    pub(crate) fn pop(&mut self) -> Option<Vec<u8>> {
        if self.frames == 0 {
            return None;
        }
        let mut len = 0usize;
        let mut shift = 0u32;
        while let Some(byte) = self.bytes.pop_front() {
            len |= usize::from(byte & 0x7F) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let len = len.min(self.bytes.len());
        self.frames -= 1;
        self.payload -= len;
        Some(self.bytes.drain(..len).collect())
    }

    /// The frames held.
    #[cfg(test)]
    pub(crate) const fn frames(&self) -> usize {
        self.frames
    }

    /// The payload bytes held.
    #[cfg(test)]
    pub(crate) const fn bytes(&self) -> usize {
        self.payload
    }

    /// The bytes the queue holds, length prefixes included.
    #[cfg(test)]
    pub(crate) fn footprint(&self) -> usize {
        self.bytes.len()
    }

    /// The bytes the queue has allocated.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.frames == 0
    }
}

/// What a session's handle reads: its unhandled frames, then why it ended.
#[derive(Debug, Default)]
struct Inbox {
    state: StdMutex<InboxState>,
    ready: Notify,
}

#[derive(Debug, Default)]
struct InboxState {
    frames: FrameQueue,
    ended: Option<BridgeSessionError>,
}

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, InboxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, payload: &[u8]) {
        self.lock().frames.push(payload);
        self.ready.notify_one();
    }

    fn end(&self, why: BridgeSessionError) {
        let mut state = self.lock();
        if state.ended.is_none() {
            state.ended = Some(why);
        }
        drop(state);
        self.ready.notify_one();
    }

    /// The oldest frame and whether more wait, or why the session ended
    /// once every frame before the end is read, or `None` while neither.
    fn take(&self) -> Option<Result<(Vec<u8>, bool), BridgeSessionError>> {
        let mut state = self.lock();
        let popped = state.frames.pop();
        let more = !state.frames.is_empty();
        let ended = state.ended.clone();
        drop(state);
        popped.map_or_else(|| ended.map(Err), |payload| Some(Ok((payload, more))))
    }
}

/// The credit the bridge granted this peer on one session, and why the
/// session ended once it has.
#[derive(Debug, Default)]
struct SendCredit {
    state: StdMutex<SendState>,
    changed: Notify,
}

#[derive(Debug, Default)]
struct SendState {
    bytes: u64,
    ended: Option<BridgeSessionError>,
}

impl SendCredit {
    fn lock(&self) -> MutexGuard<'_, SendState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, bytes: u32) {
        let mut state = self.lock();
        state.bytes = state.bytes.saturating_add(u64::from(bytes));
        drop(state);
        self.changed.notify_waiters();
    }

    fn end(&self, why: BridgeSessionError) {
        let mut state = self.lock();
        if state.ended.is_none() {
            state.ended = Some(why);
        }
        drop(state);
        self.changed.notify_waiters();
    }

    /// Takes `len` bytes when the bridge granted them, returns why the
    /// session ended once it has, or `None` while the send must wait.
    fn try_take(&self, len: u64) -> Option<Result<(), BridgeSessionError>> {
        let mut state = self.lock();
        let decided = match &state.ended {
            Some(why) => Some(Err(why.clone())),
            None if state.bytes >= len => {
                state.bytes -= len;
                Some(Ok(()))
            }
            None => None,
        };
        drop(state);
        decided
    }

    /// Waits until the bridge has granted `len` bytes and takes them, or
    /// returns why the session ended.
    async fn take(&self, len: u64) -> Result<(), BridgeSessionError> {
        loop {
            // Created before the check, so a grant between the check and the
            // wait wakes it (`Notify::notify_waiters`).
            let granted = self.changed.notified();
            if let Some(decided) = self.try_take(len) {
                return decided;
            }
            granted.await;
        }
    }
}

/// What the reader holds for one open session.
struct PeerEntry {
    inbox: Arc<Inbox>,
    credit: Arc<SendCredit>,
    /// Payload bytes the bridge may still send before it exceeds the credit
    /// this peer granted.
    window: u64,
}

#[derive(Default)]
struct PeerState {
    /// The highest session ID this client used.
    last_id: u64,
    open: HashMap<u64, PeerEntry>,
    /// Sessions whose handle was dropped, whose `BRIDGE_SESSION_CLOSE` the
    /// reader has yet to write. Each session enters once, so this holds at
    /// most one ID per session the connection opened.
    dropped: Vec<u64>,
}

/// The sessions one client connection holds as a peer, which its reader
/// routes the bridge's session frames to.
#[derive(Default)]
pub(crate) struct PeerSessions {
    state: StdMutex<PeerState>,
    /// Wakes the reader to write the closes of dropped handles.
    dropped: Notify,
}

impl PeerSessions {
    fn lock(&self) -> MutexGuard<'_, PeerState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records a new session before its open is sent, so a credit the bridge
    /// sends just after its `OK` finds it.
    fn reserve(&self) -> (u64, Arc<Inbox>, Arc<SendCredit>) {
        let inbox = Arc::new(Inbox::default());
        let credit = Arc::new(SendCredit::default());
        let mut state = self.lock();
        state.last_id = state.last_id.saturating_add(1);
        let sid = state.last_id;
        state.open.insert(
            sid,
            PeerEntry {
                inbox: Arc::clone(&inbox),
                credit: Arc::clone(&credit),
                window: 0,
            },
        );
        drop(state);
        (sid, inbox, credit)
    }

    /// Forgets `sid` and ends its sends and reads; `true` when it was open.
    fn forget(&self, sid: u64, why: &BridgeSessionError) -> bool {
        let entry = self.lock().open.remove(&sid);
        entry.is_some_and(|entry| {
            entry.credit.end(why.clone());
            entry.inbox.end(why.clone());
            true
        })
    }

    /// Forgets `sid` because its handle was dropped, and queues its
    /// `BRIDGE_SESSION_CLOSE` `0` for the reader, which needs no runtime on
    /// the dropping thread.
    fn drop_session(&self, sid: u64) {
        let mut state = self.lock();
        let Some(entry) = state.open.remove(&sid) else {
            return;
        };
        state.dropped.push(sid);
        drop(state);
        let closed = BridgeSessionError::Closed { code: 0 };
        entry.credit.end(closed.clone());
        entry.inbox.end(closed);
        self.dropped.notify_one();
    }

    /// Resolves once a handle was dropped since the reader last took the
    /// dropped sessions.
    pub(crate) async fn dropped(&self) {
        self.dropped.notified().await;
    }

    /// The sessions whose handles were dropped, whose closes the reader
    /// writes now.
    pub(crate) fn take_dropped(&self) -> Vec<u64> {
        std::mem::take(&mut self.lock().dropped)
    }

    /// Adds `bytes` to the credit this peer granted on `sid`, before the
    /// grant goes out; `false` when the session is no longer open.
    fn widen(&self, sid: u64, bytes: u32) -> bool {
        self.lock()
            .open
            .get_mut(&sid)
            .map(|entry| entry.window = entry.window.saturating_add(u64::from(bytes)))
            .is_some()
    }

    /// Routes one frame the bridge sent; returns the frame the reader sends
    /// back, a `BRIDGE_SESSION_CLOSE` `4035` for a `BRIDGE_DATA` beyond the
    /// credit this peer granted. A frame naming a session this client does
    /// not hold is dropped (§10.12.4 **Closing**).
    pub(crate) fn route(&self, msg: RelayMessage) -> Option<ClientMessage> {
        match msg {
            RelayMessage::BridgeData {
                session_id,
                payload,
                ..
            } => {
                let mut state = self.lock();
                let entry = state.open.get_mut(&session_id)?;
                let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
                // An empty payload costs no credit, so it is a flow violation
                // like one beyond the window: either would let the bridge
                // grow the inbox past the credit granted.
                if payload.is_empty() || len > entry.window {
                    let entry = state.open.remove(&session_id)?;
                    drop(state);
                    let violation = BridgeSessionError::Closed {
                        code: code::BRIDGE_FLOW_VIOLATION,
                    };
                    entry.credit.end(violation.clone());
                    entry.inbox.end(violation);
                    return Some(ClientMessage::BridgeSessionClose {
                        ref_id: None,
                        session_id,
                        code: code::BRIDGE_FLOW_VIOLATION,
                    });
                }
                entry.window -= len;
                let inbox = Arc::clone(&entry.inbox);
                drop(state);
                inbox.push(&payload);
                None
            }
            RelayMessage::BridgeSessionCredit {
                session_id, bytes, ..
            } => {
                if let Some(entry) = self.lock().open.get(&session_id) {
                    entry.credit.add(bytes);
                }
                None
            }
            RelayMessage::BridgeSessionClose {
                session_id,
                code: close,
                ..
            } => {
                let entry = self.lock().open.remove(&session_id)?;
                let closed = BridgeSessionError::Closed { code: close };
                entry.credit.end(closed.clone());
                entry.inbox.end(closed);
                None
            }
            // The bridge opens sessions only towards a registered node, never
            // towards a peer; every other frame goes to the client's
            // dispatch, which never passes one here.
            _ => None,
        }
    }

    /// Ends every session after the connection dropped (§10.12.4
    /// **Connection loss**).
    pub(crate) fn connection_lost(&self) {
        let open = std::mem::take(&mut self.lock().open);
        for (_, entry) in open {
            entry.credit.end(BridgeSessionError::ConnectionLost);
            entry.inbox.end(BridgeSessionError::ConnectionLost);
        }
    }

    /// The frames and payload bytes session `sid` holds unread.
    #[cfg(test)]
    fn held(&self, sid: u64) -> Option<(usize, usize)> {
        let inbox = Arc::clone(&self.lock().open.get(&sid)?.inbox);
        let state = inbox.lock();
        let held = (state.frames.frames(), state.frames.bytes());
        drop(state);
        Some(held)
    }
}

/// One session a peer opened through a bridge node (§10.12.4 **Sessions**).
///
/// [`send`](Self::send) carries one ADR-004 client frame to the self-hosted
/// node, and [`recv`](Self::recv) returns the node's next frame. The handle
/// never surfaces a frame of a session ID it did not open.
pub struct BridgeSession {
    session_id: u64,
    client: NativeRelayClient,
    inbox: Arc<Inbox>,
    credit: Arc<SendCredit>,
    /// Bytes [`recv`](Self::recv) consumed and has not yet granted back.
    consumed: u64,
    /// Why the session ended, once it has.
    ended: Option<BridgeSessionError>,
}

impl std::fmt::Debug for BridgeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeSession")
            .field("session_id", &self.session_id)
            .field("ended", &self.ended)
            .finish_non_exhaustive()
    }
}

impl BridgeSession {
    /// Opens a session on `client`'s connection to the node registered for
    /// `target_routing_id` (§10.12.4 **Opening**), and grants the opening
    /// credit once the bridge's `OK` arrives.
    pub(crate) async fn open(
        client: NativeRelayClient,
        target_routing_id: [u8; 32],
    ) -> Result<Self, BridgeSessionError> {
        let sessions = client.peer_sessions();
        let (session_id, inbox, credit) = sessions.reserve();
        let answer = client
            .send_request(ClientMessage::BridgeSessionOpen {
                ref_id: None,
                session_id,
                target_routing_id,
            })
            .await;
        let refusal = match answer {
            Ok(RelayMessage::Ok { .. }) => None,
            Ok(RelayMessage::Err { code: refused, .. }) => Some(match refused {
                code::BRIDGE_NOT_SUPPORTED => BridgeSessionError::BridgingNotSupported,
                code::BRIDGE_LIMIT_EXCEEDED => BridgeSessionError::SessionLimitExceeded,
                code::BRIDGE_TARGET_NOT_FOUND => BridgeSessionError::TargetNotFound,
                code::INVALID_FIELD => BridgeSessionError::InvalidSessionId,
                other => BridgeSessionError::OpenRefused { code: other },
            }),
            Ok(_) => Some(BridgeSessionError::OpenRefused {
                code: code::INVALID_MESSAGE,
            }),
            Err(TransportError::Timeout) => Some(BridgeSessionError::OpenTimedOut),
            Err(_) => Some(BridgeSessionError::ConnectionLost),
        };
        if let Some(why) = refusal {
            sessions.forget(session_id, &why);
            return Err(why);
        }
        let mut session = Self {
            session_id,
            client,
            inbox,
            credit,
            consumed: 0,
            ended: None,
        };
        session.grant(SESSION_WINDOW).await?;
        Ok(session)
    }

    /// This peer's ID for the session on its connection.
    #[must_use]
    pub const fn session_id(&self) -> u64 {
        self.session_id
    }

    /// Sends one client frame on the session, waiting until the bridge has
    /// granted the credit its bytes need.
    ///
    /// # Errors
    ///
    /// [`BridgeSessionError::FrameTooLarge`] above [`SESSION_WINDOW`],
    /// [`BridgeSessionError::Encode`] when `frame` does not serialize,
    /// [`BridgeSessionError::Closed`] or
    /// [`BridgeSessionError::ConnectionLost`] once the session ended.
    pub async fn send(&self, frame: &ClientMessage) -> Result<(), BridgeSessionError> {
        let payload = frame
            .to_bytes()
            .map_err(|e| BridgeSessionError::Encode(e.to_string()))?;
        if payload.len() > SESSION_WINDOW {
            return Err(BridgeSessionError::FrameTooLarge {
                len: payload.len(),
                max: SESSION_WINDOW,
            });
        }
        self.credit
            .take(u64::try_from(payload.len()).unwrap_or(u64::MAX))
            .await?;
        self.client
            .send_frame(&ClientMessage::BridgeData {
                ref_id: None,
                session_id: self.session_id,
                payload,
            })
            .await
            .map_err(|_| BridgeSessionError::ConnectionLost)
    }

    /// The self-hosted node's next frame on the session, in the order the
    /// node wrote it.
    ///
    /// # Errors
    ///
    /// [`BridgeSessionError::Closed`] with the `BRIDGE_SESSION_CLOSE` code
    /// once the session closed, [`BridgeSessionError::ConnectionLost`] once
    /// the connection dropped, and [`BridgeSessionError::MalformedFrame`]
    /// for a payload that is not a node frame, after which the session stays
    /// open.
    pub async fn recv(&mut self) -> Result<RelayMessage, BridgeSessionError> {
        if let Some(why) = &self.ended {
            return Err(why.clone());
        }
        let inbox = Arc::clone(&self.inbox);
        let taken = loop {
            // Created before the check, so a push between the check and the
            // wait wakes it.
            let ready = inbox.ready.notified();
            if let Some(taken) = inbox.take() {
                break taken;
            }
            ready.await;
        };
        let (payload, more) = match taken {
            Ok(taken) => taken,
            Err(why) => return Err(self.end(why)),
        };
        self.consumed = self
            .consumed
            .saturating_add(u64::try_from(payload.len()).unwrap_or(u64::MAX));
        // Grant the consumed bytes back once nothing else waits, or once half
        // the window is consumed, so a stream of small frames costs one
        // credit frame per burst and the bridge never waits on a frame the
        // caller already took.
        let half = u64::try_from(SESSION_WINDOW / 2).unwrap_or(u64::MAX);
        if !more || self.consumed >= half {
            let grant = usize::try_from(self.consumed).unwrap_or(SESSION_WINDOW);
            self.consumed = 0;
            self.grant(grant).await?;
        }
        RelayMessage::from_bytes(&payload).map_err(|_| BridgeSessionError::MalformedFrame)
    }

    /// Closes the session with code `0`.
    ///
    /// # Errors
    ///
    /// [`BridgeSessionError::ConnectionLost`] when the close could not be
    /// written. A session that already ended sends nothing and returns `Ok`.
    pub async fn close(mut self) -> Result<(), BridgeSessionError> {
        if self.ended.is_some() || !self.forget() {
            return Ok(());
        }
        self.ended = Some(BridgeSessionError::Closed { code: 0 });
        self.client
            .send_frame(&ClientMessage::BridgeSessionClose {
                ref_id: None,
                session_id: self.session_id,
                code: 0,
            })
            .await
            .map_err(|_| BridgeSessionError::ConnectionLost)
    }

    fn end(&mut self, why: BridgeSessionError) -> BridgeSessionError {
        self.ended = Some(why.clone());
        why
    }

    /// Removes this session from the reader's routes; `true` when it was
    /// still open there.
    fn forget(&self) -> bool {
        self.client
            .peer_sessions()
            .forget(self.session_id, &BridgeSessionError::Closed { code: 0 })
    }

    /// Grants the bridge `bytes` more payload bytes on the session. A
    /// session that closed meanwhile grants nothing, so no credit follows a
    /// close; the next [`recv`](Self::recv) returns the close.
    async fn grant(&mut self, bytes: usize) -> Result<(), BridgeSessionError> {
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        if !self.client.peer_sessions().widen(self.session_id, bytes) {
            return Ok(());
        }
        let sent = self
            .client
            .send_frame(&ClientMessage::BridgeSessionCredit {
                ref_id: None,
                session_id: self.session_id,
                bytes,
            })
            .await;
        if sent.is_err() {
            self.forget();
            return Err(self.end(BridgeSessionError::ConnectionLost));
        }
        Ok(())
    }
}

impl Drop for BridgeSession {
    /// A handle dropped while its session is open hands its
    /// `BRIDGE_SESSION_CLOSE` `0` to the connection's reader, which writes
    /// it; the drop needs no runtime on the dropping thread.
    fn drop(&mut self) {
        if self.ended.is_none() {
            self.client.peer_sessions().drop_session(self.session_id);
        }
    }
}

#[cfg(test)]
mod tests;
