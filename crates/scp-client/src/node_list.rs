//! The browser client's node-list refresh (`09-security-model.md` §9.6.3,
//! "The fetch" and "The acceptance procedure").
//!
//! The browser owns its sockets, so the client reaches a node through two
//! injected halves: a [`NodeSocketPort`] the embedder implements, whose
//! `open` returns the existing outbound [`RelaySink`] port for that node's
//! socket, and the inbound frames the embedder hands, each with the
//! [`NodeSocketId`] the client minted for its socket, to
//! [`ScpClient::handle_node_frame`](crate::ScpClient::handle_node_frame).
//! [`NodeSocketSource`] is `scp_protocol`'s [`NodeListSource`] port over
//! those two halves, so [`NodeListReader::refresh_node_list`] runs the one
//! acceptance procedure the native `NodeNetwork` runs: the same
//! [`RefreshRun`], with step 1, step 2, the per-source bounds and the
//! undecided standing inside it, and none of them here.
//!
//! **Dial-time address rule, browser sentence** (§9.13). A browser resolves
//! no name itself, so [`NodeSocketSource`] judges a URL whose host is an
//! address literal with the one judgement of ADR-004 **Endpoint refusal**
//! ([`check_global`]) before it hands the URL to the port, and refuses a
//! literal the rule refuses unless the deployer configured that URL; for a
//! host name it checks nothing past the literal.
//!
//! A refresh keeps one socket open to each source from its first page to
//! its end, as the native reader holds its links, and one QUERY is in
//! flight at a time: a [`RefreshRun`] names one page at a time. The client
//! mints a [`NodeSocketId`] for every socket it asks the port to open, since
//! a URL names a node and not a socket: one refresh can reach one URL over
//! two sockets when the first ends. The page takes a frame only under the
//! id of the socket it was sent on, so neither the participant's node,
//! another source, nor a socket the client closed can answer or fail it; a
//! frame from a node socket that the page does not take is dropped, and no
//! frame from a node socket reaches the participant path. The embedder's
//! duty: hand every frame a node socket receives to `handle_node_frame`
//! with the id that socket was opened under, and never to
//! `handle_relay_frame`.
//!
//! One refresh runs at a time over one client's inbox, whichever reader
//! starts it. A refresh that ends, or whose future is dropped, closes every
//! socket it opened and leaves no page in flight.
//!
//! **Deadlines.** The reader owns both of a source's time bounds
//! (`09-security-model.md` §9.18.17, §9.7.4.2 R9): it races each page
//! against a sleep of the [`NodeListTimer`] for the deadline the
//! [`RefreshRun`] names, started when the reader sends the query and never
//! restarted by a frame the socket receives, and it hands the run the
//! timer's reading at each request and each answer, from which the run
//! bounds the walk's wall time from its first query. A source
//! past either bound is dropped for that refresh with a
//! [`scp_protocol::node::ReadFailure`]. The embedder's socket port holds no
//! timer.
//!
//! **Close.** [`ScpClient::close`](crate::ScpClient::close) closes the
//! inbox: a refresh in flight fails with [`NodeListReadError::Closed`],
//! every node socket open is closed through the port, the cadence ends
//! before its next refresh, and every later refresh fails the same way.
//!
//! [`NodeListReader::from_release`] takes no pointer: it reads the build's
//! `NODE_LIST_POINTER` through [`release_pointer`], so no production caller
//! chooses the trust root. A build with no pointer gets
//! [`NodeListReading::Absent`], an [`AbsentNodeList`] that holds no list and
//! has no fetch (`09-security-model.md` §9.6.4); a call to a fetch on it
//! does not compile:
//!
//! ```compile_fail,E0599
//! fn refresh(absent: &scp_client::AbsentNodeList) {
//!     drop(absent.refresh_node_list());
//! }
//! ```
//!
//! The positive control reads the list the absent state holds:
//!
//! ```
//! fn read(absent: &scp_client::AbsentNodeList) {
//!     assert!(absent.node_list().is_none());
//! }
//! ```
//!
//! `NodeListReader::with_pointer`, under `#[cfg(any(test, feature =
//! "testing"))]`, builds a reader under a pointer a test chooses, as the
//! native network's does.
//!
//! [`ScpClient`](crate::ScpClient) runs the cadence §9.6.3 "The fetch"
//! names: it refreshes once when it is built and once per
//! `SELF_OBSERVATION_INTERVAL` after that, in a task the injected
//! [`NodeListTimer`] spawns, which holds the reader weakly and ends when the
//! client is dropped.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use scp_clock::Clock;
use scp_did::NodeUrl;
use scp_kel::MaybeSend;
use scp_kel::constants::SELF_OBSERVATION_INTERVAL;
use scp_protocol::node::address::{AddressRefusal, Nat64Prefixes, check_global};
use scp_protocol::node::{
    AcceptedNodeList, DecodedListState, NodeListPointer, NodeListPointerError, NodeListRejection,
    NodeListSource, NodeListState, PageBlob, PageQuery, PageRead, PersistedListError, Refresh,
    RefreshRun, release_pointer,
};
use scp_relay_client::{
    ClientMessage, DEFAULT_QUERY_LIMIT, MAX_BLOB_SIZE, NodeEvent, RelayMessage,
};
use sha2::{Digest, Sha256};

use crate::relay_sink::RelaySink;
use crate::storage::{PutIf, Storage, revision};

/// The id the client minted for one node socket.
///
/// The client mints it when it asks the [`NodeSocketPort`] to open the
/// socket. No two sockets of one client share an id, so a frame or an end
/// the embedder reports under the id of a socket the client closed matches
/// no page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeSocketId(u64);

impl NodeSocketId {
    /// The id's number, as a binding hands it to the embedder.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The id whose number is `raw`, as the embedder hands it back with a
    /// frame or an end. A number the client never minted matches no socket.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// The embedder's port to the browser's node sockets.
///
/// The embedder hands every frame the socket opened under a
/// [`NodeSocketId`] receives to
/// [`ScpClient::handle_node_frame`](crate::ScpClient::handle_node_frame)
/// with that id, and reports the socket's end through
/// [`ScpClient::node_socket_ended`](crate::ScpClient::node_socket_ended)
/// with that id. The port holds no timer: the client owns each page's
/// deadline. Neither `open` nor a returned sink's `send` calls
/// [`ScpClient::close`](crate::ScpClient::close), which waits for a page
/// that is starting to finish sending its QUERY.
pub trait NodeSocketPort: Send + Sync {
    /// Opens a socket to `url` under the id `socket`, and returns the sink
    /// that writes to it. The sink MAY buffer frames sent before the socket
    /// is open. The embedder MAY report the socket's end from inside this
    /// call, or at any time after it: an end reported before the call
    /// returns makes the client discard the sink, call [`Self::close`] for
    /// `socket`, and fail the page with [`NodePageError::Closed`].
    ///
    /// # Errors
    ///
    /// A diagnostic when the embedder opens no socket; the page that asked
    /// fails with [`NodePageError::Open`].
    fn open(&self, url: &NodeUrl, socket: NodeSocketId) -> Result<Arc<dyn RelaySink>, String>;

    /// Closes the socket opened under `socket`. The embedder hands the
    /// client no frame that socket receives after this call.
    fn close(&self, socket: NodeSocketId);
}

/// Why one QUERY page from one node was not read. No variant carries text
/// from the network or from the embedder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NodePageError {
    /// The URL's host is an address literal the dial-time address rule
    /// refuses (`09-security-model.md` §9.13); the socket port was not
    /// called.
    #[error("the node URL's address literal is refused: {0}")]
    Refused(AddressRefusal),
    /// The socket port opened no socket.
    #[error("the socket port opened no socket to the node")]
    Open,
    /// The QUERY frame did not encode.
    #[error("the QUERY frame did not encode")]
    Encode,
    /// The node's socket did not take the QUERY frame.
    #[error("the node's socket did not take the QUERY frame")]
    Send,
    /// The node answered `ERR` with `code`.
    #[error("the node refused the QUERY with code {code}")]
    Rejected {
        /// The ADR-004 error code.
        code: u16,
    },
    /// The node sent a BLOB whose `blob_id` is not SHA-256 of its bytes or
    /// that is longer than `MAX_BLOB_SIZE`, or more BLOBs than the page's
    /// limit.
    #[error("the node sent a malformed answer")]
    Malformed,
    /// The page's `query_complete` `count` differs from the BLOBs the node
    /// sent for it.
    #[error("the node sent {served} BLOBs for a page whose count is {count}")]
    CountMismatch {
        /// BLOBs the node sent.
        served: u32,
        /// The `count` the node's `query_complete` carried.
        count: u32,
    },
    /// The embedder reported the node's socket closed before the page's
    /// answer, or the client was closed.
    #[error("the node's socket closed")]
    Closed,
    /// Another QUERY took the inbox before this page's answer.
    #[error("another QUERY replaced this page before its answer")]
    Superseded,
}

/// A node socket the client holds: `sink` is `None` from the moment the
/// client mints `id` until the port's `open` returns, so an end the embedder
/// reports in that window removes the entry and the sink `open` returns is
/// never installed.
struct OpenSocket {
    id: NodeSocketId,
    sink: Option<Arc<dyn RelaySink>>,
}

/// The entry `socket` reserved for an id whose `open` has not returned. On
/// drop, an error, or an unwind out of the port, it removes that entry if
/// it is still opening; [`Self::install`] consumes it.
struct Opening<'a> {
    inbox: &'a NodeInbox,
    url: &'a str,
    id: NodeSocketId,
    /// Whether drop still removes the reservation.
    armed: bool,
}

impl Opening<'_> {
    /// Installs `sink` on the reserved entry, or reports `false` when an
    /// end removed the entry while `open` ran.
    fn install(mut self, sink: &Arc<dyn RelaySink>) -> bool {
        let mut state = self.inbox.lock();
        let installed = match state.open.get_mut(self.url) {
            Some(entry) if entry.id == self.id && entry.sink.is_none() => {
                entry.sink = Some(Arc::clone(sink));
                true
            }
            _ => false,
        };
        drop(state);
        self.armed = false;
        installed
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self.inbox.lock();
        if state
            .open
            .get(self.url)
            .is_some_and(|entry| entry.id == self.id && entry.sink.is_none())
        {
            state.open.remove(self.url);
        }
    }
}

/// The QUERY page in flight.
struct PendingPage {
    ref_id: String,
    socket: NodeSocketId,
    routing_id: [u8; 32],
    blobs: Vec<PageBlob>,
    answer: Option<Result<Vec<PageBlob>, NodePageError>>,
    waker: Option<Waker>,
}

impl PendingPage {
    /// Sets the answer and returns the waker to wake once the lock is
    /// released.
    fn settle(&mut self, answer: Result<Vec<PageBlob>, NodePageError>) -> Option<Waker> {
        self.answer = Some(answer);
        self.waker.take()
    }
}

#[derive(Default)]
struct InboxState {
    /// The sockets the refresh running holds open, by canonical node URL.
    open: BTreeMap<String, OpenSocket>,
    pending: Option<PendingPage>,
    /// Whether a refresh over this inbox is running.
    refreshing: bool,
    /// Whether the client was closed: no page is sent, and every refresh
    /// fails, from then on.
    closed: bool,
    next_ref: u64,
    next_socket: u64,
}

/// The client's inbound half of the node sockets: the sockets open, and
/// the page in flight, which takes the frames that answer it.
///
/// [`ScpClient`](crate::ScpClient) holds one and offers it each frame a
/// node socket receives; [`ScpClient::node_inbox`](crate::ScpClient::node_inbox) hands a
/// handle to the [`NodeSocketSource`] that sends the QUERY frames.
#[derive(Clone, Default)]
pub struct NodeInbox {
    state: Arc<Mutex<InboxState>>,
    /// Held from a page's closed check until its QUERY is sent, and by
    /// [`Self::close`] before it marks the inbox closed, so a close and a
    /// page's start never interleave: once `close` returns, no QUERY
    /// starts and every socket a page opened was handed back for closing.
    /// Taken before `state`, never after it.
    sending: Arc<Mutex<()>>,
}

impl std::fmt::Debug for NodeInbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeInbox").finish_non_exhaustive()
    }
}

/// Whether a served blob is one the page keeps: `blob_id` is SHA-256 of its
/// bytes, and it is no longer than `MAX_BLOB_SIZE`.
fn intact(blob_id: &[u8; 32], blob: &[u8]) -> bool {
    let digest: [u8; 32] = Sha256::digest(blob).into();
    blob.len() <= MAX_BLOB_SIZE && &digest == blob_id
}

/// The most BLOBs one page holds: the node's default QUERY limit, which a
/// QUERY with no `limit` asks for (ADR-004 operation 4).
const PAGE_LIMIT: usize = DEFAULT_QUERY_LIMIT as usize;

impl NodeInbox {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, InboxState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The gate a page holds while it starts and [`Self::close`] holds
    /// while it closes.
    fn gate(&self) -> MutexGuard<'_, ()> {
        self.sending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes `message`, which arrived on the node socket `socket`, when it
    /// answers the page in flight, and reports whether it did. Only a frame
    /// from the socket the page was sent on answers it. A BLOB answers the
    /// page by its routing id, since a BLOB carries no `ref`;
    /// `query_complete` and `ERR` answer it by its `ref`.
    pub(crate) fn take(&self, socket: NodeSocketId, message: RelayMessage) -> bool {
        let mut state = self.lock();
        let Some(page) = state
            .pending
            .as_mut()
            .filter(|page| page.answer.is_none() && page.socket == socket)
        else {
            return false;
        };
        let waker = match message {
            RelayMessage::Blob {
                routing_id,
                blob_id,
                stored_at,
                blob,
                ..
            } if routing_id == page.routing_id => {
                if !intact(&blob_id, &blob) || page.blobs.len() >= PAGE_LIMIT {
                    page.settle(Err(NodePageError::Malformed))
                } else {
                    page.blobs.push(PageBlob {
                        blob_id,
                        stored_at,
                        blob,
                    });
                    None
                }
            }
            RelayMessage::Event {
                ref_id: Some(ref_id),
                event: NodeEvent::QueryComplete { count },
            } if ref_id == page.ref_id => {
                let served = u32::try_from(page.blobs.len()).unwrap_or(u32::MAX);
                let answer = if served == count {
                    Ok(std::mem::take(&mut page.blobs))
                } else {
                    Err(NodePageError::CountMismatch { served, count })
                };
                page.settle(answer)
            }
            RelayMessage::Err {
                ref_id: Some(ref_id),
                code,
                ..
            } if ref_id == page.ref_id => page.settle(Err(NodePageError::Rejected { code })),
            _ => return false,
        };
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
        true
    }

    /// Records that the socket `socket` ended: the page in flight on it
    /// fails with [`NodePageError::Closed`], and the next page to its URL
    /// opens a socket again. An end for a socket that is not open matches
    /// nothing.
    pub(crate) fn socket_ended(&self, socket: NodeSocketId) {
        let mut state = self.lock();
        state.open.retain(|_, open| open.id != socket);
        let waker = state
            .pending
            .as_mut()
            .filter(|page| page.answer.is_none() && page.socket == socket)
            .and_then(|page| page.settle(Err(NodePageError::Closed)));
        drop(state);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Closes the inbox for good: the page in flight fails with
    /// [`NodePageError::Closed`], and the ids of the sockets it held open
    /// are returned for the port to close.
    ///
    /// It first waits for a page that is starting to send its QUERY, so the
    /// socket that page opened is among the ids returned, and no page
    /// starts after it. A port's `open` or a sink's `send` must not call it.
    pub(crate) fn close(&self) -> Vec<NodeSocketId> {
        let gate = self.gate();
        let mut state = self.lock();
        state.closed = true;
        let open = std::mem::take(&mut state.open);
        let waker = state
            .pending
            .as_mut()
            .filter(|page| page.answer.is_none())
            .and_then(|page| page.settle(Err(NodePageError::Closed)));
        drop(state);
        drop(gate);
        if let Some(waker) = waker {
            waker.wake();
        }
        open.into_values().map(|socket| socket.id).collect()
    }

    /// Whether the client was closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.lock().closed
    }

    /// Starts a refresh over this inbox.
    fn begin_refresh(&self) -> Result<(), NodeListReadError> {
        let mut state = self.lock();
        let refusal = if state.closed {
            Some(NodeListReadError::Closed)
        } else if std::mem::replace(&mut state.refreshing, true) {
            Some(NodeListReadError::RefreshInFlight)
        } else {
            None
        };
        drop(state);
        refusal.map_or(Ok(()), Err)
    }

    fn end_refresh(&self) {
        self.lock().refreshing = false;
    }

    /// Clears the page in flight when its `ref` is `ref_id`.
    fn abandon(&self, ref_id: &str) {
        let mut state = self.lock();
        if state
            .pending
            .as_ref()
            .is_some_and(|page| page.ref_id == ref_id)
        {
            state.pending = None;
        }
    }
}

/// What [`NodeSocketSource::new`] takes.
pub struct NodeSocketSourceConfig {
    /// The client's inbox, from
    /// [`ScpClient::node_inbox`](crate::ScpClient::node_inbox).
    pub inbox: NodeInbox,
    /// The embedder's socket port.
    pub sockets: Arc<dyn NodeSocketPort>,
    /// Node URLs the deployer configured on this instance; a URL whose
    /// canonical form equals one of them skips the address refusal and
    /// nothing else (`09-security-model.md` §9.13).
    pub configured: Vec<NodeUrl>,
}

/// [`NodeListSource`] over the browser's node sockets.
pub struct NodeSocketSource {
    inbox: NodeInbox,
    sockets: Arc<dyn NodeSocketPort>,
    configured: BTreeSet<String>,
}

impl std::fmt::Debug for NodeSocketSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSocketSource")
            .field("configured", &self.configured)
            .finish_non_exhaustive()
    }
}

impl NodeSocketSource {
    /// A source over `config`'s port, whose configured set is fixed here.
    #[must_use]
    pub fn new(config: NodeSocketSourceConfig) -> Self {
        Self {
            inbox: config.inbox,
            sockets: config.sockets,
            configured: config
                .configured
                .iter()
                .map(|url| url.as_str().to_owned())
                .collect(),
        }
    }

    /// The dial-time address rule's browser sentence: an address-literal
    /// host the rule refuses is refused, unless `url` is configured; a host
    /// name passes unjudged.
    fn judge(&self, url: &NodeUrl) -> Result<(), NodePageError> {
        if self.configured.contains(url.as_str()) {
            return Ok(());
        }
        url.address_literal().map_or(Ok(()), |address| {
            check_global(address, &Nat64Prefixes::new([])).map_err(NodePageError::Refused)
        })
    }

    /// The id and sink of the socket open to `url`, opening one under a
    /// fresh id when none is.
    ///
    /// The id is reserved in the open set under the same lock that mints
    /// it, so the client knows it from that moment. The port is called with
    /// no lock held, so an embedder may hand a frame or report the socket's
    /// end from inside `open`. An end reported before `open` returns removes
    /// the reservation; the sink `open` then returns is never installed, the
    /// port's `close` is called for the id, and the page fails
    /// [`NodePageError::Closed`]. An `open` that fails, or unwinds, leaves
    /// no entry.
    fn socket(&self, url: &NodeUrl) -> Result<(NodeSocketId, Arc<dyn RelaySink>), NodePageError> {
        let id = {
            let mut state = self.inbox.lock();
            match state.open.get(url.as_str()) {
                Some(OpenSocket {
                    id,
                    sink: Some(sink),
                }) => return Ok((*id, Arc::clone(sink))),
                // Another page's `open` to this URL has not returned.
                Some(OpenSocket { sink: None, .. }) => return Err(NodePageError::Open),
                None => {}
            }
            let id = NodeSocketId(state.next_socket);
            state.next_socket = state.next_socket.wrapping_add(1);
            state
                .open
                .insert(url.as_str().to_owned(), OpenSocket { id, sink: None });
            id
        };
        let opening = Opening {
            inbox: &self.inbox,
            url: url.as_str(),
            id,
            armed: true,
        };
        let sink = self
            .sockets
            .open(url, id)
            .map_err(|_| NodePageError::Open)?;
        if opening.install(&sink) {
            Ok((id, sink))
        } else {
            self.sockets.close(id);
            Err(NodePageError::Closed)
        }
    }

    /// Judges `url`, sends the QUERY for `query` on its socket, and returns
    /// the `ref` the page in flight answers to.
    ///
    /// The inbox's gate is held from the closed check until the QUERY is
    /// sent, so a [`NodeInbox::close`] on another thread either comes first,
    /// and this page fails [`NodePageError::Closed`] before it opens a
    /// socket, or waits until the QUERY is sent and then closes the socket
    /// it went out on.
    fn send_query(&self, url: &NodeUrl, query: PageQuery) -> Result<String, NodePageError> {
        let gate = self.inbox.gate();
        if self.inbox.is_closed() {
            return Err(NodePageError::Closed);
        }
        self.judge(url)?;
        let (socket, sink) = self.socket(url)?;
        let (ref_id, superseded) = {
            let mut state = self.inbox.lock();
            let ref_id = format!("n{}", state.next_ref);
            state.next_ref = state.next_ref.wrapping_add(1);
            let superseded = state
                .pending
                .replace(PendingPage {
                    ref_id: ref_id.clone(),
                    socket,
                    routing_id: query.routing_id,
                    blobs: Vec::new(),
                    answer: None,
                    waker: None,
                })
                .and_then(|mut page| page.waker.take());
            drop(state);
            (ref_id, superseded)
        };
        if let Some(waker) = superseded {
            waker.wake();
        }
        let frame = ClientMessage::Query {
            ref_id: Some(ref_id.clone()),
            routing_id: query.routing_id,
            since: query.after.map(|(stored_at, _)| stored_at),
            after_blob: query.after.map(|(_, blob_id)| blob_id),
            limit: None,
        }
        .to_bytes()
        .map_err(|_| NodePageError::Encode);
        let sent = frame.and_then(|frame| sink.send(frame).map_err(|_| NodePageError::Send));
        if let Err(error) = sent {
            self.inbox.abandon(&ref_id);
            return Err(error);
        }
        drop(gate);
        Ok(ref_id)
    }

    /// Closes every node socket the source holds open.
    pub fn close(&self) {
        let open = std::mem::take(&mut self.inbox.lock().open);
        for socket in open.into_values() {
            self.sockets.close(socket.id);
        }
    }

    /// Closes the inbox for good and every node socket it held open
    /// (`ScpClient::close`).
    pub(crate) fn shut(&self) {
        for socket in self.inbox.close() {
            self.sockets.close(socket);
        }
    }

    /// The answer to the page `query` names from `url`.
    fn page(&self, url: &NodeUrl, query: PageQuery) -> PageAnswer {
        PageAnswer {
            inbox: self.inbox.clone(),
            sent: Some(self.send_query(url, query)),
        }
    }
}

/// The answer to one page a [`NodeSocketSource`] sent.
struct PageAnswer {
    inbox: NodeInbox,
    sent: Option<Result<String, NodePageError>>,
}

impl Future for PageAnswer {
    type Output = Result<Vec<PageBlob>, NodePageError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let ref_id = match this.sent.as_ref() {
            Some(Ok(ref_id)) => ref_id,
            Some(Err(error)) => return Poll::Ready(Err(*error)),
            None => return Poll::Ready(Err(NodePageError::Superseded)),
        };
        let mut state = this.inbox.lock();
        let ours = state
            .pending
            .as_ref()
            .is_some_and(|page| &page.ref_id == ref_id);
        let answer = if ours {
            state.pending.as_mut().and_then(|page| page.answer.take())
        } else {
            Some(Err(NodePageError::Superseded))
        };
        if let Some(answer) = answer {
            if ours {
                state.pending = None;
            }
            drop(state);
            this.sent = None;
            return Poll::Ready(answer);
        }
        if let Some(page) = state.pending.as_mut() {
            page.waker = Some(cx.waker().clone());
        }
        drop(state);
        Poll::Pending
    }
}

/// A page whose future is dropped before its answer leaves no page in
/// flight, so no frame accumulates for a reader that is gone.
impl Drop for PageAnswer {
    fn drop(&mut self) {
        if let Some(Ok(ref_id)) = self.sent.take() {
            self.inbox.abandon(&ref_id);
        }
    }
}

impl NodeListSource for NodeSocketSource {
    type Error = NodePageError;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, NodePageError>> + MaybeSend {
        self.page(url, query)
    }
}

/// A page's answer raced against its deadline: `Some` with the answer, or
/// `None` once the deadline's sleep completes first. Dropping it abandons
/// the page.
struct Deadlined {
    page: PageAnswer,
    deadline: TimerFuture,
}

impl Future for Deadlined {
    type Output = Option<Result<Vec<PageBlob>, NodePageError>>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Poll::Ready(answer) = Pin::new(&mut this.page).poll(cx) {
            return Poll::Ready(Some(answer));
        }
        if this.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    }
}

/// Why a browser node-list refresh did not complete.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeListReadError {
    /// A refresh over this client's node inbox is already running, from
    /// this reader or another.
    #[error("a node-list refresh is already running")]
    RefreshInFlight,
    /// The storage backend failed; the reader keeps the state it held
    /// before the refresh.
    #[error("storage backend error: {0}")]
    StorageBackend(String),
    /// The build's `NODE_LIST_POINTER` breaks a bootstrap rule of
    /// `09-security-model.md` §9.6.3 "The record", so no reader is built
    /// (§9.6.4).
    #[error("the build's NODE_LIST_POINTER is refused: {0}")]
    ReleasePointerRefused(NodeListPointerError),
    /// The client was closed; a refresh in flight when it closed fails with
    /// this, and so does every later one.
    #[error("the client was closed")]
    Closed,
    /// Another holder of the client's store wrote the node-list state after
    /// this reader read it, so the store refused the refresh's write; the
    /// reader now holds the stored state, and its next refresh starts from
    /// it (`17-persistence-and-storage.md` §17.6, "Browser Clients Run
    /// Storage In-Process").
    #[error(
        "another holder of the store wrote the node-list state '{0}' after this reader read it"
    )]
    Superseded(String),
}

/// What [`NodeListReader::from_release`] takes.
pub struct NodeListReaderConfig {
    /// The client's storage, where the reader persists its state.
    pub storage: Arc<dyn Storage>,
    /// The client's clock, which dates the operators' resolution.
    pub clock: Arc<dyn Clock>,
    /// The port the reader reads nodes through.
    pub source: NodeSocketSource,
}

/// What `NodeListReader::with_pointer` takes: [`NodeListReaderConfig`]'s
/// fields and the pointer a test chooses.
#[cfg(any(test, feature = "testing"))]
pub struct NodeListReaderTestConfig {
    /// The client's storage, where the reader persists its state.
    pub storage: Arc<dyn Storage>,
    /// The client's clock, which dates the operators' resolution.
    pub clock: Arc<dyn Clock>,
    /// The port the reader reads nodes through.
    pub source: NodeSocketSource,
    /// The pointer the reader accepts node lists under.
    pub pointer: NodeListPointer,
}

/// What [`NodeListReader::from_release`] builds: a reader under the build's pointer,
/// or the absent state of a build that carries none.
#[derive(Debug)]
pub enum NodeListReading {
    /// The build carries no pointer: no list, and no fetch
    /// (`09-security-model.md` §9.6.4).
    Absent(AbsentNodeList),
    /// The reader under the build's pointer.
    Pointer(Arc<NodeListReader>),
}

impl NodeListReading {
    /// The reading under `pointer`, or the absent state for `None`.
    pub(crate) fn under(
        config: NodeListReaderConfig,
        pointer: Option<NodeListPointer>,
    ) -> Result<Self, NodeListReadError> {
        Ok(match pointer {
            Some(pointer) => Self::Pointer(Arc::new(NodeListReader::load(config, pointer)?)),
            None => Self::Absent(AbsentNodeList { _built_by_new: () }),
        })
    }

    /// The list held, or `None` where none is held or the build carries no
    /// pointer.
    #[must_use]
    pub fn node_list(&self) -> Option<AcceptedNodeList> {
        match self {
            Self::Absent(absent) => absent.node_list(),
            Self::Pointer(reader) => reader.node_list(),
        }
    }
}

/// The node list of a build that carries no pointer: it holds no list and
/// has no fetch method (`09-security-model.md` §9.6.4). Only
/// [`NodeListReader::from_release`] makes one.
#[derive(Debug)]
pub struct AbsentNodeList {
    _built_by_new: (),
}

impl AbsentNodeList {
    /// Always `None`: a build with no pointer holds no list.
    #[must_use]
    pub const fn node_list(&self) -> Option<AcceptedNodeList> {
        None
    }
}

/// The thread bounds of a [`NodeListTimer`]: `Send + Sync` on native
/// targets, none on wasm32.
#[cfg(not(target_arch = "wasm32"))]
pub trait TimerBounds: Send + Sync {}
#[cfg(not(target_arch = "wasm32"))]
impl<T: Send + Sync + ?Sized> TimerBounds for T {}
/// The thread bounds of a [`NodeListTimer`]: `Send + Sync` on native
/// targets, none on wasm32.
#[cfg(target_arch = "wasm32")]
pub trait TimerBounds {}
#[cfg(target_arch = "wasm32")]
impl<T: ?Sized> TimerBounds for T {}

/// A future a [`NodeListTimer`] returns or runs.
///
/// It is `Send` on native targets, where a host or test may drive it from
/// any thread, and not on wasm32, where a browser promise is not `Send` and
/// the tab runs one thread.
#[cfg(not(target_arch = "wasm32"))]
pub type TimerFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
/// A future a [`NodeListTimer`] returns or runs.
///
/// It is `Send` on native targets, where a host or test may drive it from
/// any thread, and not on wasm32, where a browser promise is not `Send` and
/// the tab runs one thread.
#[cfg(target_arch = "wasm32")]
pub type TimerFuture = Pin<Box<dyn Future<Output = ()>>>;

/// The embedder's timer, which paces the client's node-list refresh
/// (`09-security-model.md` §9.6.3 "The fetch").
///
/// A browser implements it over `setTimeout`, `performance.now()` and its
/// task queue. On native targets the timer and its futures are `Send`, and
/// the timer `Sync`, so the client stays `Send + Sync` there; on wasm32
/// neither need be, as a browser promise is not `Send` and the tab runs one
/// thread ([`TimerBounds`]). The reader times each page with it:
/// [`Self::sleep`] is the page's deadline, and [`Self::now`] is the reading
/// the refresh run measures the walk's wall time with.
pub trait NodeListTimer: TimerBounds {
    /// A future that completes `duration` after the call.
    fn sleep(&self, duration: Duration) -> TimerFuture;

    /// Time since a fixed origin of this timer that never goes back and
    /// that a step of the wall clock does not move; only the difference of
    /// two readings means anything.
    fn now(&self) -> Duration;

    /// Runs `task` to completion on the embedder's task queue.
    fn spawn(&self, task: TimerFuture);

    /// Receives the failure of a refresh the cadence ran, which no caller
    /// awaits; the reader keeps the state it held, and the next interval
    /// refreshes again.
    fn refresh_failed(&self, error: &NodeListReadError);
}

/// The client's refresh cadence over `reader`: one refresh now, then one
/// after each `SELF_OBSERVATION_INTERVAL`, until the client that holds the
/// reader drops it or is closed. A failed refresh reaches `timer`'s
/// [`NodeListTimer::refresh_failed`].
pub fn cadence(reader: Weak<NodeListReader>, timer: Arc<dyn NodeListTimer>) -> TimerFuture {
    Box::pin(async move {
        loop {
            let Some(held) = reader.upgrade() else {
                return;
            };
            if held.source.inbox.is_closed() {
                return;
            }
            match held.refresh_node_list(&*timer).await {
                Ok(_) => {}
                Err(NodeListReadError::Closed) => return,
                Err(error) => timer.refresh_failed(&error),
            }
            drop(held);
            timer
                .sleep(Duration::from_secs(SELF_OBSERVATION_INTERVAL))
                .await;
        }
    })
}

/// The browser client's node list: the list it accepted under its pointer,
/// read through a [`NodeSocketSource`] and persisted in the client's
/// storage.
pub struct NodeListReader {
    storage: Arc<dyn Storage>,
    clock: Arc<dyn Clock>,
    source: NodeSocketSource,
    pointer: NodeListPointer,
    state: Mutex<HeldState>,
    load_refusal: Option<PersistedListError>,
    dropped_record: Option<NodeListRejection>,
}

impl std::fmt::Debug for NodeListReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeListReader")
            .field("pointer", &self.pointer)
            .finish_non_exhaustive()
    }
}

/// The state a reader holds, with the revision of the bytes it last read or
/// wrote under its storage key, `None` where it read the key absent.
struct HeldState {
    state: NodeListState,
    revision: Option<[u8; 32]>,
}

/// The storage key of the state held for the node-list context
/// `genesis_hash` names.
fn state_key(genesis_hash: &[u8; 32]) -> String {
    let mut key = String::from("scp-client/node_list/");
    for byte in genesis_hash {
        // Writing to a `String` cannot fail.
        let _ = write!(key, "{byte:02x}");
    }
    key
}

/// Closes every socket the refresh opened and ends the inbox's refresh
/// when the refresh ends, however it ends, a dropped future included.
struct RefreshScope<'a>(&'a NodeSocketSource);

impl Drop for RefreshScope<'_> {
    fn drop(&mut self) {
        self.0.close();
        self.0.inbox.end_refresh();
    }
}

impl NodeListReader {
    /// The production constructor: the reading over `config`, under this build's pointer
    /// ([`release_pointer`]): a reader holding the state the storage
    /// persisted for the pointer's context, or [`NodeListReading::Absent`] where the
    /// build carries no pointer, which reads nothing.
    ///
    /// # Errors
    ///
    /// [`NodeListReadError::ReleasePointerRefused`] when the build's pointer
    /// breaks a bootstrap rule, never read as absence, and
    /// [`NodeListReadError::StorageBackend`] when the storage read fails.
    pub fn from_release(
        config: NodeListReaderConfig,
    ) -> Result<NodeListReading, NodeListReadError> {
        let pointer = release_pointer().map_err(NodeListReadError::ReleasePointerRefused)?;
        NodeListReading::under(config, pointer)
    }

    /// A reader over `config` that accepts node lists under its pointer, as
    /// [`NodeListReader::from_release`] builds one for a pointer a test chooses.
    ///
    /// # Errors
    ///
    /// [`NodeListReadError::StorageBackend`] when the storage read fails.
    #[cfg(any(test, feature = "testing"))]
    pub fn with_pointer(config: NodeListReaderTestConfig) -> Result<Self, NodeListReadError> {
        Self::load(
            NodeListReaderConfig {
                storage: config.storage,
                clock: config.clock,
                source: config.source,
            },
            config.pointer,
        )
    }

    /// The reader under `pointer`, holding the state the storage persisted
    /// for the pointer's context. Persisted bytes that do not decode for the
    /// pointer leave it holding no list, and [`Self::load_refusal`] names
    /// why.
    fn load(
        config: NodeListReaderConfig,
        pointer: NodeListPointer,
    ) -> Result<Self, NodeListReadError> {
        let stored = config
            .storage
            .get(&state_key(pointer.genesis_hash()))
            .map_err(NodeListReadError::StorageBackend)?;
        let (held, load_refusal, dropped_record) = Self::decode_stored(stored.as_deref(), &pointer);
        Ok(Self {
            storage: config.storage,
            clock: config.clock,
            source: config.source,
            pointer,
            state: Mutex::new(held),
            load_refusal,
            dropped_record,
        })
    }

    /// The state the stored bytes hold for `pointer`, with their revision:
    /// no list where none is stored, or where the bytes do not decode for
    /// the pointer, and then why. The revision is that of the bytes either
    /// way, so the next write replaces bytes that do not decode.
    fn decode_stored(
        stored: Option<&[u8]>,
        pointer: &NodeListPointer,
    ) -> (
        HeldState,
        Option<PersistedListError>,
        Option<NodeListRejection>,
    ) {
        let decoded = stored.map_or_else(
            || {
                Ok(DecodedListState {
                    state: NodeListState::default(),
                    dropped: None,
                })
            },
            |bytes| NodeListState::decode(bytes, pointer),
        );
        let (state, refusal, dropped) = match decoded {
            Ok(decoded) => (decoded.state, None, decoded.dropped),
            Err(refusal) => (NodeListState::default(), Some(refusal), None),
        };
        let held = HeldState {
            state,
            revision: stored.map(revision),
        };
        (held, refusal, dropped)
    }

    fn lock_state(&self) -> MutexGuard<'_, HeldState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The list the reader accepted, or `None` where it holds none.
    #[must_use]
    pub fn node_list(&self) -> Option<AcceptedNodeList> {
        self.lock_state().state.adopted().cloned()
    }

    /// The state held, as persisted: the adopted list, and each operator's
    /// floor.
    #[must_use]
    pub fn held(&self) -> NodeListState {
        self.lock_state().state.clone()
    }

    /// The pointer this reader accepts node lists under.
    #[must_use]
    pub const fn pointer(&self) -> &NodeListPointer {
        &self.pointer
    }

    /// The port this reader reads nodes through.
    #[must_use]
    pub const fn source(&self) -> &NodeSocketSource {
        &self.source
    }

    /// Why the persisted node list was refused when this reader was built,
    /// or `None` where it was read or none was stored.
    #[must_use]
    pub const fn load_refusal(&self) -> Option<&PersistedListError> {
        self.load_refusal.as_ref()
    }

    /// Why the persisted record was dropped when this reader was built,
    /// where it no longer passes step 1 or the pointer's
    /// `min_list_sequence`; the operator floors were kept.
    #[must_use]
    pub const fn dropped_record(&self) -> Option<&NodeListRejection> {
        self.dropped_record.as_ref()
    }

    /// Runs one refresh of the node list (`09-security-model.md` §9.6.3,
    /// "The fetch"): reads every bootstrap node and every node of the held
    /// list through the source, one page at a time as a [`RefreshRun`]
    /// names them, each raced against `timer`'s sleep for the deadline the
    /// run names, runs the acceptance procedure, closes the node sockets,
    /// and persists the resulting state before the reader acts on it. The
    /// write lands only over the state the refresh started from
    /// ([`Storage::put_if`]), so a holder of the store that read an older
    /// record and older operator floors never replaces newer ones.
    /// [`ScpClient`](crate::ScpClient) runs it on every launch and once per
    /// `SELF_OBSERVATION_INTERVAL`.
    ///
    /// # Errors
    ///
    /// [`NodeListReadError::RefreshInFlight`] while another refresh over the
    /// client's node inbox runs, [`NodeListReadError::Closed`] once the
    /// client was closed, a refresh in flight then included, and
    /// [`NodeListReadError::StorageBackend`] when the state cannot be
    /// written; the reader then keeps the state it held before the refresh.
    /// [`NodeListReadError::Superseded`] when another holder of the store
    /// wrote the state after this reader read it; the reader then holds the
    /// stored state.
    pub async fn refresh_node_list(
        &self,
        timer: &dyn NodeListTimer,
    ) -> Result<Refresh<NodePageError>, NodeListReadError> {
        self.source.inbox.begin_refresh()?;
        let _scope = RefreshScope(&self.source);
        let (mut state, base) = {
            let held = self.lock_state();
            (held.state.clone(), held.revision)
        };
        let mut run = RefreshRun::new(&self.pointer, &state);
        while let Some(request) = run.next_request(timer.now()) {
            let answer = Deadlined {
                page: self.source.page(&request.url, request.query),
                deadline: timer.sleep(request.deadline),
            }
            .await;
            if self.source.inbox.is_closed() {
                return Err(NodeListReadError::Closed);
            }
            let read = answer.map_or(PageRead::PastDeadline, |page| PageRead::Answered { page });
            // The run named the page just read, so it takes the answer; a
            // refusal ends the reads, and finish reports the rest short.
            if run.feed(read, timer.now()).is_err() {
                break;
            }
        }
        self.source.close();
        let now = SystemTime::UNIX_EPOCH + Duration::from_millis(self.clock.now_millis());
        let report = run.finish(&mut state, now);
        let key = state_key(self.pointer.genesis_hash());
        let bytes = state.encode();
        let written = revision(&bytes);
        match self
            .storage
            .put_if(&key, base.as_ref(), Some(bytes))
            .map_err(NodeListReadError::StorageBackend)?
        {
            PutIf::Written => {
                *self.lock_state() = HeldState {
                    state,
                    revision: Some(written),
                };
                Ok(report)
            }
            PutIf::Refused { stored } => {
                // The stored state is the newer one: hold it, never the
                // result computed from the state this refresh read.
                let (held, _, _) = Self::decode_stored(stored.as_deref(), &self.pointer);
                *self.lock_state() = held;
                Err(NodeListReadError::Superseded(key))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Sink;

    impl RelaySink for Sink {
        fn send(&self, _frame: Vec<u8>) -> Result<(), String> {
            Ok(())
        }
    }

    struct Port;

    impl NodeSocketPort for Port {
        fn open(
            &self,
            _url: &NodeUrl,
            _socket: NodeSocketId,
        ) -> Result<Arc<dyn RelaySink>, String> {
            Ok(Arc::new(Sink))
        }

        fn close(&self, _socket: NodeSocketId) {}
    }

    /// `NodeListReader::from_release` holds exactly the build's pointer: a reader
    /// carrying `release_pointer()`'s pointer, or the absent state where
    /// the build carries none.
    ///
    /// Mutant: `new` passes `None` whatever the constant holds.
    #[test]
    fn new_holds_the_release_pointer() -> Result<(), Box<dyn std::error::Error>> {
        let reading = NodeListReader::from_release(NodeListReaderConfig {
            storage: Arc::new(crate::MemoryStorage::new()),
            clock: Arc::new(scp_clock::TestClock::new(0)),
            source: NodeSocketSource::new(NodeSocketSourceConfig {
                inbox: NodeInbox::new(),
                sockets: Arc::new(Port),
                configured: Vec::new(),
            }),
        })?;
        match (reading, release_pointer()?) {
            (NodeListReading::Absent(absent), None) => assert!(absent.node_list().is_none()),
            (NodeListReading::Pointer(reader), Some(pointer)) => {
                assert_eq!(reader.pointer(), &pointer);
            }
            (reading, pointer) => {
                return Err(format!("{reading:?} under {pointer:?}").into());
            }
        }
        Ok(())
    }

    /// A page whose future is dropped before its answer leaves no page in
    /// flight; the socket it was sent on stays open, for the refresh to
    /// close.
    ///
    /// Mutant (run alone, then restored): `PageAnswer` has no `Drop`; the
    /// page stays in flight.
    #[test]
    fn a_dropped_page_leaves_no_page_in_flight() -> Result<(), scp_did::DidError> {
        let inbox = NodeInbox::new();
        let source = NodeSocketSource::new(NodeSocketSourceConfig {
            inbox: inbox.clone(),
            sockets: Arc::new(Port),
            configured: Vec::new(),
        });
        let url = NodeUrl::new("wss://n.example/scp/v1")?;
        let page = source.query_page(
            &url,
            PageQuery {
                routing_id: [7; 32],
                after: None,
            },
        );
        assert!(inbox.lock().pending.is_some());
        drop(page);
        assert!(inbox.lock().pending.is_none());
        assert_eq!(inbox.lock().open.len(), 1);
        Ok(())
    }
}
