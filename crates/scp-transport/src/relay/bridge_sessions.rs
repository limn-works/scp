//! The bridge node's sessions (`10-infrastructure-and-self-hosting.md`
//! §10.12.4 **Sessions**).
//!
//! A session joins a peer's connection to the connection a self-hosted node
//! registered on. [`SessionTable`] keeps one record per session: each leg's
//! connection and session ID, and for each direction the credit the bridge
//! granted the sender, the credit the receiver granted the bridge, the
//! frames the bridge holds and one token bucket. It reads no payload byte.
//!
//! Every method returns the frames the bridge sends as [`Outbound`] values,
//! and [`BridgeHub`] hands each to its connection's writer, which reports
//! each frame written ([`BridgeHub::written`]). A `BRIDGE_DATA` the bridge
//! forwards stays counted against its session's buffer until then, so the
//! bridge holds at most one buffer's worth per session and direction. Every
//! other frame counts against its connection's backlog until then: the
//! bridge queues at most one `BRIDGE_SESSION_CREDIT` per session and
//! direction, and refuses a `BRIDGE_SESSION_OPEN` with `4031` while the
//! registered connection's backlog holds [`CONTROL_BACKLOG`] frames, so a
//! registered connection's queued control frames stay under
//! [`CONTROL_BACKLOG`] plus three per session it holds, whatever rate peers
//! open and close sessions at (§10.12.4 **Opening**).

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use scp_relay_client::{RelayMessage, code};
use tokio::sync::mpsc;
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::source_prefix::{Ipv6SourcePrefix, SourcePrefix};

/// The room a session payload has beyond `max_blob_size`, for the frame
/// that carries a blob (§10.12.4 **Data**).
pub const PAYLOAD_OVERHEAD: usize = 1024;

/// The queued control frames at which the bridge refuses an open.
///
/// A control frame is every frame but a forwarded `BRIDGE_DATA`; while a
/// registered connection's writer holds this many unwritten, the bridge
/// refuses a `BRIDGE_SESSION_OPEN` to it with `4031` (§10.12.4 **Opening**).
pub const CONTROL_BACKLOG: usize = 256;

/// How often the bridge grants the credit its token buckets refilled.
pub const CREDIT_TICK: Duration = Duration::from_millis(100);

const NANOS_PER_SEC: u128 = 1_000_000_000;

/// The bridge's caps (§10.12.4 **Caps**, **Backpressure**), each a local
/// node policy the node's configuration carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCaps {
    /// Sessions per source prefix, across all its connections.
    pub sessions_per_source_prefix: usize,
    /// Sessions per registered connection.
    pub sessions_per_registered_connection: usize,
    /// Payload bytes per second per session, in each direction.
    pub session_bytes_per_second: u32,
    /// Payload bytes per second per source prefix, in each direction.
    pub source_prefix_bytes_per_second: u32,
    /// The bytes the bridge buffers per session and direction.
    pub session_buffer_bytes: usize,
    /// The leading IPv6 bits a source prefix keeps.
    pub ipv6_source_prefix: Ipv6SourcePrefix,
    /// The largest payload, `max_blob_size` plus [`PAYLOAD_OVERHEAD`]; it is
    /// also each token bucket's capacity.
    pub max_payload: usize,
}

/// A direction of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dir {
    /// Peer to self-hosted node.
    Up,
    /// Self-hosted node to peer.
    Down,
}

/// Names one forwarded `BRIDGE_DATA`, or one `BRIDGE_SESSION_CREDIT`, until
/// its writer reports it written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    key: u64,
    dir: Dir,
    /// The payload length of a `BRIDGE_DATA`; `None` for a credit.
    len: Option<u64>,
}

/// One frame the bridge sends on connection `conn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    /// The connection the frame goes to.
    pub conn: u64,
    /// The frame.
    pub msg: RelayMessage,
    /// Set on a forwarded `BRIDGE_DATA`.
    pub ticket: Option<Ticket>,
}

impl Outbound {
    const fn frame(conn: u64, msg: RelayMessage) -> Self {
        Self {
            conn,
            msg,
            ticket: None,
        }
    }
}

/// A peer's `BRIDGE_SESSION_OPEN`, with what the bridge knows of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRequest {
    /// The peer's connection.
    pub peer_conn: u64,
    /// The source address the peer's socket reported.
    pub peer_ip: IpAddr,
    /// The peer's session ID.
    pub session_id: u64,
    /// The routing ID the peer named.
    pub target_routing_id: [u8; 32],
    /// The connection the registry holds for `target_routing_id`.
    pub target_conn: Option<u64>,
    /// The peer's `ref`, echoed in the `OK`.
    pub ref_id: Option<String>,
}

/// Why the bridge refused a session frame: the ADR-004 code its `ERR`
/// carries.
pub type Refusal = u16;

/// A token bucket in payload bytes: it refills at `rate` bytes per second,
/// holds at most `cap` and starts full (§10.12.4 **Caps**).
#[derive(Debug, Clone)]
struct Bucket {
    tokens: u64,
    cap: u64,
    rate: u64,
    last: Instant,
}

impl Bucket {
    fn full(cap: u64, rate: u32, now: Instant) -> Self {
        Self {
            tokens: cap,
            cap,
            rate: u64::from(rate),
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        if self.tokens >= self.cap || self.rate == 0 {
            self.last = now;
            return;
        }
        let elapsed = now.saturating_duration_since(self.last).as_nanos();
        let rate = u128::from(self.rate);
        let add = elapsed * rate / NANOS_PER_SEC;
        let room = u128::from(self.cap - self.tokens);
        if add >= room {
            self.tokens = self.cap;
            self.last = now;
            return;
        }
        // `add < room <= u64::MAX`, and the time it took fits in `elapsed`.
        self.tokens += u64::try_from(add).unwrap_or(0);
        let used = u64::try_from(add * NANOS_PER_SEC / rate).unwrap_or(u64::MAX);
        self.last += Duration::from_nanos(used);
    }

    fn available(&mut self, now: Instant) -> u64 {
        self.refill(now);
        self.tokens
    }

    fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= self.cap
    }
}

/// One direction of a session.
#[derive(Debug)]
struct Flow {
    /// Credit the bridge granted the sender and the sender has not spent.
    sender_credit: u64,
    /// Credit the receiver granted the bridge and the bridge has not spent.
    receiver_credit: u64,
    /// Payloads waiting for the receiver's credit.
    queued: VecDeque<Vec<u8>>,
    queued_bytes: u64,
    /// Forwarded payload bytes the receiver's writer has not written yet.
    in_writer: u64,
    /// A `BRIDGE_SESSION_CREDIT` to this direction's sender is in its
    /// connection's writer, so the bridge queues no second one.
    credit_queued: bool,
    bucket: Bucket,
}

impl Flow {
    fn new(caps: &SessionCaps, now: Instant) -> Self {
        Self {
            sender_credit: 0,
            receiver_credit: 0,
            queued: VecDeque::new(),
            queued_bytes: 0,
            in_writer: 0,
            credit_queued: false,
            bucket: Bucket::full(
                u64::try_from(caps.max_payload).unwrap_or(u64::MAX),
                caps.session_bytes_per_second,
                now,
            ),
        }
    }

    /// The bytes this direction holds or has promised: buffered,
    /// in the writer, or granted to the sender.
    const fn committed(&self) -> u64 {
        self.queued_bytes
            .saturating_add(self.in_writer)
            .saturating_add(self.sender_credit)
    }
}

/// One leg of a session: a connection and the session's ID on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Leg {
    conn: u64,
    sid: u64,
}

#[derive(Debug)]
struct Session {
    peer: Leg,
    node: Leg,
    prefix: SourcePrefix,
    up: Flow,
    down: Flow,
}

impl Session {
    const fn flow(&mut self, dir: Dir) -> &mut Flow {
        match dir {
            Dir::Up => &mut self.up,
            Dir::Down => &mut self.down,
        }
    }

    /// The leg that sends in `dir`.
    const fn sender(&self, dir: Dir) -> Leg {
        match dir {
            Dir::Up => self.peer,
            Dir::Down => self.node,
        }
    }

    /// The leg that receives in `dir`.
    const fn receiver(&self, dir: Dir) -> Leg {
        match dir {
            Dir::Up => self.node,
            Dir::Down => self.peer,
        }
    }
}

/// The session table of one bridge node (§10.12.4 **Session identifiers**).
#[derive(Debug)]
pub struct SessionTable {
    caps: SessionCaps,
    next_key: u64,
    sessions: HashMap<u64, Session>,
    /// (connection, session ID on it) to session key. A connection is a
    /// peer's leg or a registered leg, never both, so the pair names one
    /// session.
    by_leg: HashMap<(u64, u64), u64>,
    /// The highest session ID a peer opened on each peer connection.
    peer_high: HashMap<u64, u64>,
    /// The highest session ID the bridge used on each registered
    /// connection.
    node_high: HashMap<u64, u64>,
    /// The sessions on each connection, either leg.
    conn_sessions: HashMap<u64, HashSet<u64>>,
    /// Open sessions per source prefix.
    prefix_sessions: HashMap<SourcePrefix, usize>,
    /// One bucket per source prefix and direction.
    prefix_buckets: HashMap<SourcePrefix, (Bucket, Bucket)>,
    /// Each registered connection's `tag_key`, drawn when it registers and
    /// dropped (and wiped) when it closes.
    registered: HashMap<u64, Zeroizing<[u8; 32]>>,
    /// The control frames queued in each connection's writer and not yet
    /// written.
    backlog: HashMap<u64, usize>,
}

impl SessionTable {
    /// An empty table under `caps`.
    #[must_use]
    pub fn new(caps: SessionCaps) -> Self {
        Self {
            caps,
            next_key: 0,
            sessions: HashMap::new(),
            by_leg: HashMap::new(),
            peer_high: HashMap::new(),
            node_high: HashMap::new(),
            conn_sessions: HashMap::new(),
            prefix_sessions: HashMap::new(),
            prefix_buckets: HashMap::new(),
            registered: HashMap::new(),
            backlog: HashMap::new(),
        }
    }

    /// The control frames queued in connection `conn`'s writer and not yet
    /// written.
    #[must_use]
    pub fn backlog(&self, conn: u64) -> usize {
        self.backlog.get(&conn).copied().unwrap_or(0)
    }

    /// Records that `frame` entered its connection's writer: a control frame
    /// joins the connection's backlog, and a credit marks its direction's
    /// credit queued.
    pub fn enqueued(&mut self, frame: &Outbound) {
        if let Some(Ticket { len: Some(_), .. }) = frame.ticket {
            return;
        }
        *self.backlog.entry(frame.conn).or_insert(0) += 1;
        if let Some(Ticket {
            key,
            dir,
            len: None,
        }) = frame.ticket
            && let Some(session) = self.sessions.get_mut(&key)
        {
            session.flow(dir).credit_queued = true;
        }
    }

    /// The number of open sessions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// `true` when no session is open.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// `true` when `conn` has opened a session as a peer, so it is a
    /// peer's leg and may not register (§10.12.4 **Opening**).
    #[must_use]
    pub fn is_peer_leg(&self, conn: u64) -> bool {
        self.peer_high.contains_key(&conn)
    }

    /// `true` when `conn` registered a routing ID and has not closed.
    #[must_use]
    pub fn is_registered(&self, conn: u64) -> bool {
        self.registered.contains_key(&conn)
    }

    /// Marks `conn` registered, drawing its `tag_key` from the OS CSPRNG on
    /// its first registration (§10.12.4 **Source tag**).
    pub fn mark_registered(&mut self, conn: u64) {
        self.registered.entry(conn).or_insert_with(|| {
            let mut key = Zeroizing::new([0u8; 32]);
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, key.as_mut());
            key
        });
    }

    /// The peer leg (connection, session ID) of the session the bridge
    /// opened as `sid` on registered connection `node_conn`.
    #[must_use]
    pub fn peer_leg_of(&self, node_conn: u64, sid: u64) -> Option<(u64, u64)> {
        let key = self.by_leg.get(&(node_conn, sid))?;
        let session = self.sessions.get(key)?;
        (session.node.conn == node_conn).then_some((session.peer.conn, session.peer.sid))
    }

    /// The bytes the bridge holds for `dir` of the session `sid` names on
    /// `conn`: buffered, or forwarded and not yet written.
    #[must_use]
    pub fn held(&self, conn: u64, sid: u64, dir: Dir) -> Option<u64> {
        let session = self.sessions.get(self.by_leg.get(&(conn, sid))?)?;
        let flow = match dir {
            Dir::Up => &session.up,
            Dir::Down => &session.down,
        };
        Some(flow.queued_bytes.saturating_add(flow.in_writer))
    }

    /// Opens a session for a peer's `BRIDGE_SESSION_OPEN` (§10.12.4
    /// **Opening**).
    ///
    /// On success the frames are the peer's `OK`, the registered
    /// connection's `BRIDGE_SESSION_OPEN`, and each end's opening
    /// `BRIDGE_SESSION_CREDIT`.
    ///
    /// # Errors
    ///
    /// `4000` when the peer's connection is a registered connection, `4003`
    /// when the session ID is not greater than every ID the peer opened on
    /// that connection, `4032` when no live registered connection holds the
    /// target, and `4031` past a session cap or while the registered
    /// connection's backlog holds [`CONTROL_BACKLOG`] frames. Each refusal
    /// opens nothing.
    pub fn open(&mut self, request: OpenRequest, now: Instant) -> Result<Vec<Outbound>, Refusal> {
        let OpenRequest {
            peer_conn,
            peer_ip,
            session_id: sid,
            target_routing_id,
            target_conn,
            ref_id,
        } = request;
        if self.registered.contains_key(&peer_conn) {
            return Err(code::INVALID_MESSAGE);
        }
        if self
            .peer_high
            .get(&peer_conn)
            .is_some_and(|high| sid <= *high)
        {
            return Err(code::INVALID_FIELD);
        }
        let Some(node_conn) = target_conn.filter(|conn| self.registered.contains_key(conn)) else {
            return Err(code::BRIDGE_TARGET_NOT_FOUND);
        };
        let prefix = SourcePrefix::of(peer_ip, self.caps.ipv6_source_prefix);
        if self.prefix_sessions.get(&prefix).copied().unwrap_or(0)
            >= self.caps.sessions_per_source_prefix
        {
            return Err(code::BRIDGE_LIMIT_EXCEEDED);
        }
        let node_sessions = self.conn_sessions.get(&node_conn).map_or(0, HashSet::len);
        if node_sessions >= self.caps.sessions_per_registered_connection
            || self.backlog(node_conn) >= CONTROL_BACKLOG
        {
            return Err(code::BRIDGE_LIMIT_EXCEEDED);
        }
        let source_tag = self
            .registered
            .get(&node_conn)
            .map_or([0; 16], |tag_key| prefix.source_tag(tag_key));

        let node_sid = self
            .node_high
            .get(&node_conn)
            .map_or(0, |high| high.saturating_add(1));
        self.node_high.insert(node_conn, node_sid);
        self.peer_high.insert(peer_conn, sid);
        let key = self.next_key;
        self.next_key += 1;
        let session = Session {
            peer: Leg {
                conn: peer_conn,
                sid,
            },
            node: Leg {
                conn: node_conn,
                sid: node_sid,
            },
            prefix,
            up: Flow::new(&self.caps, now),
            down: Flow::new(&self.caps, now),
        };
        self.sessions.insert(key, session);
        self.by_leg.insert((peer_conn, sid), key);
        self.by_leg.insert((node_conn, node_sid), key);
        self.conn_sessions.entry(peer_conn).or_default().insert(key);
        self.conn_sessions.entry(node_conn).or_default().insert(key);
        *self.prefix_sessions.entry(prefix).or_insert(0) += 1;
        let cap = u64::try_from(self.caps.max_payload).unwrap_or(u64::MAX);
        let rate = self.caps.source_prefix_bytes_per_second;
        self.prefix_buckets
            .entry(prefix)
            .or_insert_with(|| (Bucket::full(cap, rate, now), Bucket::full(cap, rate, now)));

        let mut out = vec![
            Outbound::frame(
                peer_conn,
                RelayMessage::Ok {
                    ref_id,
                    blob_id: None,
                },
            ),
            Outbound::frame(
                node_conn,
                RelayMessage::BridgeSessionOpen {
                    ref_id: None,
                    session_id: node_sid,
                    target_routing_id,
                    source_tag,
                },
            ),
        ];
        self.grant(key, Dir::Up, now, &mut out);
        self.grant(key, Dir::Down, now, &mut out);
        Ok(out)
    }

    /// Looks up the session `sid` names on `conn` for a `BRIDGE_DATA`,
    /// `BRIDGE_SESSION_CREDIT` or `BRIDGE_SESSION_CLOSE`.
    ///
    /// `Ok(None)` for a session that closed, whose frames the bridge drops;
    /// `Err(4033)` for an ID greater than every ID opened on `conn`.
    fn find(&self, conn: u64, sid: u64) -> Result<Option<(u64, Dir)>, Refusal> {
        if let Some(key) = self.by_leg.get(&(conn, sid)) {
            let dir = self.sessions.get(key).map_or(Dir::Up, |s| {
                if s.peer.conn == conn {
                    Dir::Up
                } else {
                    Dir::Down
                }
            });
            return Ok(Some((*key, dir)));
        }
        let high = self
            .peer_high
            .get(&conn)
            .or_else(|| self.node_high.get(&conn));
        match high {
            Some(high) if sid <= *high => Ok(None),
            _ => Err(code::BRIDGE_SESSION_UNKNOWN),
        }
    }

    /// Handles a `BRIDGE_DATA` from `conn` (§10.12.4 **Data**,
    /// **Backpressure**): an empty payload, or one beyond the sender's
    /// credit, closes the session with `4035` on both legs.
    ///
    /// # Errors
    ///
    /// `4033` for a session ID never opened on `conn`.
    pub fn data(
        &mut self,
        conn: u64,
        sid: u64,
        payload: Vec<u8>,
    ) -> Result<Vec<Outbound>, Refusal> {
        let Some((key, dir)) = self.find(conn, sid)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        // An empty payload carries no frame and costs no credit, so it is a
        // flow violation: without this a sender could queue frames that cost
        // nothing against any buffer (§10.12.4 **Backpressure**).
        if payload.is_empty() {
            self.close_by_bridge(key, code::BRIDGE_FLOW_VIOLATION, &mut out);
            return Ok(out);
        }
        if payload.len() > self.caps.max_payload {
            self.close_by_bridge(key, code::BLOB_TOO_LARGE, &mut out);
            return Ok(out);
        }
        let Some(session) = self.sessions.get_mut(&key) else {
            return Ok(out);
        };
        let flow = session.flow(dir);
        if len > flow.sender_credit {
            self.close_by_bridge(key, code::BRIDGE_FLOW_VIOLATION, &mut out);
            return Ok(out);
        }
        flow.sender_credit -= len;
        flow.queued_bytes += len;
        flow.queued.push_back(payload);
        self.pump(key, dir, &mut out);
        Ok(out)
    }

    /// Handles a `BRIDGE_SESSION_CREDIT` from `conn`: the receiver of the
    /// direction toward `conn` grants the bridge `bytes`.
    ///
    /// # Errors
    ///
    /// `4033` for a session ID never opened on `conn`.
    pub fn credit(&mut self, conn: u64, sid: u64, bytes: u32) -> Result<Vec<Outbound>, Refusal> {
        let Some((key, sender_dir)) = self.find(conn, sid)? else {
            return Ok(Vec::new());
        };
        // `conn` sends in `sender_dir`, so it receives in the other one.
        let dir = match sender_dir {
            Dir::Up => Dir::Down,
            Dir::Down => Dir::Up,
        };
        let mut out = Vec::new();
        if let Some(session) = self.sessions.get_mut(&key) {
            let flow = session.flow(dir);
            flow.receiver_credit = flow.receiver_credit.saturating_add(u64::from(bytes));
            self.pump(key, dir, &mut out);
        }
        Ok(out)
    }

    /// Handles a `BRIDGE_SESSION_CLOSE` from `conn`: the bridge frees the
    /// session and sends the other leg `BRIDGE_SESSION_CLOSE` with `close`
    /// and that leg's session ID (§10.12.4 **Closing**).
    ///
    /// # Errors
    ///
    /// `4033` for a session ID never opened on `conn`.
    pub fn close(&mut self, conn: u64, sid: u64, close: u16) -> Result<Vec<Outbound>, Refusal> {
        let Some((key, _)) = self.find(conn, sid)? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        if let Some(session) = self.remove(key) {
            let other = if session.peer.conn == conn {
                session.node
            } else {
                session.peer
            };
            out.push(close_frame(other, close));
        }
        Ok(out)
    }

    /// Frees every session of a closed connection (§10.12.4 **Connection
    /// loss**): each peer session's registered leg gets
    /// `BRIDGE_SESSION_CLOSE` `0`, and each registered session's peer gets
    /// `BRIDGE_SESSION_CLOSE` `4032`. The connection's `tag_key` is wiped.
    pub fn connection_closed(&mut self, conn: u64) -> Vec<Outbound> {
        let keys: Vec<u64> = self
            .conn_sessions
            .get(&conn)
            .map(|keys| keys.iter().copied().collect())
            .unwrap_or_default();
        let mut out = Vec::new();
        for key in keys {
            if let Some(session) = self.remove(key) {
                if session.peer.conn == conn {
                    out.push(close_frame(session.node, 0));
                } else {
                    out.push(close_frame(session.peer, code::BRIDGE_TARGET_NOT_FOUND));
                }
            }
        }
        self.conn_sessions.remove(&conn);
        self.peer_high.remove(&conn);
        self.node_high.remove(&conn);
        self.registered.remove(&conn);
        self.backlog.remove(&conn);
        out
    }

    /// The writer of connection `conn` wrote a frame: a control frame leaves
    /// the connection's backlog; a forwarded `BRIDGE_DATA`'s bytes leave the
    /// session's buffer; and after a data frame or a credit the bridge may
    /// grant the sender more credit.
    pub fn written(&mut self, conn: u64, ticket: Option<Ticket>, now: Instant) -> Vec<Outbound> {
        let mut out = Vec::new();
        if !matches!(ticket, Some(Ticket { len: Some(_), .. }))
            && let Some(queued) = self.backlog.get_mut(&conn)
        {
            *queued = queued.saturating_sub(1);
            if *queued == 0 {
                self.backlog.remove(&conn);
            }
        }
        let Some(ticket) = ticket else {
            return out;
        };
        if let Some(session) = self.sessions.get_mut(&ticket.key) {
            let flow = session.flow(ticket.dir);
            match ticket.len {
                Some(len) => flow.in_writer = flow.in_writer.saturating_sub(len),
                None => flow.credit_queued = false,
            }
            self.grant(ticket.key, ticket.dir, now, &mut out);
        }
        out
    }

    /// Grants every sender the credit its buckets refilled, and forgets the
    /// bucket of a source prefix that holds no session and is full.
    pub fn tick(&mut self, now: Instant) -> Vec<Outbound> {
        let keys: Vec<u64> = self.sessions.keys().copied().collect();
        let mut out = Vec::new();
        for key in keys {
            self.grant(key, Dir::Up, now, &mut out);
            self.grant(key, Dir::Down, now, &mut out);
        }
        let sessions = &self.prefix_sessions;
        self.prefix_buckets.retain(|prefix, (up, down)| {
            sessions.contains_key(prefix) || !(up.is_full(now) && down.is_full(now))
        });
        out
    }

    /// Grants the sender of `dir` the credit that both its session's bucket
    /// and its source prefix's bucket hold, up to the room left in the
    /// session's buffer for `dir`, and takes it from both buckets.
    fn grant(&mut self, key: u64, dir: Dir, now: Instant, out: &mut Vec<Outbound>) {
        let buffer = u64::try_from(self.caps.session_buffer_bytes).unwrap_or(u64::MAX);
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let Some((prefix_up, prefix_down)) = self.prefix_buckets.get_mut(&session.prefix) else {
            return;
        };
        let prefix_bucket = match dir {
            Dir::Up => prefix_up,
            Dir::Down => prefix_down,
        };
        let sender = session.sender(dir);
        let flow = session.flow(dir);
        if flow.credit_queued {
            // The credit in the writer is granted again once it is written.
            return;
        }
        let room = buffer.saturating_sub(flow.committed());
        let tokens = flow.bucket.available(now).min(prefix_bucket.available(now));
        let grant = room.min(tokens).min(u64::from(u32::MAX));
        let Ok(bytes) = u32::try_from(grant) else {
            return;
        };
        if bytes == 0 {
            return;
        }
        flow.bucket.tokens -= grant;
        prefix_bucket.tokens -= grant;
        flow.sender_credit += grant;
        out.push(Outbound {
            conn: sender.conn,
            msg: RelayMessage::BridgeSessionCredit {
                ref_id: None,
                session_id: sender.sid,
                bytes,
            },
            ticket: Some(Ticket {
                key,
                dir,
                len: None,
            }),
        });
    }

    /// Forwards the frames of `dir` that the receiver's credit covers, in
    /// order.
    fn pump(&mut self, key: u64, dir: Dir, out: &mut Vec<Outbound>) {
        let Some(session) = self.sessions.get_mut(&key) else {
            return;
        };
        let receiver = session.receiver(dir);
        let flow = session.flow(dir);
        while let Some(front) = flow.queued.front() {
            let len = u64::try_from(front.len()).unwrap_or(u64::MAX);
            if len > flow.receiver_credit {
                break;
            }
            let Some(payload) = flow.queued.pop_front() else {
                break;
            };
            flow.receiver_credit -= len;
            flow.queued_bytes -= len;
            flow.in_writer += len;
            out.push(Outbound {
                conn: receiver.conn,
                msg: RelayMessage::BridgeData {
                    ref_id: None,
                    session_id: receiver.sid,
                    payload,
                },
                ticket: Some(Ticket {
                    key,
                    dir,
                    len: Some(len),
                }),
            });
        }
    }

    /// Closes session `key` with `close` on both legs (§10.12.4
    /// **Closing**, codes `4010` and `4035`).
    fn close_by_bridge(&mut self, key: u64, close: u16, out: &mut Vec<Outbound>) {
        if let Some(session) = self.remove(key) {
            out.push(close_frame(session.peer, close));
            out.push(close_frame(session.node, close));
        }
    }

    /// Frees session `key` and every index entry that names it.
    fn remove(&mut self, key: u64) -> Option<Session> {
        let session = self.sessions.remove(&key)?;
        for leg in [session.peer, session.node] {
            self.by_leg.remove(&(leg.conn, leg.sid));
            if let Some(keys) = self.conn_sessions.get_mut(&leg.conn) {
                keys.remove(&key);
                if keys.is_empty() {
                    self.conn_sessions.remove(&leg.conn);
                }
            }
        }
        if let Some(count) = self.prefix_sessions.get_mut(&session.prefix) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.prefix_sessions.remove(&session.prefix);
            }
        }
        Some(session)
    }
}

const fn close_frame(leg: Leg, close: u16) -> Outbound {
    Outbound::frame(
        leg.conn,
        RelayMessage::BridgeSessionClose {
            ref_id: None,
            session_id: leg.sid,
            code: close,
        },
    )
}

/// One serialized frame for a connection's writer, which reports it to
/// [`BridgeHub::written`] once written.
#[derive(Debug)]
pub struct WriterFrame {
    /// The serialized frame.
    pub bytes: Vec<u8>,
    /// The connection whose writer holds it.
    pub conn: u64,
    /// The ticket of a forwarded `BRIDGE_DATA` or a credit.
    pub ticket: Option<Ticket>,
}

/// The bridge node's session table and the writer of every connection it
/// sends session frames on.
#[derive(Debug)]
pub struct BridgeHub {
    table: Mutex<SessionTable>,
    writers: Mutex<HashMap<u64, mpsc::UnboundedSender<WriterFrame>>>,
    encode_failures: AtomicU64,
}

impl BridgeHub {
    /// A hub under `caps`.
    #[must_use]
    pub fn new(caps: SessionCaps) -> Self {
        Self {
            table: Mutex::new(SessionTable::new(caps)),
            writers: Mutex::new(HashMap::new()),
            encode_failures: AtomicU64::new(0),
        }
    }

    /// The session frames the bridge built and could not encode; each closed
    /// its session with `5000` on both legs.
    #[must_use]
    pub fn encode_failures(&self) -> u64 {
        self.encode_failures.load(Ordering::Relaxed)
    }

    /// Counts a frame that did not encode and closes its session with `5000`
    /// (`INTERNAL_ERROR`) on both legs, so no session waits on a frame the
    /// bridge never sent. Returns the close frames.
    fn encode_failed(
        &self,
        table: &mut SessionTable,
        frame: &Outbound,
        error: &dyn std::fmt::Display,
    ) -> Vec<Outbound> {
        self.encode_failures.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(conn = frame.conn, %error, "a bridge session frame did not encode");
        let mut out = Vec::new();
        if let Some(ticket) = &frame.ticket {
            table.close_by_bridge(ticket.key, code::INTERNAL_ERROR, &mut out);
        }
        out
    }

    /// Runs `f` on the table under its lock.
    pub fn with_table<T>(&self, f: impl FnOnce(&mut SessionTable) -> T) -> T {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut table)
    }

    /// Runs `f` on the table and hands the frames it returns to their
    /// writers before the table's lock is released, so two connections'
    /// tasks that both move one session's frames cannot reorder them.
    ///
    /// # Errors
    ///
    /// The refusal `f` returns; nothing is sent then.
    pub fn run(
        &self,
        f: impl FnOnce(&mut SessionTable) -> Result<Vec<Outbound>, Refusal>,
    ) -> Result<(), Refusal> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        let out = f(&mut table)?;
        self.send(&mut table, out);
        drop(table);
        Ok(())
    }

    /// Adds connection `conn`'s writer.
    pub fn attach(&self, conn: u64, writer: mpsc::UnboundedSender<WriterFrame>) {
        self.writers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(conn, writer);
    }

    /// Frees every session of `conn` and removes its writer.
    pub fn detach(&self, conn: u64) {
        self.writers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&conn);
        let _ = self.run(|table| Ok(table.connection_closed(conn)));
    }

    /// Reports a frame written by its connection's writer, and sends the
    /// credit it frees.
    pub fn written(&self, conn: u64, ticket: Option<Ticket>) {
        let now = Instant::now();
        let _ = self.run(|table| Ok(table.written(conn, ticket, now)));
    }

    /// Grants the credit the buckets refilled.
    pub fn tick(&self) {
        let now = Instant::now();
        let _ = self.run(|table| Ok(table.tick(now)));
    }

    /// Hands each frame to its connection's writer and records it queued
    /// in `table`. A frame for a connection with no writer is dropped,
    /// because that connection has closed and its sessions are freed. Lock
    /// order: table, then writers.
    fn send(&self, table: &mut SessionTable, out: Vec<Outbound>) {
        if out.is_empty() {
            return;
        }
        let writers = self.writers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut closes = Vec::new();
        for frame in out {
            let bytes = match frame.msg.to_bytes() {
                Ok(bytes) => bytes,
                Err(error) => {
                    closes.extend(self.encode_failed(table, &frame, &error));
                    continue;
                }
            };
            if let Some(writer) = writers.get(&frame.conn)
                && writer
                    .send(WriterFrame {
                        bytes,
                        conn: frame.conn,
                        ticket: frame.ticket,
                    })
                    .is_ok()
            {
                table.enqueued(&frame);
            }
        }
        drop(writers);
        // A close frame carries no payload and encodes; the recursion ends.
        self.send(table, closes);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
