//! A self-hosted node serving bridge sessions (SCP-340 criteria 1 to 5 and
//! 7). The scripted-bridge tests play the bridge node on a WebSocket the
//! node dials, so every frame the node writes is checked exactly; the
//! end-to-end tests run a real bridge node, a self-hosted node registered
//! with it, and peers holding sessions through it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use scp_relay_client::{BlobLifetime, DeleteProof, NodeEvent, PublishTtl};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::super::{BridgeRole, RelayConfig, RelayServer};
use super::*;
use crate::native::bridge_session::BridgeSession;
use crate::native::client::NativeRelayClient;
use crate::native::storage::{BlobStorage, StoredLifetime};

const WAIT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn base_config() -> RelayConfig {
    RelayConfig {
        bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
        ttl_check_interval: Duration::from_millis(100),
        delivery_jitter_ms: 0,
        ..RelayConfig::defaults(crate::relay::push_gate::test_relay_url())
    }
}

/// A self-hosted node with its listener started.
struct Node {
    server: RelayServer,
    storage: Arc<BlobStorageBackend>,
    addr: SocketAddr,
}

async fn node_with(adjust: impl FnOnce(&mut RelayConfig)) -> Node {
    let mut config = base_config();
    adjust(&mut config);
    let storage = Arc::new(BlobStorageBackend::in_memory());
    let server = RelayServer::new(config, Arc::clone(&storage));
    let (_handle, addr) = server.start().await.unwrap();
    Node {
        server,
        storage,
        addr,
    }
}

async fn node() -> Node {
    node_with(|_| {}).await
}

impl Node {
    async fn subscribers(&self, routing_id: [u8; 32]) -> usize {
        self.server
            .subscriptions
            .read()
            .await
            .get(&routing_id)
            .map_or(0, Vec::len)
    }
}

/// A registration signed by the identity of `key`, as the operator whose
/// identity owns the routing ID signs it; the node signs nothing.
fn registration(key: u8) -> BridgeRegistration {
    use ed25519_dalek::Signer;
    use scp_identity::{did_from_ed25519_public_key, resolution::did_routing_id};
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[key; 32]);
    let public_key = signing_key.verifying_key().to_bytes();
    let routing_id = did_routing_id(&did_from_ed25519_public_key(&public_key));
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signable = crate::relay::bridge::bridge_register_signable(&routing_id, timestamp);
    BridgeRegistration {
        routing_id,
        public_key,
        signature: signing_key.sign(&signable).to_bytes(),
        timestamp,
    }
}

fn link_config(url: String, key: u8) -> BridgeLinkConfig {
    BridgeLinkConfig {
        bridge_url: url,
        registration: registration(key),
        target_node_hint: None,
    }
}

/// Polls `check` until it holds, failing after [`WAIT`].
async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    while !check().await {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

type Ws = WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// A listener client of `addr`.
struct Listener(Ws);

impl Listener {
    async fn connect(addr: SocketAddr) -> Self {
        let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/scp/v1"))
            .await
            .unwrap();
        Self(ws)
    }

    async fn send(&mut self, msg: &ClientMessage) {
        self.0
            .send(Message::Binary(msg.to_bytes().unwrap()))
            .await
            .unwrap();
    }

    async fn recv_within(&mut self, wait: Duration) -> Option<RelayMessage> {
        match tokio::time::timeout(wait, self.0.next()).await {
            Ok(Some(Ok(Message::Binary(data)))) => Some(RelayMessage::from_bytes(&data).unwrap()),
            _ => None,
        }
    }

    async fn recv(&mut self) -> RelayMessage {
        self.recv_within(WAIT).await.expect("a frame from the node")
    }
}

fn publish(
    ref_id: &str,
    routing_id: [u8; 32],
    blob: &[u8],
    token: Option<[u8; 32]>,
) -> ClientMessage {
    let blob_id = *crate::traits::BlobId::from_sha256(blob).as_bytes();
    ClientMessage::Publish {
        ref_id: Some(ref_id.to_string()),
        routing_id,
        recipient_hint: None,
        lifetime: BlobLifetime::Ttl(PublishTtl::of::<3600>()),
        delete_token_hash: token
            .map(|t| scp_protocol::node::delete_claim::delete_token_hash(&blob_id, &t)),
        write_key: None,
        blob: blob.to_vec(),
    }
}

fn ok(ref_id: &str) -> RelayMessage {
    RelayMessage::Ok {
        ref_id: Some(ref_id.to_string()),
        blob_id: None,
    }
}

fn err_code(msg: &RelayMessage, ref_id: &str) -> u16 {
    match msg {
        RelayMessage::Err {
            ref_id: Some(r),
            code,
            ..
        } if r == ref_id => *code,
        other => panic!("expected ERR with ref {ref_id}, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Scripted bridge
// ---------------------------------------------------------------------------

/// The test's bridge node: the node dialled it and registered.
struct Scripted {
    link: BridgeLink,
    ws: WebSocketStream<TcpStream>,
    target: [u8; 32],
}

async fn scripted(node: &Node) -> Scripted {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/scp/v1", listener.local_addr().unwrap());
    let accept = async {
        let (tcp, _) = listener.accept().await.unwrap();
        // As the bridge does, so no frame waits for a delayed acknowledgement.
        tcp.set_nodelay(true).unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let Some(Ok(Message::Binary(data))) = ws.next().await else {
            panic!("the node's first frame")
        };
        let ClientMessage::BridgeRegister {
            ref_id, routing_id, ..
        } = ClientMessage::from_bytes(&data).unwrap()
        else {
            panic!("the node's BRIDGE_REGISTER")
        };
        let answer = RelayMessage::Ok {
            ref_id,
            blob_id: None,
        };
        ws.send(Message::Binary(answer.to_bytes().unwrap()))
            .await
            .unwrap();
        (ws, routing_id)
    };
    let (link, (ws, target)) = tokio::join!(node.server.serve_bridge(link_config(url, 1)), accept);
    Scripted {
        link: link.unwrap(),
        ws,
        target,
    }
}

/// The node's opening grant on a session.
fn window(node: &Node) -> u32 {
    u32::try_from(node.server.config.max_blob_size + PAYLOAD_OVERHEAD).unwrap()
}

impl Scripted {
    async fn send_to_node(&mut self, msg: RelayMessage) {
        self.ws
            .send(Message::Binary(msg.to_bytes().unwrap()))
            .await
            .unwrap();
    }

    async fn send_open(&mut self, sid: u64, source_tag: [u8; 16]) {
        let target = self.target;
        self.send_to_node(RelayMessage::BridgeSessionOpen {
            ref_id: None,
            session_id: sid,
            target_routing_id: target,
            source_tag,
        })
        .await;
    }

    /// Opens `sid`, checks the node's opening grant is its first frame for
    /// `sid`, and grants the node `credit` bytes. Credit the node grants back
    /// on an earlier session may arrive first and is skipped.
    async fn open(&mut self, node: &Node, sid: u64, source_tag: [u8; 16], credit: u32) {
        self.send_open(sid, source_tag).await;
        let first = loop {
            match self.next().await {
                ClientMessage::BridgeSessionCredit { session_id, .. } if session_id < sid => {}
                frame => break frame,
            }
        };
        assert_eq!(
            first,
            ClientMessage::BridgeSessionCredit {
                ref_id: None,
                session_id: sid,
                bytes: window(node),
            },
            "the opening grant comes before any other frame for the session"
        );
        if credit > 0 {
            self.grant(sid, credit).await;
        }
    }

    async fn grant(&mut self, sid: u64, bytes: u32) {
        self.send_to_node(RelayMessage::BridgeSessionCredit {
            ref_id: None,
            session_id: sid,
            bytes,
        })
        .await;
    }

    async fn data(&mut self, sid: u64, msg: &ClientMessage) {
        self.raw(sid, msg.to_bytes().unwrap()).await;
    }

    async fn raw(&mut self, sid: u64, payload: Vec<u8>) {
        self.send_to_node(RelayMessage::BridgeData {
            ref_id: None,
            session_id: sid,
            payload,
        })
        .await;
    }

    async fn next_within(&mut self, wait: Duration) -> Option<ClientMessage> {
        match tokio::time::timeout(wait, self.ws.next()).await {
            Ok(Some(Ok(Message::Binary(data)))) => Some(ClientMessage::from_bytes(&data).unwrap()),
            _ => None,
        }
    }

    async fn next(&mut self) -> ClientMessage {
        self.next_within(WAIT).await.expect("a frame from the node")
    }

    /// The next node frame on `sid`, skipping credit grants; panics on a
    /// frame of another session or a close.
    async fn reply(&mut self, sid: u64) -> RelayMessage {
        loop {
            match self.next().await {
                ClientMessage::BridgeSessionCredit { .. } => {}
                ClientMessage::BridgeData {
                    session_id,
                    payload,
                    ..
                } => {
                    assert_eq!(session_id, sid, "a frame of another session");
                    return RelayMessage::from_bytes(&payload).unwrap();
                }
                other => panic!("expected BRIDGE_DATA on {sid}, got {other:?}"),
            }
        }
    }

    /// `true` when the node sends nothing but credit grants in 200 ms.
    async fn quiet(&mut self) -> bool {
        while let Some(frame) = self.next_within(Duration::from_millis(200)).await {
            if !matches!(frame, ClientMessage::BridgeSessionCredit { .. }) {
                return false;
            }
        }
        true
    }

    /// The next frame other than a credit grant.
    async fn next_skipping_credit(&mut self) -> ClientMessage {
        loop {
            let frame = self.next().await;
            if !matches!(frame, ClientMessage::BridgeSessionCredit { .. }) {
                return frame;
            }
        }
    }
}

const TAG_A: [u8; 16] = [0xA1; 16];
const TAG_B: [u8; 16] = [0xB2; 16];
const CREDIT: u32 = 1 << 20;

// ---------------------------------------------------------------------------
// Criterion 1: sessions are served as connections
// ---------------------------------------------------------------------------

/// The node grants the opening credit first, answers each frame on the
/// session it arrived on, in order, and answers a payload that is no client
/// frame with the `ERR` `4000` a listener connection gets, leaving the
/// session, the bridge connection and the other sessions open.
#[tokio::test]
async fn a_session_is_served_like_a_listener_connection() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.open(&node, 2, TAG_A, CREDIT).await;

    for ts in 1..=3 {
        bridge.data(1, &ClientMessage::Ping { ts }).await;
    }
    for ts in 1..=3 {
        assert_eq!(bridge.reply(1).await, RelayMessage::Pong { ts });
    }

    bridge.raw(1, vec![0xFF, 0x00, 0x13]).await;
    let mut listener = Listener::connect(node.addr).await;
    listener
        .0
        .send(Message::Binary(vec![0xFF, 0x00, 0x13]))
        .await
        .unwrap();
    let on_listener = listener.recv().await;
    let on_session = bridge.reply(1).await;
    assert_eq!(on_session, on_listener);
    let RelayMessage::Err { code: refused, .. } = on_session else {
        panic!("ERR on the session")
    };
    assert_eq!(refused, code::INVALID_MESSAGE);

    bridge.data(1, &ClientMessage::Ping { ts: 4 }).await;
    assert_eq!(bridge.reply(1).await, RelayMessage::Pong { ts: 4 });
    bridge.data(2, &ClientMessage::Ping { ts: 5 }).await;
    assert_eq!(bridge.reply(2).await, RelayMessage::Pong { ts: 5 });
    assert_eq!(bridge.link.served_sessions(), 2);
}

/// Sessions of one `source_tag` share one `rate_limit_publish` allowance,
/// and a session of another tag gets its own.
#[tokio::test]
async fn sessions_share_the_publish_allowance_of_their_source_tag() {
    let node = node_with(|c| c.rate_limit_publishes_per_second = 1).await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.open(&node, 2, TAG_A, CREDIT).await;
    bridge.open(&node, 3, TAG_B, CREDIT).await;
    let rid = [0x31; 32];

    bridge
        .data(1, &publish("a", rid, b"one", Some([1; 32])))
        .await;
    assert!(matches!(
        bridge.reply(1).await,
        RelayMessage::Ok {
            blob_id: Some(_),
            ..
        }
    ));
    bridge
        .data(2, &publish("b", rid, b"two", Some([2; 32])))
        .await;
    assert_eq!(err_code(&bridge.reply(2).await, "b"), code::RATE_LIMITED);
    bridge
        .data(3, &publish("c", rid, b"three", Some([3; 32])))
        .await;
    assert!(matches!(
        bridge.reply(3).await,
        RelayMessage::Ok {
            blob_id: Some(_),
            ..
        }
    ));
}

/// Each session has its own subscriptions and its own per-connection
/// subscribe limit, whatever tag it carries.
#[tokio::test]
async fn each_session_has_its_own_per_connection_limits() {
    let node = node_with(|c| c.rate_limit_subscribes_per_minute = 1).await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.open(&node, 2, TAG_A, CREDIT).await;
    let subscribe = |r: &str, rid: [u8; 32]| ClientMessage::Subscribe {
        ref_id: Some(r.to_string()),
        routing_id: rid,
        since: None,
    };
    bridge.data(1, &subscribe("s1", [0x41; 32])).await;
    assert_eq!(bridge.reply(1).await, ok("s1"));
    bridge.data(1, &subscribe("s1b", [0x42; 32])).await;
    assert_eq!(err_code(&bridge.reply(1).await, "s1b"), code::RATE_LIMITED);
    bridge.data(2, &subscribe("s2", [0x42; 32])).await;
    assert_eq!(bridge.reply(2).await, ok("s2"));
    assert_eq!(node.subscribers([0x41; 32]).await, 1);
    assert_eq!(node.subscribers([0x42; 32]).await, 1);
}

/// A bridge frame a session carries gets `ERR` `4000` with its `ref` and
/// opens, registers and closes nothing.
#[tokio::test]
async fn a_bridge_frame_inside_a_session_gets_4000_and_changes_nothing() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    let reg = registration(9);
    let nested = [
        ClientMessage::BridgeRegister {
            ref_id: Some("n1".into()),
            routing_id: reg.routing_id,
            public_key: reg.public_key,
            signature: reg.signature,
            timestamp: reg.timestamp,
            target_node_hint: None,
        },
        ClientMessage::BridgeSessionOpen {
            ref_id: Some("n2".into()),
            session_id: 9,
            target_routing_id: bridge.target,
        },
        ClientMessage::BridgeData {
            ref_id: Some("n3".into()),
            session_id: 1,
            payload: ClientMessage::Ping { ts: 1 }.to_bytes().unwrap(),
        },
        ClientMessage::BridgeSessionCredit {
            ref_id: Some("n4".into()),
            session_id: 1,
            bytes: 10,
        },
        ClientMessage::BridgeSessionClose {
            ref_id: Some("n5".into()),
            session_id: 1,
            code: 0,
        },
    ];
    for (i, frame) in nested.iter().enumerate() {
        bridge.data(1, frame).await;
        assert_eq!(
            err_code(&bridge.reply(1).await, &format!("n{}", i + 1)),
            code::INVALID_MESSAGE
        );
    }
    assert_eq!(bridge.link.served_sessions(), 1);
    assert!(
        node.server
            .bridge_registry
            .lookup(&reg.routing_id)
            .await
            .is_none()
    );
    bridge.data(1, &ClientMessage::Ping { ts: 2 }).await;
    assert_eq!(bridge.reply(1).await, RelayMessage::Pong { ts: 2 });
}

/// A frame naming a session the node never opened, and an open whose ID is
/// not above every earlier one, change nothing.
#[tokio::test]
async fn unknown_and_reused_session_ids_change_nothing() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 5, TAG_A, CREDIT).await;
    bridge.data(9, &ClientMessage::Ping { ts: 1 }).await;
    bridge.grant(9, 100).await;
    bridge
        .send_to_node(RelayMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 9,
            code: 0,
        })
        .await;
    bridge.send_open(5, TAG_B).await;
    bridge.send_open(3, TAG_B).await;
    assert!(bridge.quiet().await);
    assert_eq!(bridge.link.served_sessions(), 1);
    bridge.data(5, &ClientMessage::Ping { ts: 2 }).await;
    assert_eq!(bridge.reply(5).await, RelayMessage::Pong { ts: 2 });
}

// ---------------------------------------------------------------------------
// Criteria 4 and 5: credit, bounds and closing
// ---------------------------------------------------------------------------

/// Frames of a session the bridge grants no credit wait while another
/// session keeps flowing, leave once credit arrives, and the session closes
/// with `4012` once its held frames would exceed the held-frame bound.
#[tokio::test]
async fn frames_wait_for_credit_and_close_the_session_over_the_held_bound() {
    let node = node_with(|c| c.bridged_session_held_bytes = 4_000).await;
    let rid = [0x51; 32];
    node.storage
        .store(
            rid,
            [0x52; 32],
            None,
            StoredLifetime::Ttl(3600),
            vec![7; 5_000],
        )
        .await
        .unwrap();
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, 0).await;
    bridge.open(&node, 2, TAG_A, CREDIT).await;

    let pong = RelayMessage::Pong { ts: 1 }.to_bytes().unwrap();
    bridge.data(1, &ClientMessage::Ping { ts: 1 }).await;
    bridge.data(2, &ClientMessage::Ping { ts: 2 }).await;
    assert_eq!(bridge.reply(2).await, RelayMessage::Pong { ts: 2 });
    assert!(bridge.quiet().await, "session 1 sent beyond its credit");
    bridge
        .grant(1, u32::try_from(pong.len()).unwrap() - 1)
        .await;
    assert!(bridge.quiet().await, "session 1 sent beyond its credit");
    bridge.grant(1, 1).await;
    assert_eq!(bridge.reply(1).await, RelayMessage::Pong { ts: 1 });

    bridge
        .data(
            1,
            &ClientMessage::Query {
                ref_id: Some("q".into()),
                routing_id: rid,
                since: None,
                after_blob: None,
                limit: None,
            },
        )
        .await;
    assert_eq!(
        bridge.next_skipping_credit().await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 1,
            code: code::LIMIT_EXCEEDED,
        }
    );
    eventually("session 1 freed", || async {
        bridge.link.served_sessions() == 1
    })
    .await;
    bridge.data(2, &ClientMessage::Ping { ts: 3 }).await;
    assert_eq!(bridge.reply(2).await, RelayMessage::Pong { ts: 3 });
}

/// The bounds default to 256 sessions and 1 MiB, and an open beyond the
/// session bound is answered with `BRIDGE_SESSION_CLOSE` `4012` and no
/// credit.
#[tokio::test]
async fn an_open_beyond_the_session_bound_is_closed_with_4012() {
    let defaults = base_config();
    assert_eq!(defaults.bridged_sessions, 256);
    assert_eq!(defaults.bridged_session_held_bytes, 1_048_576);

    let node = node_with(|c| c.bridged_sessions = 2).await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.open(&node, 2, TAG_B, CREDIT).await;
    bridge.send_open(3, TAG_A).await;
    assert_eq!(
        bridge.next().await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 3,
            code: code::LIMIT_EXCEEDED,
        }
    );
    assert_eq!(bridge.link.served_sessions(), 2);
    bridge.data(3, &ClientMessage::Ping { ts: 1 }).await;
    assert!(bridge.quiet().await);
}

/// A subscription on `sid` to `rid`, answered `OK`.
async fn subscribed(bridge: &mut Scripted, sid: u64, rid: [u8; 32]) {
    bridge
        .data(
            sid,
            &ClientMessage::Subscribe {
                ref_id: Some("s".into()),
                routing_id: rid,
                since: None,
            },
        )
        .await;
    assert_eq!(bridge.reply(sid).await, ok("s"));
}

/// After the bridge closes a session, the node holds nothing for it: the
/// table shrinks, its subscription ends, and a later frame for it gets no
/// answer.
#[tokio::test]
async fn a_bridge_close_frees_the_session() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    let rid = [0x61; 32];
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    subscribed(&mut bridge, 1, rid).await;
    assert_eq!(node.subscribers(rid).await, 1);
    bridge
        .send_to_node(RelayMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 1,
            code: 0,
        })
        .await;
    eventually("the session table empties", || async {
        bridge.link.served_sessions() == 0
    })
    .await;
    eventually("the subscription ends", || async {
        node.subscribers(rid).await == 0
    })
    .await;
    bridge.data(1, &ClientMessage::Ping { ts: 1 }).await;
    assert!(bridge.quiet().await);
}

/// A `BRIDGE_DATA` beyond the credit the node granted closes the session
/// with `4035`, handles nothing of the frame, and frees the session.
#[tokio::test]
async fn data_beyond_the_node_grant_closes_the_session_with_4035() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    let rid = [0x71; 32];
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    subscribed(&mut bridge, 1, rid).await;
    let over = usize::try_from(window(&node)).unwrap() + 1;
    let mut payload = publish("p", [0x72; 32], b"x", Some([1; 32]))
        .to_bytes()
        .unwrap();
    payload.resize(over, 0);
    bridge.raw(1, payload).await;
    assert_eq!(
        bridge.next_skipping_credit().await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 1,
            code: code::BRIDGE_FLOW_VIOLATION,
        }
    );
    eventually("the session table empties", || async {
        bridge.link.served_sessions() == 0
    })
    .await;
    eventually("the subscription ends", || async {
        node.subscribers(rid).await == 0
    })
    .await;
    bridge.data(1, &ClientMessage::Ping { ts: 1 }).await;
    assert!(bridge.quiet().await);
}

/// An empty `BRIDGE_DATA` costs no credit, so the node refuses it as a flow
/// violation: it closes the session with `4035` and frees it.
#[tokio::test]
async fn an_empty_frame_closes_the_session_with_4035() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.raw(1, Vec::new()).await;
    assert_eq!(
        bridge.next_skipping_credit().await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 1,
            code: code::BRIDGE_FLOW_VIOLATION,
        }
    );
    eventually("the session table empties", || async {
        bridge.link.served_sessions() == 0
    })
    .await;
}

/// A session entry as [`open_session`] makes it, with the opening grant
/// already given and no handling running, so nothing reads its frames.
fn stalled(link: &LinkState) -> Served {
    Served {
        inbound: FrameQueue::default(),
        window: link.window_u64(),
        grant: 0,
        held: VecDeque::new(),
        held_bytes: 0,
        credit: 0,
        outstanding: 0,
        arrived: Arc::new(Notify::new()),
        stop: CancellationToken::new(),
    }
}

/// The payload bytes of `sid`'s frames in `ready`.
fn ready_bytes(link: &LinkState, sid: u64) -> usize {
    link.table()
        .ready
        .iter()
        .filter(|(owner, _)| *owner == sid)
        .map(|(_, frame)| frame.len())
        .sum()
}

/// A session passes frames to the writer only within one opening grant,
/// whatever credit the bridge grants: with unlimited credit, granted again
/// before anything is written, ten 100,000-byte frames put two in `ready`
/// and hold the rest in the session, and each frame the writer finishes
/// lets exactly one more through.
#[tokio::test]
async fn a_session_passes_at_most_one_grant_to_the_writer_whatever_credit_it_has() {
    const FRAME: usize = 100_000;
    let node = node().await;
    let link = LinkState::new(node.server.shared_state());
    assert_eq!(link.window, 263_168);
    let mut entry = stalled(&link);
    entry.credit = u64::MAX;
    link.table().sessions.insert(1, entry);
    for n in 0..10u8 {
        assert!(matches!(
            link.admit(1, vec![n; FRAME], false),
            Admitted::Held
        ));
    }
    assert_eq!(ready_bytes(&link, 1), 2 * FRAME);
    assert_eq!(link.table().sessions[&1].held.len(), 8);
    link.credit(1, u32::MAX);
    assert_eq!(
        ready_bytes(&link, 1),
        2 * FRAME,
        "a re-grant passes nothing more"
    );

    let Some(Ok(next)) = link.next_frame() else {
        panic!("the writer's next frame")
    };
    assert_eq!(next.frees, Some((1, FRAME)));
    // The frame being written still counts against the session.
    assert_eq!(ready_bytes(&link, 1), FRAME);
    assert_eq!(link.table().sessions[&1].outstanding, 2 * FRAME);
    link.sent(next.frees);
    assert_eq!(ready_bytes(&link, 1), 2 * FRAME);
    assert_eq!(link.table().sessions[&1].held.len(), 7);
    assert_eq!(link.table().unsent, 2 * FRAME);
    assert!(link.table().peak_unsent <= link.window);
}

/// A frame larger than one opening grant, which no session can carry, is
/// counted with the frames that do not encode and closes its session with
/// `5000` instead of waiting in it forever.
#[tokio::test]
async fn a_frame_larger_than_one_grant_closes_its_session_with_5000() {
    let node = node().await;
    let link = LinkState::new(node.server.shared_state());
    let mut entry = stalled(&link);
    entry.credit = u64::MAX;
    link.table().sessions.insert(1, entry);
    assert!(matches!(
        link.admit(1, vec![0; link.window + 1], false),
        Admitted::Refused(FrameSinkError::Full)
    ));
    assert!(link.table().sessions.is_empty());
    assert_eq!(link.encode_failures.load(Ordering::Relaxed), 1);
    assert_eq!(
        link.table().closes.back().copied(),
        Some((1, code::INTERNAL_ERROR))
    );
}

/// With the session's handling stalled, its inbound queue holds at most the
/// credit the node granted, in bytes and in frames: one-byte frames fill it
/// to exactly the grant, and the next frame closes the session with `4035`
/// instead of growing the queue.
#[tokio::test]
async fn a_stalled_session_holds_at_most_its_grant_in_frames_and_bytes() {
    let node = node_with(|c| c.max_blob_size = 64).await;
    let link = LinkState::new(node.server.shared_state());
    let grant = link.window;
    let entry = stalled(&link);
    link.table().sessions.insert(1, entry);
    for _ in 0..grant {
        link.arrive(1, &[7]);
    }
    assert_eq!(link.inbound(1), Some((grant, grant)));
    link.arrive(1, &[7]);
    assert_eq!(link.inbound(1), None, "the session is gone, not grown");
    assert_eq!(
        link.table().closes.back().copied(),
        Some((1, code::BRIDGE_FLOW_VIOLATION))
    );
}

/// A frame the node cannot encode is never dropped unseen: the session
/// closes with `5000` and the link counts the failure.
#[tokio::test]
async fn a_frame_that_does_not_encode_closes_its_session_and_is_counted() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.open(&node, 2, TAG_B, CREDIT).await;
    assert_eq!(bridge.link.encode_failures(), 0);
    bridge
        .link
        .shared
        .unencodable(1, &"a frame that does not encode");
    assert_eq!(
        bridge.next_skipping_credit().await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: 1,
            code: code::INTERNAL_ERROR,
        }
    );
    assert_eq!(bridge.link.encode_failures(), 1);
    assert_eq!(bridge.link.served_sessions(), 1);
    bridge.data(2, &ClientMessage::Ping { ts: 1 }).await;
    assert_eq!(bridge.reply(2).await, RelayMessage::Pong { ts: 1 });
}

/// A bridge that grants every session unlimited credit and then stops
/// reading cannot make the node hold more credited bytes than one opening
/// grant per session, 67,371,008 bytes for the 256 sessions, and the write
/// timeout, a config value the test sets to 1 s, closes the connection and
/// frees every session. Each session is sent 16 deliveries of 32 KiB, more
/// than one opening grant, so its frames past the grant wait in its own
/// held queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bridge_that_stops_reading_holds_one_grant_per_session_until_the_write_timeout_closes_it()
{
    let defaults = base_config();
    assert_eq!(credited_bound(&defaults), 256 * 263_168);
    let node = node_with(|c| {
        c.bridged_write_timeout = Duration::from_secs(1);
        c.rate_limit_publishes_per_second = 10_000;
    })
    .await;
    let bound = credited_bound(&node.server.config);
    let sessions = node.server.config.bridged_sessions;
    assert_eq!(sessions, 256);
    let rid = [0x91; 32];
    let mut bridge = scripted(&node).await;
    for sid in 1..=u64::try_from(sessions).unwrap() {
        bridge.open(&node, sid, TAG_A, u32::MAX).await;
        subscribed(&mut bridge, sid, rid).await;
    }
    assert_eq!(bridge.link.served_sessions(), sessions);

    // From here the bridge reads nothing. Each publish delivers 32 KiB to
    // each of the 256 sessions, 8 MiB in all.
    let mut listener = Listener::connect(node.addr).await;
    for i in 0..16u8 {
        let mut blob = vec![9; 32 * 1024];
        blob[0] = i;
        listener
            .send(&publish(&format!("p{i}"), rid, &blob, Some([i; 32])))
            .await;
    }
    let Scripted { mut link, ws, .. } = bridge;
    tokio::time::timeout(WAIT, link.closed())
        .await
        .expect("the write timeout closes the connection");
    assert!(
        link.peak_held_bytes() <= bound,
        "the node held {} credited bytes, over the bound of {bound}",
        link.peak_held_bytes()
    );
    assert!(link.peak_held_bytes() > 0);
    assert_eq!(link.served_sessions(), 0);
    assert_eq!(link.held_bytes(), 0);
    drop(ws);
}

/// A fan-out burst does not close the connection of a bridge that keeps
/// reading: 128 sessions over 16 source tags each hold a full opening grant
/// of credit, one blob of the largest size goes to all of them, about
/// 33.6 MB at once, and every session receives it while the connection
/// stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fan_out_burst_reaches_every_credited_session_of_a_reading_bridge() {
    const SESSIONS: u64 = 128;
    let node = node().await;
    let rid = [0x93; 32];
    let ok_len = u32::try_from(ok("s").to_bytes().unwrap().len()).unwrap();
    let mut bridge = scripted(&node).await;
    for sid in 1..=SESSIONS {
        let tag = [u8::try_from(sid % 16).unwrap(); 16];
        bridge.open(&node, sid, tag, ok_len).await;
        subscribed(&mut bridge, sid, rid).await;
        bridge.grant(sid, window(&node)).await;
    }
    assert_eq!(
        bridge.link.served_sessions(),
        usize::try_from(SESSIONS).unwrap()
    );

    let blob = vec![0x5A; node.server.config.max_blob_size];
    let mut listener = Listener::connect(node.addr).await;
    listener
        .send(&publish("p", rid, &blob, Some([0x77; 32])))
        .await;
    assert!(matches!(listener.recv().await, RelayMessage::Ok { .. }));
    let mut reached = std::collections::BTreeSet::new();
    while reached.len() < usize::try_from(SESSIONS).unwrap() {
        match bridge.next().await {
            ClientMessage::BridgeSessionCredit { .. } => {}
            ClientMessage::BridgeData {
                session_id,
                payload,
                ..
            } => {
                assert!(matches!(
                    RelayMessage::from_bytes(&payload).unwrap(),
                    RelayMessage::Blob { blob: got, .. } if got == blob
                ));
                assert!(
                    reached.insert(session_id),
                    "session {session_id} received the blob twice"
                );
            }
            other => panic!("expected BRIDGE_DATA, got {other:?}"),
        }
    }
    assert!(bridge.link.peak_held_bytes() <= credited_bound(&node.server.config));
    assert_eq!(
        bridge.link.served_sessions(),
        usize::try_from(SESSIONS).unwrap()
    );
    bridge.grant(SESSIONS, window(&node)).await;
    bridge.data(SESSIONS, &ClientMessage::Ping { ts: 3 }).await;
    assert_eq!(bridge.reply(SESSIONS).await, RelayMessage::Pong { ts: 3 });
}

/// A write to the bridge connection that does not complete within the
/// write timeout, a config value the test sets to 500 ms, closes the
/// connection and frees every session. The bridge grants unlimited credit,
/// sends queries whose answers are 200 KiB blobs, and reads nothing; the
/// answers wait for room instead of closing anything, so the writer fills
/// the socket and its next write outlasts the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_that_outlasts_the_write_timeout_closes_the_connection() {
    let defaults = base_config();
    assert_eq!(defaults.bridged_write_timeout, Duration::from_secs(30));
    let node = node_with(|c| c.bridged_write_timeout = Duration::from_millis(500)).await;
    let rid = [0xA7; 32];
    node.storage
        .store(
            rid,
            [0xA8; 32],
            None,
            StoredLifetime::Ttl(3600),
            vec![3; 200 * 1024],
        )
        .await
        .unwrap();
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, u32::MAX).await;
    // 100 answers of 200 KiB, about 20 MiB, more than a socket holds; the
    // bridge reads none of them.
    for n in 0..100 {
        bridge
            .data(
                1,
                &ClientMessage::Query {
                    ref_id: Some(format!("q{n}")),
                    routing_id: rid,
                    since: None,
                    after_blob: None,
                    limit: None,
                },
            )
            .await;
    }
    let Scripted { mut link, ws, .. } = bridge;
    tokio::time::timeout(WAIT, link.closed())
        .await
        .expect("the node closes the connection once a write outlasts its timeout");
    assert!(link.peak_held_bytes() <= credited_bound(&defaults));
    assert_eq!(link.served_sessions(), 0);
    assert_eq!(link.held_bytes(), 0);
    drop(ws);
}

/// The bridge's first session ID on a connection may be `0`, since every
/// ID need only exceed the IDs used before it; the node serves it, and a
/// later open of `0` changes nothing.
#[tokio::test]
async fn the_first_session_may_have_id_0() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 0, TAG_A, CREDIT).await;
    bridge.data(0, &ClientMessage::Ping { ts: 7 }).await;
    assert_eq!(bridge.reply(0).await, RelayMessage::Pong { ts: 7 });
    bridge.send_open(0, TAG_B).await;
    assert!(bridge.quiet().await);
    assert_eq!(bridge.link.served_sessions(), 1);
}

/// Peers that grant no credit fill only their own sessions: 40 sessions
/// over 5 source tags, each holding about 1 MiB of deliveries it has no
/// credit for, 40 MiB in all, close nothing, and one honest session
/// exchanges frames through the whole test and stays open. Only credited
/// bytes count against the connection, so the honest session's opening
/// grant bounds them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_that_grant_no_credit_stall_only_their_own_sessions() {
    const STALLED: u64 = 40;
    const HONEST: u64 = STALLED + 1;
    let node = node_with(|c| c.rate_limit_publishes_per_second = 10_000).await;
    let honest_bound = usize::try_from(window(&node)).unwrap();
    let rid = [0xE1; 32];
    let ok_len = u32::try_from(ok("s").to_bytes().unwrap().len()).unwrap();
    let mut bridge = scripted(&node).await;
    for sid in 1..=STALLED {
        let tag = [u8::try_from(sid % 5).unwrap(); 16];
        // Credit for the subscribe's OK only; nothing after it.
        bridge.open(&node, sid, tag, ok_len).await;
        subscribed(&mut bridge, sid, rid).await;
    }
    bridge.open(&node, HONEST, TAG_A, u32::MAX).await;
    subscribed(&mut bridge, HONEST, rid).await;
    bridge.data(HONEST, &ClientMessage::Ping { ts: 0 }).await;
    assert_eq!(bridge.reply(HONEST).await, RelayMessage::Pong { ts: 0 });

    // Five blobs of 200 KiB: each stalled session holds about 1,024,750
    // bytes, under its 1 MiB bound.
    let mut listener = Listener::connect(node.addr).await;
    for i in 0..5u8 {
        let mut blob = vec![5; 200 * 1024];
        blob[0] = i;
        listener
            .send(&publish(&format!("p{i}"), rid, &blob, Some([i; 32])))
            .await;
        assert!(matches!(listener.recv().await, RelayMessage::Ok { .. }));
        assert!(matches!(
            bridge.reply(HONEST).await,
            RelayMessage::Blob { blob: got, .. } if got == blob
        ));
        bridge
            .data(
                HONEST,
                &ClientMessage::Ping {
                    ts: u64::from(i) + 1,
                },
            )
            .await;
        assert_eq!(
            bridge.reply(HONEST).await,
            RelayMessage::Pong {
                ts: u64::from(i) + 1
            }
        );
    }
    let waiting: usize = bridge
        .link
        .shared
        .table()
        .sessions
        .values()
        .map(|session| session.held_bytes)
        .sum();
    assert!(
        waiting > 40 * 1_000_000,
        "the stalled sessions hold {waiting} bytes, not about 1 MiB each"
    );
    assert!(bridge.link.peak_held_bytes() <= honest_bound);
    assert_eq!(
        bridge.link.served_sessions(),
        usize::try_from(HONEST).unwrap()
    );
    bridge.data(HONEST, &ClientMessage::Ping { ts: 99 }).await;
    assert_eq!(bridge.reply(HONEST).await, RelayMessage::Pong { ts: 99 });
}

/// When the bridge connection closes, the node frees every session on it
/// and ends their subscriptions.
#[tokio::test]
async fn a_lost_bridge_connection_frees_every_session() {
    let node = node().await;
    let mut bridge = scripted(&node).await;
    let (ra, rb) = ([0x81; 32], [0x82; 32]);
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    bridge.open(&node, 2, TAG_B, CREDIT).await;
    subscribed(&mut bridge, 1, ra).await;
    subscribed(&mut bridge, 2, rb).await;
    let Scripted { mut link, ws, .. } = bridge;
    drop(ws);
    tokio::time::timeout(WAIT, link.closed()).await.unwrap();
    assert_eq!(link.served_sessions(), 0);
    eventually("both subscriptions end", || async {
        node.subscribers(ra).await == 0 && node.subscribers(rb).await == 0
    })
    .await;
}

/// The node sends session frames only on the bridge connection that carries
/// its registration, never on a listener connection.
#[tokio::test]
async fn session_frames_go_only_on_the_registered_connection() {
    let node = node().await;
    let mut listener = Listener::connect(node.addr).await;
    let mut bridge = scripted(&node).await;
    bridge.open(&node, 1, TAG_A, CREDIT).await;
    for ts in 0..5 {
        bridge.data(1, &ClientMessage::Ping { ts }).await;
        assert_eq!(bridge.reply(1).await, RelayMessage::Pong { ts });
    }
    assert!(
        listener
            .recv_within(Duration::from_millis(200))
            .await
            .is_none()
    );
}

/// The node reports the bridge's refusal of its registration, and an
/// unreachable bridge, as typed errors.
#[tokio::test]
async fn a_refused_or_unreachable_bridge_is_a_typed_error() {
    let node = node().await;
    let disabled = node_with(|c| c.bridge = BridgeRole::Disabled).await;
    let refused = node
        .server
        .serve_bridge(link_config(format!("ws://{}/scp/v1", disabled.addr), 1))
        .await
        .unwrap_err();
    assert_eq!(
        refused,
        BridgeLinkError::Refused {
            code: code::BRIDGE_NOT_SUPPORTED
        }
    );
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/scp/v1", closed.local_addr().unwrap());
    drop(closed);
    assert!(matches!(
        node.server
            .serve_bridge(link_config(url, 1))
            .await
            .unwrap_err(),
        BridgeLinkError::Connect(_)
    ));
}

// ---------------------------------------------------------------------------
// Criteria 2, 3 and 7: end to end through a real bridge
// ---------------------------------------------------------------------------

/// A bridge node whose broker role is enabled.
async fn bridge_node(adjust: impl FnOnce(&mut RelayConfig)) -> SocketAddr {
    node_with(|c| {
        c.bridge = BridgeRole::Enabled;
        adjust(c);
    })
    .await
    .addr
}

/// `node` registered with the bridge at `bridge`.
async fn registered(node: &Node, bridge: SocketAddr, key: u8) -> (BridgeLink, [u8; 32]) {
    let config = link_config(format!("ws://{bridge}/scp/v1"), key);
    let target = config.registration.routing_id;
    (node.server.serve_bridge(config).await.unwrap(), target)
}

async fn peer_session(bridge: SocketAddr, target: [u8; 32]) -> BridgeSession {
    let client = NativeRelayClient::connect(&format!("ws://{bridge}/scp/v1"))
        .await
        .unwrap();
    client.open_bridge_session(target).await.unwrap()
}

async fn ask(session: &mut BridgeSession, msg: &ClientMessage) -> RelayMessage {
    session.send(msg).await.unwrap();
    tokio::time::timeout(WAIT, session.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn next_frame(session: &mut BridgeSession) -> RelayMessage {
    tokio::time::timeout(WAIT, session.recv())
        .await
        .unwrap()
        .unwrap()
}

/// Every ADR-004 operation works over a session as it does on a listener
/// connection, and each answer echoes the `ref` the peer set.
#[tokio::test]
async fn operations_work_unchanged_over_a_session() {
    let bridge = bridge_node(|_| {}).await;
    let node = node().await;
    let (_link, target) = registered(&node, bridge, 11).await;
    let mut session = peer_session(bridge, target).await;

    // PUBLISH: OK with blob_id, and the blob is stored.
    let rid = [0x91; 32];
    let token = [0x92; 32];
    let RelayMessage::Ok {
        ref_id,
        blob_id: Some(published),
    } = ask(&mut session, &publish("p1", rid, b"first", Some(token))).await
    else {
        panic!("OK with blob_id")
    };
    assert_eq!(ref_id.as_deref(), Some("p1"));
    assert_eq!(
        node.storage.get(&published).await.unwrap().unwrap().blob,
        b"first"
    );

    // QUERY at a routing ID holding three blobs.
    for (i, blob) in [b"q-1", b"q-2", b"q-3"].iter().enumerate() {
        let reply = ask(
            &mut session,
            &publish(&format!("q{i}"), [0x93; 32], *blob, Some(token)),
        )
        .await;
        assert!(
            matches!(
                reply,
                RelayMessage::Ok {
                    blob_id: Some(_),
                    ..
                }
            ),
            "{reply:?}"
        );
    }
    session
        .send(&ClientMessage::Query {
            ref_id: Some("query".into()),
            routing_id: [0x93; 32],
            since: None,
            after_blob: None,
            limit: None,
        })
        .await
        .unwrap();
    let mut blobs = Vec::new();
    for _ in 0..3 {
        let RelayMessage::Blob { blob, .. } = next_frame(&mut session).await else {
            panic!("BLOB")
        };
        blobs.push(blob);
    }
    blobs.sort();
    assert_eq!(
        blobs,
        vec![b"q-1".to_vec(), b"q-2".to_vec(), b"q-3".to_vec()]
    );
    assert_eq!(
        next_frame(&mut session).await,
        RelayMessage::Event {
            ref_id: Some("query".into()),
            event: NodeEvent::QueryComplete { count: 3 },
        }
    );

    // A refused operation gets its ERR.
    let refused = ask(&mut session, &publish("bad", rid, b"no-claim", None)).await;
    assert_eq!(err_code(&refused, "bad"), code::MISSING_FIELD);
    assert_eq!(
        ask(&mut session, &ClientMessage::Ping { ts: 1 }).await,
        RelayMessage::Pong { ts: 1 }
    );
    session.close().await.unwrap();
}

/// `SUBSCRIBE` with backfill, a live delivery, `ACK`, `DELETE` and
/// `UNSUBSCRIBE` work over a session as on a listener connection, and each
/// answer echoes the `ref` the peer set.
#[tokio::test]
async fn subscriptions_and_deletes_work_unchanged_over_a_session() {
    let bridge = bridge_node(|_| {}).await;
    let node = node().await;
    let (_link, target) = registered(&node, bridge, 15).await;
    let mut session = peer_session(bridge, target).await;
    let rid = [0x94; 32];
    let token = [0x95; 32];
    let RelayMessage::Ok {
        blob_id: Some(published),
        ..
    } = ask(&mut session, &publish("p1", rid, b"first", Some(token))).await
    else {
        panic!("OK with blob_id")
    };

    // SUBSCRIBE with backfill, then a live delivery from a listener client.
    session
        .send(&ClientMessage::Subscribe {
            ref_id: Some("sub".into()),
            routing_id: rid,
            since: Some(0),
        })
        .await
        .unwrap();
    assert_eq!(next_frame(&mut session).await, ok("sub"));
    let RelayMessage::Blob { blob_id, .. } = next_frame(&mut session).await else {
        panic!("backfill BLOB")
    };
    assert_eq!(blob_id, published);
    assert!(matches!(
        next_frame(&mut session).await,
        RelayMessage::Event {
            event: NodeEvent::BackfillComplete { routing_id },
            ..
        } if routing_id == rid
    ));
    let mut listener = Listener::connect(node.addr).await;
    listener
        .send(&publish("live", rid, b"live", Some(token)))
        .await;
    assert!(matches!(listener.recv().await, RelayMessage::Ok { .. }));
    let RelayMessage::Blob {
        blob_id: live,
        blob,
        ..
    } = next_frame(&mut session).await
    else {
        panic!("live BLOB")
    };
    assert_eq!(blob, b"live");

    // ACK gets no answer on a listener connection, nor on a session.
    session
        .send(&ClientMessage::Ack { blob_id: live })
        .await
        .unwrap();
    assert_eq!(
        ask(&mut session, &ClientMessage::Ping { ts: 77 }).await,
        RelayMessage::Pong { ts: 77 }
    );

    // DELETE and UNSUBSCRIBE.
    let delete = ClientMessage::Delete {
        ref_id: Some("del".into()),
        proof: DeleteProof::Token {
            blob_id: published,
            delete_token: token,
        },
    };
    listener
        .send(&ClientMessage::Delete {
            ref_id: Some("del".into()),
            proof: DeleteProof::Token {
                blob_id: [0x99; 32],
                delete_token: token,
            },
        })
        .await;
    let listener_refusal = listener.recv().await;
    let on_session = ask(&mut session, &delete).await;
    assert_eq!(on_session, ok("del"));
    assert!(node.storage.get(&published).await.unwrap().is_none());
    let unknown = ClientMessage::Delete {
        ref_id: Some("del".into()),
        proof: DeleteProof::Token {
            blob_id: [0x99; 32],
            delete_token: token,
        },
    };
    assert_eq!(ask(&mut session, &unknown).await, listener_refusal);
    assert_eq!(
        ask(
            &mut session,
            &ClientMessage::Unsubscribe {
                ref_id: Some("unsub".into()),
                routing_id: rid,
            }
        )
        .await,
        ok("unsub")
    );

    session.close().await.unwrap();
}

/// Two peers' sessions each receive only their own subscription's
/// deliveries, and closing one leaves the other's intact.
#[tokio::test]
async fn sessions_of_two_peers_are_multiplexed_on_one_connection() {
    let bridge = bridge_node(|_| {}).await;
    let node = node().await;
    let (link, target) = registered(&node, bridge, 12).await;
    let mut a = peer_session(bridge, target).await;
    let mut b = peer_session(bridge, target).await;
    let (ra, rb) = ([0xA1; 32], [0xB1; 32]);
    let subscribe = |rid| ClientMessage::Subscribe {
        ref_id: Some("s".into()),
        routing_id: rid,
        since: None,
    };
    assert_eq!(ask(&mut a, &subscribe(ra)).await, ok("s"));
    assert_eq!(ask(&mut b, &subscribe(rb)).await, ok("s"));
    assert_eq!(link.served_sessions(), 2);

    let mut listener = Listener::connect(node.addr).await;
    let token = Some([0x0C; 32]);
    listener.send(&publish("1", rb, b"for-b", token)).await;
    listener.recv().await;
    listener.send(&publish("2", ra, b"for-a", token)).await;
    listener.recv().await;
    assert!(
        matches!(next_frame(&mut a).await, RelayMessage::Blob { blob, .. } if blob == b"for-a")
    );
    assert!(
        matches!(next_frame(&mut b).await, RelayMessage::Blob { blob, .. } if blob == b"for-b")
    );

    a.close().await.unwrap();
    eventually("a's session freed", || async {
        link.served_sessions() == 1
    })
    .await;
    eventually("a's subscription ends", || async {
        node.subscribers(ra).await == 0
    })
    .await;
    assert_eq!(node.subscribers(rb).await, 1);
    listener.send(&publish("3", rb, b"again-b", token)).await;
    listener.recv().await;
    assert!(
        matches!(next_frame(&mut b).await, RelayMessage::Blob { blob, .. } if blob == b"again-b")
    );
    assert!(
        listener
            .recv_within(Duration::from_millis(200))
            .await
            .is_none()
    );
}

const PAGED_BLOBS: usize = 2_500;

/// Stores [`PAGED_BLOBS`] distinct blobs at `rid` in `node`'s storage.
async fn seed(node: &Node, rid: [u8; 32]) -> std::collections::HashMap<[u8; 32], Vec<u8>> {
    let mut stored = std::collections::HashMap::new();
    for i in 0..PAGED_BLOBS {
        let blob = format!("paged-blob-{i:05}-{}", "z".repeat(300)).into_bytes();
        let blob_id = *crate::traits::BlobId::from_sha256(&blob).as_bytes();
        node.storage
            .store(rid, blob_id, None, StoredLifetime::Ttl(3600), blob.clone())
            .await
            .unwrap();
        stored.insert(blob_id, blob);
    }
    stored
}

/// Reads every blob at `rid` on `session` with three `QUERY` pages of
/// `limit` 1,000, and checks the counts and every blob's bytes.
async fn paged_read(
    session: &mut BridgeSession,
    rid: [u8; 32],
    stored: &std::collections::HashMap<[u8; 32], Vec<u8>>,
) {
    let mut cursor: Option<(u64, [u8; 32])> = None;
    let mut read = std::collections::HashMap::new();
    for (page, want) in [1_000u32, 1_000, 500].into_iter().enumerate() {
        session
            .send(&ClientMessage::Query {
                ref_id: Some(format!("page-{page}")),
                routing_id: rid,
                since: cursor.map(|(since, _)| since),
                after_blob: cursor.map(|(_, after)| after),
                limit: Some(1_000),
            })
            .await
            .unwrap();
        loop {
            match session.recv().await.unwrap() {
                RelayMessage::Blob {
                    blob_id,
                    stored_at,
                    blob,
                    ..
                } => {
                    cursor = Some((stored_at, blob_id));
                    assert!(read.insert(blob_id, blob).is_none(), "a blob read twice");
                }
                RelayMessage::Event {
                    ref_id,
                    event: NodeEvent::QueryComplete { count },
                } => {
                    assert_eq!(ref_id, Some(format!("page-{page}")));
                    assert_eq!(count, want);
                    break;
                }
                other => panic!("expected BLOB or query_complete, got {other:?}"),
            }
        }
    }
    assert_eq!(&read, stored);
}

/// 2,500 blobs cross one session in three pages.
#[tokio::test]
async fn a_paged_read_of_2500_blobs_crosses_one_session() {
    let bridge = bridge_node(|_| {}).await;
    let node = node().await;
    let rid = [0xC1; 32];
    let stored = seed(&node, rid).await;
    let (link, target) = registered(&node, bridge, 13).await;
    let mut session = peer_session(bridge, target).await;
    paged_read(&mut session, rid, &stored).await;
    assert_eq!(link.served_sessions(), 1);
    session.close().await.unwrap();
}

/// With the bridge's rate caps lowered, the same read waits on the bridge's
/// token buckets, completes once the paused clock has advanced, and the
/// session is never closed.
#[tokio::test]
async fn a_paged_read_completes_under_a_lowered_bridge_rate_cap() {
    const RATE: u32 = 50_000;
    let bridge = bridge_node(|c| {
        c.bridge_session_bytes_per_second = RATE;
        c.bridge_source_prefix_bytes_per_second = RATE;
    })
    .await;
    let node = node().await;
    let rid = [0xD1; 32];
    let stored = seed(&node, rid).await;
    let (link, target) = registered(&node, bridge, 14).await;
    let mut session = peer_session(bridge, target).await;

    tokio::time::pause();
    let started = tokio::time::Instant::now();
    paged_read(&mut session, rid, &stored).await;
    let elapsed = started.elapsed();
    // The blobs alone exceed one bucket's capacity by far more than three
    // seconds of refill at `RATE`.
    let bytes: usize = stored.values().map(Vec::len).sum();
    let bucket = node.server.config.max_blob_size + PAYLOAD_OVERHEAD;
    let floor = bytes.saturating_sub(bucket) / usize::try_from(RATE).unwrap();
    assert!(floor >= 1, "the read must outrun one bucket");
    assert!(
        elapsed >= Duration::from_secs(u64::try_from(floor).unwrap()),
        "read in {elapsed:?}, below the {floor} s the rate cap allows"
    );
    assert_eq!(link.served_sessions(), 1);
    assert_eq!(
        ask(&mut session, &ClientMessage::Ping { ts: 5 }).await,
        RelayMessage::Pong { ts: 5 }
    );
}
