//! The peer's session call against a scripted bridge (SCP-340 criterion 6):
//! the test plays the bridge node on a WebSocket it accepts, so each frame
//! the bridge sends and each frame the peer writes is checked exactly.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use futures::{SinkExt, StreamExt};
use tokio::net::TcpListener;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

use super::*;

type Bridge = WebSocketStream<tokio::net::TcpStream>;

const TARGET: [u8; 32] = [0x7A; 32];

/// A native client connected to a WebSocket this test accepts as the bridge.
async fn connected() -> (NativeRelayClient, Bridge) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}/scp/v1", listener.local_addr().unwrap());
    let accept = async {
        let (tcp, _) = listener.accept().await.unwrap();
        tokio_tungstenite::accept_async(tcp).await.unwrap()
    };
    let (client, bridge) = tokio::join!(NativeRelayClient::connect(&url), accept);
    (client.unwrap(), bridge)
}

/// The peer's next frame other than a keepalive `PING`, or `None` when none
/// arrives in 200 ms.
async fn peer_frame_within(bridge: &mut Bridge, wait: Duration) -> Option<ClientMessage> {
    loop {
        let frame = tokio::time::timeout(wait, bridge.next())
            .await
            .ok()??
            .ok()?;
        if let Message::Binary(data) = frame {
            let msg = ClientMessage::from_bytes(&data).unwrap();
            if !matches!(msg, ClientMessage::Ping { .. }) {
                return Some(msg);
            }
        }
    }
}

async fn peer_frame(bridge: &mut Bridge) -> ClientMessage {
    peer_frame_within(bridge, Duration::from_secs(5))
        .await
        .expect("a frame from the peer")
}

async fn to_peer(bridge: &mut Bridge, msg: RelayMessage) {
    bridge
        .send(Message::Binary(msg.to_bytes().unwrap()))
        .await
        .unwrap();
}

/// Reads the peer's `BRIDGE_SESSION_OPEN` for [`TARGET`] and returns its
/// session ID and `ref`.
async fn open_frame(bridge: &mut Bridge) -> (u64, Option<String>) {
    match peer_frame(bridge).await {
        ClientMessage::BridgeSessionOpen {
            ref_id,
            session_id,
            target_routing_id,
        } => {
            assert_eq!(target_routing_id, TARGET);
            (session_id, ref_id)
        }
        other => panic!("expected BRIDGE_SESSION_OPEN, got {other:?}"),
    }
}

/// Plays the bridge through one successful open: answers `OK` and checks
/// the peer's opening grant, which arrives before any other frame of the
/// session. Returns the session ID.
async fn accept_open(bridge: &mut Bridge) -> u64 {
    let (sid, ref_id) = open_frame(bridge).await;
    to_peer(
        bridge,
        RelayMessage::Ok {
            ref_id,
            blob_id: None,
        },
    )
    .await;
    match peer_frame(bridge).await {
        ClientMessage::BridgeSessionCredit {
            session_id, bytes, ..
        } => {
            assert_eq!(session_id, sid);
            assert!(
                usize::try_from(bytes).unwrap() >= MAX_BLOB_SIZE + 1024,
                "opening grant of {bytes} bytes"
            );
        }
        other => panic!("expected the opening grant, got {other:?}"),
    }
    sid
}

/// Opens a session, playing the bridge's side.
async fn opened(client: &NativeRelayClient, bridge: &mut Bridge) -> BridgeSession {
    let peer = client.clone();
    let open = tokio::spawn(async move { peer.open_bridge_session(TARGET).await });
    accept_open(bridge).await;
    open.await.unwrap().unwrap()
}

fn data(session_id: u64, msg: &RelayMessage) -> RelayMessage {
    RelayMessage::BridgeData {
        ref_id: None,
        session_id,
        payload: msg.to_bytes().unwrap(),
    }
}

fn open_sessions(client: &NativeRelayClient) -> usize {
    client.peer_sessions().lock().open.len()
}

/// Each `ERR` the bridge answers an open with comes back as its own error,
/// and the refused session leaves nothing behind.
#[tokio::test]
async fn open_refusals_return_distinct_typed_errors() {
    let (client, mut bridge) = connected().await;
    for (refused, want) in [
        (
            code::BRIDGE_NOT_SUPPORTED,
            BridgeSessionError::BridgingNotSupported,
        ),
        (
            code::BRIDGE_LIMIT_EXCEEDED,
            BridgeSessionError::SessionLimitExceeded,
        ),
        (
            code::BRIDGE_TARGET_NOT_FOUND,
            BridgeSessionError::TargetNotFound,
        ),
        (code::INVALID_FIELD, BridgeSessionError::InvalidSessionId),
        (
            code::INVALID_MESSAGE,
            BridgeSessionError::OpenRefused {
                code: code::INVALID_MESSAGE,
            },
        ),
    ] {
        let peer = client.clone();
        let open = tokio::spawn(async move { peer.open_bridge_session(TARGET).await });
        let (_, ref_id) = open_frame(&mut bridge).await;
        to_peer(
            &mut bridge,
            RelayMessage::Err {
                ref_id,
                code: refused,
                msg: String::new(),
            },
        )
        .await;
        assert_eq!(open.await.unwrap().unwrap_err(), want);
        assert_eq!(open_sessions(&client), 0);
        assert!(
            peer_frame_within(&mut bridge, Duration::from_millis(200))
                .await
                .is_none(),
            "a refused open grants no credit"
        );
    }
}

/// The session carries frames both ways in order, sends only within the
/// credit the bridge granted, and grants the bridge back what it consumed.
#[tokio::test]
async fn frames_cross_in_order_within_the_granted_credit() {
    let (client, mut bridge) = connected().await;
    let mut session = opened(&client, &mut bridge).await;
    let sid = session.session_id();

    let ping = ClientMessage::Ping { ts: 7 };
    let ping_len = u32::try_from(ping.to_bytes().unwrap().len()).unwrap();
    {
        let send = session.send(&ping);
        tokio::pin!(send);
        // No credit yet: the send waits and the bridge sees nothing.
        tokio::select! {
            _ = &mut send => panic!("a send completed without credit"),
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        assert!(
            peer_frame_within(&mut bridge, Duration::from_millis(50))
                .await
                .is_none()
        );
        to_peer(
            &mut bridge,
            RelayMessage::BridgeSessionCredit {
                ref_id: None,
                session_id: sid,
                bytes: ping_len - 1,
            },
        )
        .await;
        tokio::select! {
            _ = &mut send => panic!("a send completed beyond its credit"),
            () = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
        to_peer(
            &mut bridge,
            RelayMessage::BridgeSessionCredit {
                ref_id: None,
                session_id: sid,
                bytes: 1,
            },
        )
        .await;
        send.await.unwrap();
    }
    assert_eq!(
        peer_frame(&mut bridge).await,
        ClientMessage::BridgeData {
            ref_id: None,
            session_id: sid,
            payload: ping.to_bytes().unwrap(),
        }
    );

    for ts in 1..=3 {
        to_peer(&mut bridge, data(sid, &RelayMessage::Pong { ts })).await;
    }
    let mut granted = 0u64;
    for ts in 1..=3 {
        assert_eq!(session.recv().await.unwrap(), RelayMessage::Pong { ts });
    }
    let consumed: u64 = (1..=3)
        .map(|ts| u64::try_from(RelayMessage::Pong { ts }.to_bytes().unwrap().len()).unwrap())
        .sum();
    while granted < consumed {
        match peer_frame(&mut bridge).await {
            ClientMessage::BridgeSessionCredit {
                session_id, bytes, ..
            } if session_id == sid => granted += u64::from(bytes),
            other => panic!("expected a grant back, got {other:?}"),
        }
    }
    assert_eq!(granted, consumed);
}

/// A close from the bridge carries its code to `recv` and `send`, frees the
/// session, and every later frame for that ID is discarded.
#[tokio::test]
async fn a_bridge_close_surfaces_its_code_and_later_frames_are_discarded() {
    let (client, mut bridge) = connected().await;
    let mut session = opened(&client, &mut bridge).await;
    let sid = session.session_id();
    to_peer(
        &mut bridge,
        RelayMessage::BridgeSessionClose {
            ref_id: None,
            session_id: sid,
            code: code::LIMIT_EXCEEDED,
        },
    )
    .await;
    let closed = BridgeSessionError::Closed {
        code: code::LIMIT_EXCEEDED,
    };
    assert_eq!(session.recv().await.unwrap_err(), closed);
    assert_eq!(open_sessions(&client), 0);
    to_peer(&mut bridge, data(sid, &RelayMessage::Pong { ts: 1 })).await;
    assert_eq!(session.recv().await.unwrap_err(), closed);
    assert_eq!(
        session
            .send(&ClientMessage::Ping { ts: 1 })
            .await
            .unwrap_err(),
        closed
    );
    drop(session);
    assert!(
        peer_frame_within(&mut bridge, Duration::from_millis(200))
            .await
            .is_none(),
        "a closed session sends no close of its own and no credit"
    );
}

/// Frames naming a session ID this client never opened never reach a
/// handle, and the peer answers none of them.
#[tokio::test]
async fn frames_of_a_session_the_peer_did_not_open_are_never_surfaced() {
    let (client, mut bridge) = connected().await;
    let mut session = opened(&client, &mut bridge).await;
    let sid = session.session_id();
    let foreign = sid + 6;
    to_peer(&mut bridge, data(foreign, &RelayMessage::Pong { ts: 66 })).await;
    to_peer(
        &mut bridge,
        RelayMessage::BridgeSessionCredit {
            ref_id: None,
            session_id: foreign,
            bytes: 1_000,
        },
    )
    .await;
    to_peer(
        &mut bridge,
        RelayMessage::BridgeSessionClose {
            ref_id: None,
            session_id: foreign,
            code: 0,
        },
    )
    .await;
    to_peer(&mut bridge, data(sid, &RelayMessage::Pong { ts: 9 })).await;
    assert_eq!(session.recv().await.unwrap(), RelayMessage::Pong { ts: 9 });
    match peer_frame(&mut bridge).await {
        ClientMessage::BridgeSessionCredit { session_id, .. } => assert_eq!(session_id, sid),
        other => panic!("the peer answered a foreign frame: {other:?}"),
    }
    assert!(
        peer_frame_within(&mut bridge, Duration::from_millis(200))
            .await
            .is_none()
    );
}

/// A `BRIDGE_DATA` beyond the credit the peer granted closes the session
/// with `4035`; the frame before it is still delivered, the excess one is not.
#[tokio::test]
async fn data_beyond_the_granted_credit_closes_the_session_with_4035() {
    let (client, mut bridge) = connected().await;
    let mut session = opened(&client, &mut bridge).await;
    let sid = session.session_id();
    let first = RelayMessage::Pong { ts: 1 };
    let first_len = first.to_bytes().unwrap().len();
    to_peer(&mut bridge, data(sid, &first)).await;
    to_peer(
        &mut bridge,
        RelayMessage::BridgeData {
            ref_id: None,
            session_id: sid,
            payload: vec![0; SESSION_WINDOW - first_len + 1],
        },
    )
    .await;
    assert_eq!(
        peer_frame(&mut bridge).await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: sid,
            code: code::BRIDGE_FLOW_VIOLATION,
        }
    );
    assert_eq!(session.recv().await.unwrap(), first);
    assert_eq!(
        session.recv().await.unwrap_err(),
        BridgeSessionError::Closed {
            code: code::BRIDGE_FLOW_VIOLATION
        }
    );
    assert_eq!(open_sessions(&client), 0);
    assert!(
        peer_frame_within(&mut bridge, Duration::from_millis(200))
            .await
            .is_none(),
        "no credit follows the close"
    );
}

/// Closing a handle and dropping one each send `BRIDGE_SESSION_CLOSE` `0`,
/// and each new session takes an ID above every earlier one.
#[tokio::test]
async fn close_and_drop_send_close_0() {
    let (client, mut bridge) = connected().await;
    let first = opened(&client, &mut bridge).await;
    let second = opened(&client, &mut bridge).await;
    let (a, b) = (first.session_id(), second.session_id());
    assert!(b > a);
    first.close().await.unwrap();
    assert_eq!(
        peer_frame(&mut bridge).await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: a,
            code: 0,
        }
    );
    drop(second);
    assert_eq!(
        peer_frame(&mut bridge).await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: b,
            code: 0,
        }
    );
    assert_eq!(open_sessions(&client), 0);
    let third = opened(&client, &mut bridge).await;
    assert!(third.session_id() > b);
}

/// A dropped connection ends every session on it as `ConnectionLost`,
/// distinct from a close.
#[tokio::test]
async fn a_dropped_connection_ends_every_session_as_connection_lost() {
    let (client, mut bridge) = connected().await;
    let mut first = opened(&client, &mut bridge).await;
    let second = opened(&client, &mut bridge).await;
    drop(bridge);
    assert_eq!(
        first.recv().await.unwrap_err(),
        BridgeSessionError::ConnectionLost
    );
    assert_eq!(
        second
            .send(&ClientMessage::Ping { ts: 1 })
            .await
            .unwrap_err(),
        BridgeSessionError::ConnectionLost
    );
    assert_eq!(open_sessions(&client), 0);
}

/// A frame larger than one session payload is refused before any byte is
/// sent.
#[tokio::test]
async fn an_oversized_frame_is_refused_before_it_is_sent() {
    let (client, mut bridge) = connected().await;
    let session = opened(&client, &mut bridge).await;
    let frame = ClientMessage::Publish {
        ref_id: None,
        routing_id: [1; 32],
        recipient_hint: None,
        lifetime: scp_relay_client::BlobLifetime::Ttl(scp_relay_client::PublishTtl::of::<3600>()),
        blob: vec![0; SESSION_WINDOW],
        delete_token_hash: Some([2; 32]),
        write_key: None,
    };
    assert!(matches!(
        session.send(&frame).await.unwrap_err(),
        BridgeSessionError::FrameTooLarge { max, .. } if max == SESSION_WINDOW
    ));
    assert!(
        peer_frame_within(&mut bridge, Duration::from_millis(200))
            .await
            .is_none()
    );
}

/// An empty `BRIDGE_DATA` costs no credit, so the peer refuses it as a flow
/// violation: it closes the session with `4035` and surfaces no frame.
#[tokio::test]
async fn an_empty_frame_closes_the_session_with_4035() {
    let (client, mut bridge) = connected().await;
    let mut session = opened(&client, &mut bridge).await;
    let sid = session.session_id();
    to_peer(
        &mut bridge,
        RelayMessage::BridgeData {
            ref_id: None,
            session_id: sid,
            payload: Vec::new(),
        },
    )
    .await;
    assert_eq!(
        peer_frame(&mut bridge).await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: sid,
            code: code::BRIDGE_FLOW_VIOLATION,
        }
    );
    assert_eq!(
        session.recv().await.unwrap_err(),
        BridgeSessionError::Closed {
            code: code::BRIDGE_FLOW_VIOLATION
        }
    );
    assert_eq!(open_sessions(&client), 0);
}

/// With the reader stalled, the inbox of one session holds at most the
/// credit the peer granted, in bytes and in frames: a bridge that sends one
/// byte per frame fills it to exactly the window, and the next frame closes
/// the session with `4035` instead of growing the inbox.
#[test]
fn a_stalled_session_holds_at_most_its_window_in_frames_and_bytes() {
    let sessions = PeerSessions::default();
    let (sid, _inbox, _credit) = sessions.reserve();
    let window = u32::try_from(SESSION_WINDOW).unwrap();
    assert!(sessions.widen(sid, window));
    let byte = |session_id| RelayMessage::BridgeData {
        ref_id: None,
        session_id,
        payload: vec![7],
    };
    for _ in 0..SESSION_WINDOW {
        assert_eq!(sessions.route(byte(sid)), None);
    }
    assert_eq!(sessions.held(sid), Some((SESSION_WINDOW, SESSION_WINDOW)));
    assert_eq!(
        sessions.route(byte(sid)),
        Some(ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: sid,
            code: code::BRIDGE_FLOW_VIOLATION,
        })
    );
    assert_eq!(sessions.held(sid), None, "the session is gone, not grown");
}

/// A handle dropped on a thread with no Tokio runtime still makes the
/// connection send `BRIDGE_SESSION_CLOSE` `0`: the drop hands the close to
/// the connection's reader instead of spawning on the dropping thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_drop_outside_a_runtime_still_sends_close_0() {
    let (client, mut bridge) = connected().await;
    let session = opened(&client, &mut bridge).await;
    let sid = session.session_id();
    std::thread::spawn(move || {
        assert!(tokio::runtime::Handle::try_current().is_err());
        drop(session);
    })
    .join()
    .unwrap();
    assert_eq!(
        peer_frame(&mut bridge).await,
        ClientMessage::BridgeSessionClose {
            ref_id: None,
            session_id: sid,
            code: 0,
        }
    );
    assert_eq!(open_sessions(&client), 0);
}

/// A queue of one-byte frames holds two bytes per frame, length prefix
/// included, and allocates at most twice that: one session's queue costs at
/// most 4 × 263,168 bytes whatever the bridge sends within the credit. A
/// frame of the largest size takes a three-byte prefix, and every frame
/// comes back whole and in order.
#[test]
fn a_queue_of_one_byte_frames_holds_two_bytes_per_frame() {
    let mut queue = FrameQueue::default();
    for n in 0..SESSION_WINDOW {
        queue.push(&[u8::try_from(n % 251).unwrap()]);
    }
    assert_eq!(queue.frames(), SESSION_WINDOW);
    assert_eq!(queue.bytes(), SESSION_WINDOW);
    assert_eq!(queue.footprint(), 2 * SESSION_WINDOW);
    assert!(
        queue.capacity() <= 4 * SESSION_WINDOW,
        "{}",
        queue.capacity()
    );
    for n in 0..SESSION_WINDOW {
        assert_eq!(queue.pop(), Some(vec![u8::try_from(n % 251).unwrap()]));
    }
    assert!(queue.is_empty());

    let large: Vec<u8> = (0..SESSION_WINDOW)
        .map(|n| u8::try_from(n % 253).unwrap())
        .collect();
    queue.push(&large);
    queue.push(&[9; 200]);
    assert_eq!(queue.footprint(), SESSION_WINDOW + 3 + 200 + 2);
    assert_eq!(queue.pop(), Some(large));
    assert_eq!(queue.pop(), Some(vec![9; 200]));
    assert_eq!(queue.pop(), None);
}

/// A frame's length prefix grows by one byte at each base-128 boundary:
/// 127 and 128, 16,383 and 16,384, and 2,097,151 and 2,097,152 payload
/// bytes take one and two, two and three, and three and four bytes, and
/// each frame comes back whole.
#[test]
fn a_frame_length_prefix_grows_at_each_base_128_boundary() {
    for (len, prefix) in [
        (1, 1),
        (127, 1),
        (128, 2),
        (16_383, 2),
        (16_384, 3),
        (2_097_151, 3),
        (2_097_152, 4),
    ] {
        let mut queue = FrameQueue::default();
        let frame: Vec<u8> = (0..len).map(|n| u8::try_from(n % 241).unwrap()).collect();
        queue.push(&frame);
        assert_eq!(queue.footprint(), len + prefix, "a {len}-byte frame");
        assert_eq!(queue.bytes(), len);
        assert_eq!(queue.pop(), Some(frame), "a {len}-byte frame");
        assert!(queue.is_empty());
    }
}
