//! Session-table tests (§10.12.4 **Sessions**). Each test drives the table
//! with explicit instants or a paused Tokio clock; the [`Outbound`] values a
//! call returns are every frame the bridge writes for it.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use scp_relay_client::{MAX_BLOB_SIZE, RelayMessage, code};
use tokio::time::Instant;
use zeroize::Zeroizing;

use super::{
    BridgeHub, CONTROL_BACKLOG, Dir, OpenRequest, Outbound, PAYLOAD_OVERHEAD, Refusal, SessionCaps,
    SessionTable,
};
use crate::relay::source_prefix::{Ipv6SourcePrefix, SourcePrefix};

const MAX_PAYLOAD: usize = MAX_BLOB_SIZE + PAYLOAD_OVERHEAD;

fn max_payload() -> u64 {
    u64::try_from(MAX_PAYLOAD).unwrap()
}
const TARGET: [u8; 32] = [7; 32];

fn caps() -> SessionCaps {
    SessionCaps {
        sessions_per_source_prefix: 8,
        sessions_per_registered_connection: 256,
        session_bytes_per_second: 1_048_576,
        source_prefix_bytes_per_second: 2_097_152,
        session_buffer_bytes: MAX_PAYLOAD,
        ipv6_source_prefix: Ipv6SourcePrefix::DEFAULT,
        max_payload: MAX_PAYLOAD,
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn open_at(
    table: &mut SessionTable,
    peer: u64,
    from: &str,
    sid: u64,
    node: u64,
    now: Instant,
) -> Result<Vec<Outbound>, Refusal> {
    table.open(
        OpenRequest {
            peer_conn: peer,
            peer_ip: ip(from),
            session_id: sid,
            target_routing_id: TARGET,
            target_conn: Some(node),
            ref_id: Some(format!("r{sid}")),
        },
        now,
    )
}

/// The registered leg's session ID and `source_tag` in an open's frames.
fn opened(out: &[Outbound], node: u64) -> (u64, [u8; 16]) {
    out.iter()
        .find_map(|o| match &o.msg {
            RelayMessage::BridgeSessionOpen {
                session_id,
                source_tag,
                target_routing_id,
                ..
            } if o.conn == node => {
                assert_eq!(*target_routing_id, TARGET);
                Some((*session_id, *source_tag))
            }
            _ => None,
        })
        .expect("a BRIDGE_SESSION_OPEN to the registered connection")
}

/// The credit `out` grants on `conn`'s session `sid`.
fn credit_to(out: &[Outbound], conn: u64, sid: u64) -> u64 {
    out.iter()
        .filter(|o| o.conn == conn)
        .filter_map(|o| match o.msg {
            RelayMessage::BridgeSessionCredit {
                session_id, bytes, ..
            } if session_id == sid => Some(u64::from(bytes)),
            _ => None,
        })
        .sum()
}

/// The credit `out` grants on every session of `conn`.
fn credit_on(out: &[Outbound], conn: u64) -> u64 {
    out.iter()
        .filter(|o| o.conn == conn)
        .filter_map(|o| match o.msg {
            RelayMessage::BridgeSessionCredit { bytes, .. } => Some(u64::from(bytes)),
            _ => None,
        })
        .sum()
}

fn data_frame(sid: u64, payload: &[u8]) -> RelayMessage {
    RelayMessage::BridgeData {
        ref_id: None,
        session_id: sid,
        payload: payload.to_vec(),
    }
}

fn close_frame(conn: u64, sid: u64, close: u16) -> Outbound {
    Outbound {
        conn,
        msg: RelayMessage::BridgeSessionClose {
            ref_id: None,
            session_id: sid,
            code: close,
        },
        ticket: None,
    }
}

/// The frames of `out` without their tickets.
fn frames(out: &[Outbound]) -> Vec<(u64, RelayMessage)> {
    out.iter().map(|o| (o.conn, o.msg.clone())).collect()
}

/// Criterion 3: 1,000 sessions from ten peers reach one registered
/// connection with strictly increasing IDs, the peer gets `OK` echoing its
/// `ref`, and the table maps each registered-leg ID to its peer leg. Fails
/// if the bridge reused or reordered registered-leg IDs, or dropped the
/// mapping.
#[test]
fn a_thousand_sessions_from_ten_peers_get_increasing_ids() {
    let now = Instant::now();
    let mut table = SessionTable::new(SessionCaps {
        sessions_per_source_prefix: 1_000,
        sessions_per_registered_connection: 1_000,
        ..caps()
    });
    let node = 1;
    table.mark_registered(node);
    let mut ids = Vec::new();
    for sid in 1..=100u64 {
        for peer in 0..10u64 {
            let conn = 100 + peer;
            let out =
                open_at(&mut table, conn, &format!("192.0.2.{peer}"), sid, node, now).unwrap();
            assert_eq!(
                (out[0].conn, &out[0].msg),
                (
                    conn,
                    &RelayMessage::Ok {
                        ref_id: Some(format!("r{sid}")),
                        blob_id: None
                    }
                )
            );
            let (nsid, _) = opened(&out, node);
            ids.push((nsid, conn, sid));
        }
    }
    assert_eq!(table.len(), 1_000);
    assert!(
        ids.windows(2).all(|w| w[0].0 < w[1].0),
        "IDs strictly increase"
    );
    for (nsid, conn, sid) in ids {
        assert_eq!(table.peer_leg_of(node, nsid), Some((conn, sid)));
    }
}

/// Criterion 3 and 7: every refusal returns its code and opens nothing: the
/// table keeps its size, and the next accepted open gets the registered-leg
/// ID right after the last accepted one. Fails if any check is removed or
/// reordered after the table's insert.
#[test]
fn each_refusal_opens_nothing() {
    let now = Instant::now();
    let mut table = SessionTable::new(SessionCaps {
        sessions_per_source_prefix: 2,
        sessions_per_registered_connection: 6,
        ..caps()
    });
    let node = 1;
    table.mark_registered(node);
    let mut last = opened(
        &open_at(&mut table, 10, "192.0.2.1", 10, node, now).unwrap(),
        node,
    )
    .0;

    let refused = |table: &mut SessionTable, want: Refusal, r: Result<Vec<Outbound>, Refusal>| {
        assert_eq!(r.unwrap_err(), want);
        table.len()
    };
    let before = table.len();
    // 4032: no registered connection, and a connection that never registered.
    let unnamed = table.open(
        OpenRequest {
            peer_conn: 11,
            peer_ip: ip("192.0.2.2"),
            session_id: 1,
            target_routing_id: TARGET,
            target_conn: None,
            ref_id: None,
        },
        now,
    );
    assert_eq!(
        refused(&mut table, code::BRIDGE_TARGET_NOT_FOUND, unnamed),
        before
    );
    let r = open_at(&mut table, 11, "192.0.2.2", 1, 99, now);
    assert_eq!(
        refused(&mut table, code::BRIDGE_TARGET_NOT_FOUND, r),
        before
    );
    // 4003: an ID equal to and one lower than an ID the peer used.
    for sid in [10, 9] {
        let r = open_at(&mut table, 10, "192.0.2.1", sid, node, now);
        assert_eq!(refused(&mut table, code::INVALID_FIELD, r), before);
    }
    // 4000: an open on a registered connection.
    let r = open_at(&mut table, node, "192.0.2.3", 1, node, now);
    assert_eq!(refused(&mut table, code::INVALID_MESSAGE, r), before);

    // 4031 per source prefix: one address over two more connections.
    let out = open_at(&mut table, 12, "192.0.2.1", 1, node, now).unwrap();
    assert_eq!(opened(&out, node).0, last + 1);
    last += 1;
    let r = open_at(&mut table, 13, "192.0.2.1", 1, node, now);
    assert_eq!(
        refused(&mut table, code::BRIDGE_LIMIT_EXCEEDED, r),
        before + 1
    );
    // 4031 per source prefix: several addresses in one /64.
    for (conn, addr) in [(20, "2001:db8:0:1::1"), (21, "2001:db8:0:1::2")] {
        let out = open_at(&mut table, conn, addr, 1, node, now).unwrap();
        assert_eq!(opened(&out, node).0, last + 1);
        last += 1;
    }
    let r = open_at(&mut table, 22, "2001:db8:0:1::3", 1, node, now);
    assert_eq!(
        refused(&mut table, code::BRIDGE_LIMIT_EXCEEDED, r),
        before + 3
    );
    // Another IPv4 address and another /64 still open.
    for (conn, addr) in [(23, "192.0.2.9"), (24, "2001:db8:0:2::1")] {
        let out = open_at(&mut table, conn, addr, 1, node, now).unwrap();
        assert_eq!(opened(&out, node).0, last + 1);
        last += 1;
    }
    // 4031 per registered connection: six sessions are open.
    assert_eq!(table.len(), 6);
    let r = open_at(&mut table, 25, "198.51.100.1", 1, node, now);
    assert_eq!(refused(&mut table, code::BRIDGE_LIMIT_EXCEEDED, r), 6);
}

/// Criterion 3: `source_tag` keys on the source prefix and the registered
/// connection. Fails if the tag hashed the full IPv6 address, ignored
/// `ipv6_source_prefix`, or shared a `tag_key` across registered
/// connections.
#[test]
fn source_tags_group_by_prefix_and_differ_by_registered_connection() {
    let now = Instant::now();
    let mut table = SessionTable::new(caps());
    table.mark_registered(1);
    table.mark_registered(2);
    // Each peer connection opens one session.
    let tag = |table: &mut SessionTable, peer: u64, from: &str, node: u64| {
        opened(&open_at(table, peer, from, 1, node, now).unwrap(), node).1
    };
    let one_addr = (
        tag(&mut table, 10, "192.0.2.1", 1),
        tag(&mut table, 11, "192.0.2.1", 1),
    );
    assert_eq!(one_addr.0, one_addr.1, "one address over two connections");
    let one_64 = (
        tag(&mut table, 12, "2001:db8:0:1::a", 1),
        tag(&mut table, 13, "2001:db8:0:1:ffff::b", 1),
    );
    assert_eq!(one_64.0, one_64.1, "two addresses in one /64");
    assert_ne!(
        tag(&mut table, 14, "192.0.2.2", 1),
        one_addr.0,
        "two IPv4 addresses"
    );
    assert_ne!(
        tag(&mut table, 15, "2001:db8:0:2::a", 1),
        one_64.0,
        "two /64s"
    );
    assert_ne!(
        tag(&mut table, 16, "192.0.2.1", 2),
        one_addr.0,
        "two registered connections"
    );

    let mut table = SessionTable::new(SessionCaps {
        ipv6_source_prefix: Ipv6SourcePrefix::new(56).unwrap(),
        ..caps()
    });
    table.mark_registered(1);
    let a = opened(
        &open_at(&mut table, 10, "2001:db8:0:100::1", 1, 1, now).unwrap(),
        1,
    )
    .1;
    let b = opened(
        &open_at(&mut table, 11, "2001:db8:0:1ff::1", 1, 1, now).unwrap(),
        1,
    )
    .1;
    assert_eq!(a, b, "two /64s in one /56 under ipv6_source_prefix 56");
}

/// Criteria 3 and 4: with `tag_key` fixed, the tags the bridge sends match
/// the `HMAC-SHA256(tag_key, family || prefix_len || prefix)` vectors, and an
/// IPv4-mapped source carries the family 4 vector. Fails if the bridge
/// tagged anything but the HMAC of the prefix, or keyed a mapped address as
/// IPv6.
#[test]
fn source_tags_match_the_vectors() {
    let now = Instant::now();
    let mut table = SessionTable::new(caps());
    table.registered.insert(1, Zeroizing::new([0x0B; 32]));
    let v4 = [
        0xdb, 0x68, 0x2d, 0xe6, 0xaf, 0xef, 0x52, 0xeb, 0x5d, 0xbe, 0xf0, 0x71, 0xfc, 0xa0, 0x05,
        0xda,
    ];
    let v6 = [
        0x0c, 0x86, 0x38, 0x31, 0x58, 0x3a, 0x29, 0x4a, 0x31, 0x03, 0x92, 0xaf, 0xae, 0xd1, 0x06,
        0x67,
    ];
    let tag = |table: &mut SessionTable, peer: u64, from: &str| {
        opened(&open_at(table, peer, from, 1, 1, now).unwrap(), 1).1
    };
    assert_eq!(tag(&mut table, 10, "192.0.2.7"), v4);
    assert_eq!(tag(&mut table, 11, "::ffff:192.0.2.7"), v4);
    assert_eq!(tag(&mut table, 12, "2001:db8:1:2:3:4:5:6"), v6);
}

/// Criterion 4: two IPv4 peers as a dual-stack socket reports them get
/// different tags and separate session caps and rate buckets: with the
/// per-prefix cap at 1 each opens one session, and each gets a full
/// bucket's opening credit. Fails if mapped addresses were keyed as one
/// IPv6 /64, which would refuse the second with `4031`.
#[test]
fn ipv4_mapped_peers_get_separate_tags_caps_and_buckets() {
    let now = Instant::now();
    let mut table = SessionTable::new(SessionCaps {
        sessions_per_source_prefix: 1,
        ..caps()
    });
    table.mark_registered(1);
    let a = open_at(&mut table, 10, "::ffff:198.51.100.1", 1, 1, now).unwrap();
    let b = open_at(&mut table, 11, "::ffff:198.51.100.2", 1, 1, now).unwrap();
    assert_ne!(opened(&a, 1).1, opened(&b, 1).1);
    assert_eq!(credit_to(&a, 10, 1), max_payload());
    assert_eq!(credit_to(&b, 11, 1), max_payload());
}

/// Criterion 4: a dual-stack listener reports an IPv4 client as
/// `::ffff:a.b.c.d`, the address the server hands the table, and that
/// address keys the same source prefix as the client's IPv4 address. Fails
/// if `SourcePrefix::of` stopped mapping the address back to IPv4.
#[tokio::test]
async fn a_dual_stack_socket_keys_an_ipv4_peer_as_ipv4() {
    let listener = tokio::net::TcpListener::bind("[::]:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connect = tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, port));
    let (accepted, _client) = tokio::join!(listener.accept(), connect);
    let reported = accepted.unwrap().1.ip();
    assert!(
        matches!(reported, IpAddr::V6(_)),
        "dual-stack reports {reported}"
    );
    assert_eq!(
        SourcePrefix::of(reported, Ipv6SourcePrefix::DEFAULT),
        SourcePrefix::of(IpAddr::V4(Ipv4Addr::LOCALHOST), Ipv6SourcePrefix::DEFAULT),
    );
}

/// Criterion 5: with two peers holding two sessions each, frames sent
/// interleaved in both directions reach only their own session's other end,
/// in order, byte for byte, under that leg's ID; a payload that is not
/// `MessagePack` crosses unchanged; and no accepted `BRIDGE_DATA`,
/// `BRIDGE_SESSION_CREDIT` or `BRIDGE_SESSION_CLOSE` gets a frame back.
/// Fails if a frame went to the wrong leg or session, or the bridge
/// answered its sender.
#[test]
fn data_crosses_in_order_on_its_own_session_only() {
    let mut now = Instant::now();
    let mut table = SessionTable::new(SessionCaps {
        session_buffer_bytes: 10 * MAX_PAYLOAD,
        ..caps()
    });
    let node = 1;
    table.mark_registered(node);
    let mut nsid = std::collections::HashMap::new();
    for (peer, from, sid) in [
        (10u64, "192.0.2.1", 1u64),
        (10, "192.0.2.1", 2),
        (11, "192.0.2.2", 5),
        (11, "192.0.2.2", 9),
    ] {
        // A second apart, so each opening grant finds its prefix bucket full.
        now += Duration::from_secs(1);
        let n = opened(
            &open_at(&mut table, peer, from, sid, node, now).unwrap(),
            node,
        )
        .0;
        nsid.insert((peer, sid), n);
        // Each receiving end grants the bridge credit; nothing is queued, so
        // an accepted credit sends nothing.
        assert_eq!(
            table.credit(peer, sid, 10_000).unwrap(),
            [] as [Outbound; 0]
        );
        assert_eq!(table.credit(node, n, 10_000).unwrap(), [] as [Outbound; 0]);
    }
    let raw = [0xC1, 0xFF, 0x00, 0x13];
    let sends: [(u64, u64, &[u8]); 6] = [
        (10, 1, b"a1-first"),
        (node, nsid[&(11, 5)], b"to-b5"),
        (11, 9, &raw),
        (10, 2, b"a2-first"),
        (node, nsid[&(10, 2)], b"to-a2"),
        (10, 1, b"a1-second"),
    ];
    let mut seen = Vec::new();
    for (conn, sid, payload) in sends {
        let out = table.data(conn, sid, payload.to_vec()).unwrap();
        assert!(
            out.iter().all(|o| o.conn != conn),
            "no frame back to the sender"
        );
        seen.extend(frames(&out));
    }
    assert_eq!(
        seen,
        vec![
            (node, data_frame(nsid[&(10, 1)], b"a1-first")),
            (11, data_frame(5, b"to-b5")),
            (node, data_frame(nsid[&(11, 9)], &raw)),
            (node, data_frame(nsid[&(10, 2)], b"a2-first")),
            (10, data_frame(2, b"to-a2")),
            (node, data_frame(nsid[&(10, 1)], b"a1-second")),
        ]
    );
    // An accepted close sends only the other leg's close.
    let out = table.close(11, 9, 0).unwrap();
    assert_eq!(out, vec![close_frame(node, nsid[&(11, 9)], 0)]);
}

/// Criterion 5: a payload above `max_blob_size` plus 1,024 bytes closes its
/// session with `4010` on both legs, and none of it reaches the other end.
/// Fails if the bridge forwarded or queued the payload, or closed one leg.
#[test]
fn an_oversized_payload_closes_the_session_with_4010_on_both_legs() {
    let now = Instant::now();
    let mut table = SessionTable::new(SessionCaps {
        session_buffer_bytes: 10 * MAX_PAYLOAD,
        ..caps()
    });
    table.mark_registered(1);
    let n = opened(&open_at(&mut table, 10, "192.0.2.1", 1, 1, now).unwrap(), 1).0;
    let _ = table.credit(1, n, u32::MAX).unwrap();
    let out = table.data(10, 1, vec![0; MAX_PAYLOAD + 1]).unwrap();
    assert_eq!(
        out,
        vec![
            close_frame(10, 1, code::BLOB_TOO_LARGE),
            close_frame(1, n, code::BLOB_TOO_LARGE)
        ]
    );
    assert!(table.is_empty());
}

/// Criterion 6: a session opens with zero credit and each end then gets one
/// `BRIDGE_SESSION_CREDIT` no larger than its buffer; a `BRIDGE_DATA` within
/// the sender's credit is carried, one beyond it closes the session with
/// `4035` on both legs and none of its bytes reach the other end. Fails if
/// the bridge granted more than its buffer or carried frames past credit.
#[test]
fn a_frame_beyond_credit_closes_the_session_with_4035() {
    let now = Instant::now();
    let mut table = SessionTable::new(SessionCaps {
        session_buffer_bytes: 1_000,
        ..caps()
    });
    table.mark_registered(1);
    let out = open_at(&mut table, 10, "192.0.2.1", 1, 1, now).unwrap();
    let n = opened(&out, 1).0;
    assert_eq!(credit_to(&out, 10, 1), 1_000);
    assert_eq!(credit_to(&out, 1, n), 1_000);
    let _ = table.credit(1, n, u32::MAX).unwrap();
    let out = table.data(10, 1, vec![1; 600]).unwrap();
    assert_eq!(frames(&out), vec![(1, data_frame(n, &[1; 600]))]);
    let out = table.data(10, 1, vec![2; 401]).unwrap();
    assert_eq!(
        out,
        vec![
            close_frame(10, 1, code::BRIDGE_FLOW_VIOLATION),
            close_frame(1, n, code::BRIDGE_FLOW_VIOLATION)
        ]
    );
    assert!(table.is_empty());
}

/// An empty `BRIDGE_DATA` from either leg closes the session with `4035` on
/// both legs and reaches neither end, even with credit to spare: an empty
/// frame costs no credit, so admitting it would let a sender queue frames
/// no buffer counts.
#[test]
fn an_empty_frame_closes_the_session_with_4035_from_either_leg() {
    let now = Instant::now();
    for from_peer in [true, false] {
        let mut table = SessionTable::new(caps());
        table.mark_registered(1);
        let out = open_at(&mut table, 10, "192.0.2.1", 1, 1, now).unwrap();
        let n = opened(&out, 1).0;
        let _ = table.credit(1, n, u32::MAX).unwrap();
        let _ = table.credit(10, 1, u32::MAX).unwrap();
        let out = if from_peer {
            table.data(10, 1, Vec::new()).unwrap()
        } else {
            table.data(1, n, Vec::new()).unwrap()
        };
        assert_eq!(
            out,
            vec![
                close_frame(10, 1, code::BRIDGE_FLOW_VIOLATION),
                close_frame(1, n, code::BRIDGE_FLOW_VIOLATION)
            ]
        );
        assert!(table.is_empty());
    }
}

/// A session frame the bridge cannot encode is never dropped unseen: the
/// hub counts it and closes its session with `5000` on both legs, so
/// neither end waits on a frame that was never sent.
#[test]
fn a_frame_that_does_not_encode_closes_its_session_and_is_counted() {
    let hub = BridgeHub::new(caps());
    let now = Instant::now();
    let closes = hub.with_table(|table| {
        table.mark_registered(1);
        let out = open_at(table, 10, "192.0.2.1", 1, 1, now).unwrap();
        let n = opened(&out, 1).0;
        let _ = table.credit(1, n, u32::MAX).unwrap();
        let _ = table.credit(10, 1, u32::MAX).unwrap();
        let out = table.data(10, 1, b"frame".to_vec()).unwrap();
        let forwarded = out
            .iter()
            .find(|frame| frame.ticket.is_some() && frame.conn == 1)
            .expect("the forwarded BRIDGE_DATA");
        let closes = hub.encode_failed(table, forwarded, &"a frame that does not encode");
        assert!(table.is_empty());
        (closes, n)
    });
    let (closes, n) = closes;
    assert_eq!(
        closes,
        vec![
            close_frame(10, 1, code::INTERNAL_ERROR),
            close_frame(1, n, code::INTERNAL_ERROR)
        ]
    );
    assert_eq!(hub.encode_failures(), 1);
}

/// Criterion 6: a receiver that grants no credit gets nothing; the bridge
/// holds no more of that direction than the credit it granted the sender,
/// grants no more while it holds it, and keeps carrying another session on
/// the same registered connection. A forwarded frame stays held until its
/// writer reports it written. Fails if the bridge forwarded without
/// receiver credit, re-granted held bytes, or stalled the other session.
#[test]
fn a_receiver_without_credit_stalls_only_its_own_session() {
    let mut now = Instant::now();
    let mut table = SessionTable::new(caps());
    table.mark_registered(1);
    let out = open_at(&mut table, 10, "192.0.2.1", 1, 1, now).unwrap();
    let stalled = opened(&out, 1).0;
    let granted = credit_to(&out, 10, 1);
    let out = open_at(&mut table, 11, "192.0.2.2", 1, 1, now).unwrap();
    let flowing = opened(&out, 1).0;
    let _ = table.credit(1, flowing, u32::MAX).unwrap();

    let mut sent = 0;
    while sent + 1_000 <= granted {
        assert_eq!(
            table.data(10, 1, vec![0; 1_000]).unwrap(),
            [] as [Outbound; 0]
        );
        sent += 1_000;
    }
    assert!(table.held(10, 1, Dir::Up).unwrap() <= granted);
    for _ in 0..20 {
        now += Duration::from_secs(1);
        let out = table.tick(now);
        assert_eq!(credit_to(&out, 10, 1), 0, "held bytes are not re-granted");
        assert!(
            out.iter()
                .all(|o| !matches!(o.msg, RelayMessage::BridgeData { .. }))
        );
    }

    assert_ne!(stalled, flowing);
    let out = table.data(11, 1, b"still flowing".to_vec()).unwrap();
    assert_eq!(
        frames(&out),
        vec![(1, data_frame(flowing, b"still flowing"))]
    );
    let ticket = out[0].ticket.unwrap();
    assert_eq!(table.held(11, 1, Dir::Up), Some(13));
    let _ = table.written(1, Some(ticket), now);
    assert_eq!(table.held(11, 1, Dir::Up), Some(0));
}

/// Criterion 7: under a paused Tokio clock, a sender that spent its session
/// bucket gets no `BRIDGE_SESSION_CREDIT` until the clock advances, and its
/// session stays open; then it gets the rate's worth. Fails if the bucket
/// refilled without time passing or was not drawn on.
#[tokio::test(start_paused = true)]
async fn a_spent_session_bucket_grants_nothing_until_the_clock_advances() {
    let mut table = SessionTable::new(SessionCaps {
        session_bytes_per_second: 1_000,
        session_buffer_bytes: 100 * MAX_PAYLOAD,
        ..caps()
    });
    table.mark_registered(1);
    let out = open_at(&mut table, 10, "192.0.2.1", 1, 1, Instant::now()).unwrap();
    assert_eq!(opened(&out, 1).0, 0);
    assert_eq!(
        credit_to(&out, 10, 1),
        max_payload(),
        "the bucket starts full"
    );
    for _ in 0..5 {
        assert_eq!(credit_on(&table.tick(Instant::now()), 10), 0);
    }
    assert_eq!(table.len(), 1);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(credit_on(&table.tick(Instant::now()), 10), 1_000);
}

/// Criterion 7: two sessions of one source prefix, from two IPv6 addresses
/// in one /64, together get no more credit than the per-prefix rate per
/// second plus one bucket. Fails if each session drew on its own prefix
/// bucket or the prefix bucket refilled faster than its rate.
#[tokio::test(start_paused = true)]
async fn one_prefix_gets_its_rate_plus_one_bucket() {
    let rate = 2_000u64;
    let mut table = SessionTable::new(SessionCaps {
        session_bytes_per_second: 10 * 1_048_576,
        source_prefix_bytes_per_second: 2_000,
        session_buffer_bytes: 100 * MAX_PAYLOAD,
        ..caps()
    });
    table.mark_registered(1);
    let mut total = 0;
    total += credit_on(
        &open_at(&mut table, 10, "2001:db8:0:1::a", 1, 1, Instant::now()).unwrap(),
        10,
    );
    total += credit_on(
        &open_at(&mut table, 11, "2001:db8:0:1::b", 1, 1, Instant::now()).unwrap(),
        11,
    );
    let secs = 10;
    for _ in 0..secs * 10 {
        tokio::time::advance(super::CREDIT_TICK).await;
        let out = table.tick(Instant::now());
        total += credit_on(&out, 10) + credit_on(&out, 11);
    }
    let bound = rate * secs + max_payload();
    assert!(total <= bound, "{total} > {bound}");
    assert!(
        total >= max_payload() + rate * (secs - 1),
        "{total}: the rate is granted"
    );
}

/// Criterion 7: a session idle for an hour gets at most one bucket of
/// credit before the bucket refills: no burst accrues. Fails if the bucket
/// held more than `max_payload`.
#[tokio::test(start_paused = true)]
async fn an_idle_hour_accrues_at_most_one_bucket() {
    let mut table = SessionTable::new(SessionCaps {
        session_buffer_bytes: 100 * MAX_PAYLOAD,
        ..caps()
    });
    table.mark_registered(1);
    let _ = open_at(&mut table, 10, "192.0.2.1", 1, 1, Instant::now()).unwrap();
    tokio::time::advance(Duration::from_secs(3_600)).await;
    let out = table.tick(Instant::now());
    assert_eq!(credit_on(&out, 10), max_payload());
    assert_eq!(credit_on(&table.tick(Instant::now()), 10), 0);
}

/// Criterion 8: a close from either end frees the session and reaches the
/// other end once with the same code and that leg's ID; a frame that
/// crossed the close writes nothing; a frame naming an ID above every ID
/// opened on its connection gets `4033` and writes nothing. Fails if a
/// close reached its sender or was sent twice, or an unknown ID was
/// dropped silently or forwarded.
#[test]
fn closes_reach_the_other_end_once_and_unknown_ids_get_4033() {
    let now = Instant::now();
    let mut table = SessionTable::new(caps());
    table.mark_registered(1);
    let n1 = opened(&open_at(&mut table, 10, "192.0.2.1", 1, 1, now).unwrap(), 1).0;
    let n2 = opened(&open_at(&mut table, 10, "192.0.2.1", 2, 1, now).unwrap(), 1).0;

    assert_eq!(table.close(10, 1, 0).unwrap(), vec![close_frame(1, n1, 0)]);
    assert_eq!(
        table.close(1, n2, code::LIMIT_EXCEEDED).unwrap(),
        vec![close_frame(10, 2, code::LIMIT_EXCEEDED)]
    );
    assert!(table.is_empty());
    // Frames that crossed the closes write nothing, including a second close.
    assert_eq!(
        table.data(10, 1, b"late".to_vec()).unwrap(),
        [] as [Outbound; 0]
    );
    assert_eq!(
        table.data(1, n2, b"late".to_vec()).unwrap(),
        [] as [Outbound; 0]
    );
    assert_eq!(table.credit(10, 2, 5).unwrap(), [] as [Outbound; 0]);
    assert_eq!(table.close(1, n1, 0).unwrap(), [] as [Outbound; 0]);
    // IDs above every opened ID, on either leg.
    assert_eq!(
        table.data(10, 3, b"x".to_vec()).unwrap_err(),
        code::BRIDGE_SESSION_UNKNOWN
    );
    assert_eq!(
        table.credit(1, n2 + 1, 1).unwrap_err(),
        code::BRIDGE_SESSION_UNKNOWN
    );
    assert_eq!(
        table.close(10, 3, 0).unwrap_err(),
        code::BRIDGE_SESSION_UNKNOWN
    );
    // A connection that opened nothing names no session.
    assert_eq!(
        table.close(77, 0, 0).unwrap_err(),
        code::BRIDGE_SESSION_UNKNOWN
    );
}

/// Criterion 9: a peer's loss closes its sessions on the registered leg
/// with `0` and the registered-leg IDs; a registered connection's loss
/// closes each session at its peer with `4032` and the peer's IDs, and a
/// later open to it gets `4032`; the table ends empty. Fails if a session
/// outlived its connection or a close carried the wrong leg's ID.
#[test]
fn connection_loss_frees_every_session_and_tells_the_other_end() {
    let now = Instant::now();
    let mut table = SessionTable::new(caps());
    table.mark_registered(1);
    let n1 = opened(&open_at(&mut table, 10, "192.0.2.1", 1, 1, now).unwrap(), 1).0;
    let n2 = opened(&open_at(&mut table, 10, "192.0.2.1", 2, 1, now).unwrap(), 1).0;
    let _ = open_at(&mut table, 11, "192.0.2.2", 7, 1, now).unwrap();

    let mut out = table.connection_closed(10);
    out.sort_by_key(|o| match o.msg {
        RelayMessage::BridgeSessionClose { session_id, .. } => session_id,
        _ => u64::MAX,
    });
    assert_eq!(out, vec![close_frame(1, n1, 0), close_frame(1, n2, 0)]);
    assert_eq!(table.len(), 1);

    let out = table.connection_closed(1);
    assert_eq!(out, vec![close_frame(11, 7, code::BRIDGE_TARGET_NOT_FOUND)]);
    assert!(table.is_empty());
    assert!(!table.is_registered(1));
    assert_eq!(
        open_at(&mut table, 11, "192.0.2.2", 8, 1, now).unwrap_err(),
        code::BRIDGE_TARGET_NOT_FOUND
    );
}

/// A peer that opens and closes sessions in a loop toward a registered
/// connection whose writer never drains (review sequence M3): the bridge
/// refuses the open that would find [`CONTROL_BACKLOG`] frames queued with
/// `4031`, every later open too, and the registered connection's queue
/// stays at the bound however long the loop runs. Fails if the queue grew
/// past the bound or an open went through over it.
#[test]
fn a_churning_peer_cannot_grow_a_stalled_registered_queue() {
    let hub = BridgeHub::new(caps());
    let (node_tx, node_rx) = tokio::sync::mpsc::unbounded_channel();
    let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel();
    hub.attach(1, node_tx);
    hub.attach(10, peer_tx);
    hub.with_table(|table| table.mark_registered(1));
    let now = Instant::now();
    let mut refused_at = None;
    for sid in 1..=2_000_u64 {
        let opened = hub.run(|table| open_at(table, 10, "192.0.2.1", sid, 1, now));
        match opened {
            Ok(()) => {
                assert!(refused_at.is_none(), "an open went through over the bound");
                hub.run(|table| table.close(10, sid, 0)).unwrap();
            }
            Err(refusal) => {
                assert_eq!(refusal, code::BRIDGE_LIMIT_EXCEEDED);
                refused_at.get_or_insert(sid);
            }
        }
        assert!(
            node_rx.len() <= CONTROL_BACKLOG + 3,
            "queue {}",
            node_rx.len()
        );
    }
    assert!(refused_at.is_some(), "the churn was never refused");
    assert_eq!(hub.with_table(|table| table.backlog(1)), node_rx.len());
    assert!(hub.with_table(|table| table.is_empty()));
}

/// The bridge queues one credit per session and direction until the
/// writer reports it written, then grants the refilled bucket again.
/// Fails if a stalled writer collected one credit per tick.
#[tokio::test(start_paused = true)]
async fn a_stalled_writer_holds_one_credit_per_direction() {
    let hub = BridgeHub::new(caps());
    let (node_tx, mut node_rx) = tokio::sync::mpsc::unbounded_channel();
    let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel();
    hub.attach(1, node_tx);
    hub.attach(10, peer_tx);
    hub.with_table(|table| table.mark_registered(1));
    hub.run(|table| open_at(table, 10, "192.0.2.1", 1, 1, Instant::now()))
        .unwrap();
    // The open queued the BRIDGE_SESSION_OPEN and one credit to the node.
    assert_eq!(node_rx.len(), 2);
    for _ in 0..50 {
        tokio::time::advance(Duration::from_millis(100)).await;
        hub.tick();
    }
    assert_eq!(
        node_rx.len(),
        2,
        "no second credit while the first is queued"
    );
    let open = node_rx.recv().await.unwrap();
    hub.written(open.conn, open.ticket);
    let credit = node_rx.recv().await.unwrap();
    assert!(credit.ticket.is_some());
    hub.written(credit.conn, credit.ticket);
    assert_eq!(hub.with_table(|table| table.backlog(1)), 0);
}
