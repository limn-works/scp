//! SCP-363: the in-browser client's reconnect catch-up walks each routing ID
//! by `QUERY` pages from its persisted read mark (`09-security-model.md`
//! §9.10.2, "The page walk" and "The point it last read"), over the relay mock,
//! which pages as the shipped node does and backfills only on a subscribe with
//! `since`.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use common::{NoNodeSockets, Party, Relay, RelayExt};
use scp_client::testing::ManualTimer;
use scp_client::{
    ClientError, LocalSigner, MemoryStorage, NodeListTimer, ScpClient, ScpClientConfig, Storage,
};
use scp_clock::{Clock, SystemClock, TestClock};
use scp_protocol::context::context_routing_id;
use scp_protocol::envelope::inner::MessageType;
use scp_protocol::envelope::outer::{BlobTtl, OuterEnvelope};

const DID: &str = "did:dht:z6MkCatchUpPaging";
const CTX: &str = "catch-up-paging";

/// A framed envelope whose MLS bytes decrypt to nothing: the client drops it
/// as undecryptable, so each delivery is counted and changes no state.
fn junk(i: u32) -> Result<Vec<u8>, String> {
    OuterEnvelope::frame_mls_message(
        &[0u8; 32],
        None,
        BlobTtl::for_message_type(MessageType::Content),
        [b"junk".as_slice(), &i.to_be_bytes()].concat(),
    )
    .map_err(|e| e.to_string())?
    .to_bytes()
    .map_err(|e| e.to_string())
}

/// How many times each `blob_id` in `delivered` occurs.
fn tally(delivered: &[[u8; 32]]) -> HashMap<[u8; 32], usize> {
    let mut counts = HashMap::new();
    for id in delivered {
        *counts.entry(*id).or_insert(0) += 1;
    }
    counts
}

/// SCP-363 criterion 4: a client that read the shared routing ID up to
/// `stored_at` 1,000 and was offline while 2,500 blobs arrived reconnects with
/// that persisted mark and receives every one of them, once each, through
/// three `QUERY` pages, and no blob stored more than 5 s before the mark. A
/// client that sent one `QUERY` would receive 1,000; one that subscribed with
/// `since` would receive a 1,000-blob backfill.
#[test]
fn a_restored_client_receives_all_2500_blobs_since_its_mark() -> Result<(), String> {
    let relay = Relay::new();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let signer = Arc::new(LocalSigner::active(DID));
    let clock: Arc<dyn Clock> = Arc::new(TestClock::new(SystemClock.now_secs()));
    let shared = context_routing_id(CTX);

    let mut first = relay.party_with(
        Arc::clone(&signer),
        Arc::clone(&storage),
        Arc::clone(&clock),
    );
    first
        .client
        .create_context(CTX)
        .map_err(|e| e.to_string())?;
    relay.pump(&mut [&mut first]);
    let old = relay.store_at(shared, 900, junk(0)?);
    let overlap = relay.store_at(shared, 997, junk(1)?);
    // A live BLOB, with no walk running, raises and persists the mark.
    let live = relay.publish_at(shared, 1_000, junk(2)?);
    relay.pump(&mut [&mut first]);
    assert_eq!(relay.drain_delivered(first.conn), vec![live]);
    drop(first);

    let offline: Vec<[u8; 32]> = (0..2_500)
        .map(|i| Ok(relay.store_at(shared, 1_001 + u64::from(i / 3), junk(10 + i)?)))
        .collect::<Result<_, String>>()?;

    let mut restored = relay.party_with(signer, storage, clock);
    let (_, dropped_before) = restored.client.dropped_frame_counts();
    restored.client.resubscribe_all();
    relay.pump(&mut [&mut restored]);

    let counts = tally(&relay.drain_delivered(restored.conn));
    for id in &offline {
        assert_eq!(counts.get(id), Some(&1), "every offline blob arrives once");
    }
    assert_eq!(counts.get(&overlap), Some(&1), "the 5 s overlap is re-read");
    assert_eq!(counts.get(&live), Some(&1));
    assert_eq!(counts.get(&old), None, "nothing below the mark less 5 s");
    let (_, dropped_after) = restored.client.dropped_frame_counts();
    assert_eq!(
        dropped_after - dropped_before,
        2_502,
        "the client read every delivered blob"
    );
    Ok(())
}

/// A client with no mark walks from the first stored blob, and the walk
/// raises the mark when it ends: a second reconnect starts at the highest
/// `stored_at` the first walk read, less 5 s.
#[test]
fn a_finished_walk_raises_the_mark_the_next_walk_starts_from() -> Result<(), String> {
    let relay = Relay::new();
    let shared = context_routing_id(CTX);
    let mut party = relay.new_party(DID, 0);
    party
        .client
        .create_context(CTX)
        .map_err(|e| e.to_string())?;
    relay.pump(&mut [&mut party]);
    let early = relay.store_at(shared, 100, junk(0)?);
    let late = relay.store_at(shared, 200, junk(1)?);

    party.client.resubscribe_all();
    relay.pump(&mut [&mut party]);
    let first = tally(&relay.drain_delivered(party.conn));
    assert_eq!(
        (first.get(&early), first.get(&late)),
        (Some(&1), Some(&1)),
        "a client with no mark walks from the first stored blob"
    );

    let newer = relay.store_at(shared, 300, junk(2)?);
    party.client.resubscribe_all();
    relay.pump(&mut [&mut party]);
    let second = tally(&relay.drain_delivered(party.conn));
    assert_eq!(second.get(&newer), Some(&1));
    assert_eq!(
        second.get(&late),
        Some(&1),
        "the walk re-reads the 5 s below its mark of 200"
    );
    assert_eq!(second.get(&early), None, "100 is below the mark less 5 s");
    Ok(())
}

/// SCP-363: an `ERR` on a walk's second page ends that walk with
/// `CatchUpPageFailed` naming the routing ID, and the mark stays at the
/// first page's cursor, so the next walk starts 5 s below it and reads the
/// second page's blobs (§9.10.2, "The point it last read").
#[test]
fn a_node_error_mid_walk_names_the_routing_id_and_keeps_the_mark() -> Result<(), String> {
    let relay = Relay::new();
    let shared = context_routing_id(CTX);
    let mut party = relay.new_party(DID, 0);
    party
        .client
        .create_context(CTX)
        .map_err(|e| e.to_string())?;
    relay.pump(&mut [&mut party]);
    for i in 0..1_200 {
        let _ = relay.store_at(shared, 1_000 + u64::from(i), junk(i)?);
    }
    // Two routing IDs each take one first page; the shared one's second page
    // is the third QUERY.
    relay.fail_queries_after(party.conn, 2);
    party.client.resubscribe_all();

    let mut failure = None;
    while let Some(frame) = relay.next_frame(party.conn) {
        if let Err(e) = party.client.handle_relay_frame(&frame) {
            failure = Some(e);
        }
    }
    let Some(ClientError::CatchUpPageFailed {
        routing_id, page, ..
    }) = failure
    else {
        return Err(format!("expected CatchUpPageFailed, got {failure:?}"));
    };
    let hex = shared.iter().fold(String::new(), |mut out, byte| {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
        out
    });
    assert_eq!(routing_id, hex);
    assert_eq!(page, 1);
    let _ = relay.drain_delivered(party.conn);

    relay.fail_queries_after(party.conn, usize::MAX);
    party.client.resubscribe_all();
    relay.pump(&mut [&mut party]);
    assert_eq!(
        relay.drain_delivered(party.conn).len(),
        205,
        "the first page raised the mark to its cursor at 1,999, so the next walk \
         reads from 1,994 on: the second page and the 5 s overlap"
    );
    Ok(())
}

/// A walk whose second page fails, then a live `BLOB`, then a reconnect from
/// the persisted mark: every stored blob reaches the client once, apart from
/// the blobs of the 5 s below the first page's cursor that §9.10.2 re-reads,
/// and the live one, which the reconnect walk reads again. The live `BLOB`
/// arrived while the failed walk was owed, so it raised no mark past the
/// blobs the walk never read.
///
/// Without the owed walk, the live `BLOB` at 5,000 raises and persists the
/// mark, the reconnect walks from 4,995, and the second page's 200 blobs
/// never arrive.
#[test]
fn a_failed_walk_then_a_live_blob_loses_no_stored_blob() -> Result<(), String> {
    let relay = Relay::new();
    let storage: Arc<dyn Storage> = Arc::new(MemoryStorage::new());
    let signer = Arc::new(LocalSigner::active(DID));
    let clock: Arc<dyn Clock> = Arc::new(TestClock::new(SystemClock.now_secs()));
    let shared = context_routing_id(CTX);

    let mut first = relay.party_with(
        Arc::clone(&signer),
        Arc::clone(&storage),
        Arc::clone(&clock),
    );
    first
        .client
        .create_context(CTX)
        .map_err(|e| e.to_string())?;
    relay.pump(&mut [&mut first]);
    let stored: Vec<[u8; 32]> = (0..1_200)
        .map(|i| Ok(relay.store_at(shared, 1_000 + u64::from(i), junk(i)?)))
        .collect::<Result<_, String>>()?;

    // Two routing IDs each take one first page; the shared one's second page
    // is the third QUERY, and the node refuses it.
    relay.fail_queries_after(first.conn, 2);
    first.client.resubscribe_all();
    let mut failed = false;
    while let Some(frame) = relay.next_frame(first.conn) {
        failed |= matches!(
            first.client.handle_relay_frame(&frame),
            Err(ClientError::CatchUpPageFailed { page: 1, .. })
        );
    }
    assert!(failed, "the second page fails the walk");
    let mut delivered = relay.drain_delivered(first.conn);

    let live = relay.publish_at(shared, 5_000, junk(5_000)?);
    relay.pump(&mut [&mut first]);
    delivered.extend(relay.drain_delivered(first.conn));
    assert_eq!(delivered.last(), Some(&live), "the live BLOB is read");
    drop(first);

    let mut restored = relay.party_with(signer, storage, clock);
    restored.client.resubscribe_all();
    relay.pump(&mut [&mut restored]);
    delivered.extend(relay.drain_delivered(restored.conn));

    let counts = tally(&delivered);
    for (i, id) in stored.iter().enumerate() {
        // The first page's cursor is at 1,999, so the reconnect walk starts
        // after 1,994 and re-reads 1,995 to 1,999 (i 995 to 999).
        let expected = if (995..1_000).contains(&i) { 2 } else { 1 };
        assert_eq!(
            counts.get(id),
            Some(&expected),
            "stored blob {i} arrives {expected} time(s)"
        );
    }
    assert_eq!(
        counts.get(&live),
        Some(&2),
        "the live BLOB is read live and again by the reconnect walk"
    );
    Ok(())
}

/// A walk whose second page fails is walked again 30 s later while the
/// connection stays up, with no reconnect (`09-security-model.md` §9.10.2,
/// "The point it last read"): before 30 s no `QUERY` leaves, and at 30 s the
/// retried walk reads the second page's 200 blobs and the 5 s below the first
/// page's cursor.
///
/// Mutant: the client schedules no walk on a failed page; the timer runs
/// nothing and the second page's blobs never arrive.
#[test]
fn a_failed_walk_is_walked_again_after_the_retry_wait() -> Result<(), String> {
    let relay = Relay::new();
    let shared = context_routing_id(CTX);
    let timer = Arc::new(ManualTimer::default());
    let (conn, sink) = relay.connect();
    let client = ScpClient::new(ScpClientConfig {
        signer: Arc::new(LocalSigner::active(DID)),
        storage: Arc::new(MemoryStorage::new()),
        clock: Arc::new(TestClock::new(SystemClock.now_secs())),
        relay_sink: sink,
        node_sockets: Arc::new(NoNodeSockets),
        timer: Arc::clone(&timer) as Arc<dyn NodeListTimer>,
    })
    .map_err(|e| e.to_string())?;
    let mut party = Party { client, conn };
    party
        .client
        .create_context(CTX)
        .map_err(|e| e.to_string())?;
    relay.pump(&mut [&mut party]);
    for i in 0..1_200 {
        let _ = relay.store_at(shared, 1_000 + u64::from(i), junk(i)?);
    }
    // Two routing IDs each take one first page; the shared one's second page
    // is the third QUERY.
    relay.fail_queries_after(party.conn, 2);
    party.client.resubscribe_all();
    let mut failed = false;
    while let Some(frame) = relay.next_frame(party.conn) {
        failed |= matches!(
            party.client.handle_relay_frame(&frame),
            Err(ClientError::CatchUpPageFailed { page: 1, .. })
        );
    }
    assert!(failed, "the second page failed");
    let _ = relay.drain_delivered(party.conn);
    relay.fail_queries_after(party.conn, usize::MAX);

    timer.advance(Duration::from_secs(29));
    timer.run();
    relay.pump(&mut [&mut party]);
    assert!(
        relay.drain_delivered(party.conn).is_empty(),
        "no walk before the retry wait"
    );

    timer.advance(Duration::from_secs(1));
    timer.run();
    relay.pump(&mut [&mut party]);
    assert_eq!(
        relay.drain_delivered(party.conn).len(),
        205,
        "the retried walk reads from 1,994 on: the second page and the 5 s overlap"
    );
    Ok(())
}
