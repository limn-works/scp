//! SCP-363: the in-browser client's reconnect catch-up walks each routing ID
//! by `QUERY` pages from its persisted read mark (`09-security-model.md`
//! §9.10.2, "The page walk" and "The point it last read"), over the relay mock,
//! which pages as the shipped node does and backfills only on a subscribe with
//! `since`.

mod common;

use std::collections::HashMap;
use std::sync::Arc;

use common::{Relay, RelayExt};
use scp_client::{ClientError, LocalSigner, MemoryStorage, Storage};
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
/// `CatchUpPageFailed` naming the routing ID, and the mark stays where it
/// was, so the next walk re-reads the first page's blobs.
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
        1_200,
        "the failed walk raised no mark, so the next walk reads every blob again"
    );
    Ok(())
}
