//! SCP-007: the publisher's store records, their retention and caps, and
//! the page fold's memory bound (`03-identity.md` §3.10.5).

use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};

use scp_kel::constants::MAX_RETAINED_BYTES;
use scp_protocol::node::{PageBlob, PageQuery, encode_key_event_frame};
use scp_protocol::test_kel::{TestResult, incept};

use super::*;

fn url(name: &str) -> TestResult<NodeUrl> {
    Ok(NodeUrl::new(&format!("wss://{name}.example/scp/v1"))?)
}

/// A stored record round-trips, and a count that disagrees with the
/// length, an unknown version and a count past the cap are refused.
///
/// Mutant: skip the length check.
#[test]
fn store_rows_round_trip() {
    let rows = vec![[1; 32], [2; 32]];
    let bytes = encode_rows(&rows);
    assert_eq!(decode_rows::<32>(&bytes, 8), Some(rows));
    assert_eq!(decode_rows::<32>(&bytes[..bytes.len() - 1], 8), None);
    assert_eq!(decode_rows::<32>(&bytes, 1), None);
    let mut other = bytes;
    other[0] = 2;
    assert_eq!(decode_rows::<32>(&other, 8), None);

    let refusal = Refusal {
        entry: [3; 32],
        key: [4; 32],
        at: 1_234,
    };
    assert_eq!(Refusal::from_row(&refusal.row()), refusal);
}

/// A refusal holds for seven days and then drops, so the frame goes to
/// that entry once more.
///
/// Mutant: keep refusals forever.
#[test]
fn a_refusal_expires_after_the_retention() {
    let at = 1_000_000;
    let refusal = Refusal {
        entry: [1; 32],
        key: [2; 32],
        at,
    };
    assert!(refusal.live(at + NON_CONFORMING_RETENTION_SECS - 1));
    assert!(!refusal.live(at + NON_CONFORMING_RETENTION_SECS));
    let kept = merge_refusals(vec![refusal], &[], at + NON_CONFORMING_RETENTION_SECS);
    assert_eq!(kept, [] as [crate::network::publish::Refusal; 0]);
}

/// One entry recording more than `MAX_REFUSALS_PER_ENTRY` refusals drops
/// its own oldest and none of another entry's.
///
/// Mutant: one FIFO across every entry of the identity.
#[test]
fn one_entry_cannot_evict_another_entrys_refusals() -> TestResult {
    let (loud, quiet) = (entry_hash(&url("loud")?), entry_hash(&url("quiet")?));
    let now = 5_000;
    let quiet_refusal = Refusal {
        entry: quiet,
        key: [0xee; 32],
        at: now,
    };
    let mut held = vec![quiet_refusal];
    for n in 0..=MAX_REFUSALS_PER_ENTRY {
        let mut key = [0; 32];
        key[..8].copy_from_slice(&(n as u64).to_be_bytes());
        held = merge_refusals(
            held,
            &[Refusal {
                entry: loud,
                key,
                at: now,
            }],
            now,
        );
    }
    assert!(held.contains(&quiet_refusal));
    let of_loud: Vec<&Refusal> = held.iter().filter(|kept| kept.entry == loud).collect();
    assert_eq!(of_loud.len(), MAX_REFUSALS_PER_ENTRY);
    assert!(of_loud.iter().all(|kept| kept.key[..8] != [0; 8]));
    Ok(())
}

/// A node that serves to R9's fetch bound, each page one of the chain's
/// frames and one blob of `MAX_BLOB_SIZE` bytes. Every page is built when
/// asked for and dropped once the walk folded it.
struct Flood {
    frame: Vec<u8>,
    filler: usize,
    pages: AtomicU64,
}

impl NodeListSource for Flood {
    type Error = &'static str;

    fn query_page(
        &self,
        _url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, &'static str>> + Send {
        let after = query.after.map_or(0, |(stored_at, _)| stored_at);
        self.pages.fetch_add(1, Ordering::Relaxed);
        let blob = |stored_at: u64, blob: Vec<u8>| {
            let mut blob_id = [0; 32];
            blob_id[..8].copy_from_slice(&stored_at.to_be_bytes());
            PageBlob {
                blob_id,
                stored_at,
                blob,
            }
        };
        std::future::ready(Ok(vec![
            blob(after + 1, self.frame.clone()),
            blob(after + 2, vec![0x5a; self.filler]),
        ]))
    }
}

/// The publisher's walk of a node that serves to `MAX_RETAINED_BYTES`
/// keeps no blob, and its held set holds the chain's digests and nothing
/// else: one entry costs the chain, 32 bytes per event, whatever it serves
/// (§3.10.5).
///
/// Mutant: feed the walk with `PageWalk::feed`, which keeps every blob.
#[tokio::test]
async fn the_fold_keeps_no_served_blob() -> TestResult {
    let log = incept(0x31, 0x32, 0x33)?.rotate(0x41)?.rotate(0x42)?;
    let units: Vec<&[u8]> = log.units().iter().map(Vec::as_slice).collect();
    let digests = chain_digests(&units)?;
    let own: HashSet<[u8; 32]> = digests.iter().copied().collect();
    let flood = Flood {
        frame: encode_key_event_frame(&log.identifier, 0, &units)?,
        filler: scp_protocol::envelope::did_record::MAX_BLOB_SIZE,
        pages: AtomicU64::new(0),
    };
    let mut held = HashSet::new();
    let walk = fold_walk(
        &flood,
        &url("flood")?,
        [7; 32],
        Duration::from_secs(30),
        |blob| held.extend(own_digests_in(&log.identifier, blob, &own)),
    )
    .await;
    assert_eq!(walk.exhaustion, SourceExhaustion::StoppedAtFetchBound);
    assert_eq!(walk.blobs, [] as [Vec<u8>; 0]);
    assert_eq!(held, own);
    // The walk also charges each blob a cursor cost under 64 bytes, so a
    // page costs at most `page_bytes + 128` of the bound.
    let page_bytes = u64::try_from(flood.frame.len() + flood.filler)?;
    assert!(
        flood.pages.load(Ordering::Relaxed) * (page_bytes + 128) > u64::from(MAX_RETAINED_BYTES)
    );
    Ok(())
}
