//! The tree installer's fetch of held chains over a scripted node set
//! (`09-security-model.md` §9.7.1, "Where chain bytes come from"; SCP-403).

use std::sync::Mutex;
use std::time::Duration;

use scp_kel::constants::MAX_RETAINED_BYTES;
use scp_protocol::node::chain_fetch::{ChainFetch, HeldTip, TipFetch};
use tokio::time::Instant;

use super::super::chain_fetch::fetch_held_chains;
use super::super::resolve::SOURCE_DEADLINE;
use super::*;

const NODE_A: &str = "wss://a.example.com/scp/v1";
const NODE_B: &str = "wss://b.example.com/scp/v1";

/// X's log through three `KeyState`s.
fn log() -> TestResult<Identity> {
    incept(1, 2, 3)?.rotate(10)?.rotate(11)?.rotate(12)
}

/// The tip at `identity`'s head.
fn head(identity: &Identity) -> TestResult<HeldTip> {
    Ok(HeldTip {
        identifier: identity.identifier,
        seq: u64::try_from(identity.units().len())?
            .checked_sub(1)
            .ok_or("an empty log")?,
        event_digest: identity.head,
    })
}

/// `identity`'s whole log in one frame, its last byte changed when
/// `forged`, so its last event's signature no longer verifies.
fn whole(identity: &Identity, forged: bool) -> TestResult<Vec<u8>> {
    let units: Vec<&[u8]> = identity.units().iter().map(Vec::as_slice).collect();
    let mut frame = encode_key_event_frame(&identity.identifier, 0, &units)?;
    if forged {
        let last = frame.last_mut().ok_or("an empty frame")?;
        *last ^= 0x01;
    }
    Ok(frame)
}

fn url(text: &str) -> TestResult<NodeUrl> {
    Ok(NodeUrl::new(text)?)
}

/// A node that serves a forged event under the recorded digest costs only
/// its own answer: the fetch asks the next node, given in any order, and
/// completes from it.
#[tokio::test(start_paused = true)]
async fn a_forged_chain_at_one_node_completes_from_the_next() -> TestResult {
    let x = log()?;
    let tip = head(&x)?;
    let source = Source::default();
    let routing = routing_id(RoutingKind::KeyEvents, &x.identifier);
    source.serve(NODE_A, routing, whole(&x, true)?);
    source.serve(NODE_B, routing, whole(&x, false)?);
    let deadline = Instant::now() + Duration::from_secs(600);
    let fetched = fetch_held_chains(
        &source,
        &[url(NODE_B)?, url(NODE_A)?],
        ChainFetch::new(&[tip]),
        deadline,
    )
    .await;
    assert!(fetched.is_complete());
    assert!(
        matches!(fetched.get(&tip), TipFetch::Complete(chain) if chain.head_digest() == x.head)
    );
    assert!(Instant::now() < deadline, "the fetch ran to its deadline");
    // A, the forging node, sorts first and is asked first; B is asked after
    // it, so the tip completed from B only because A's answer cost A alone.
    let asked = source.asked_urls();
    let first_b = asked.iter().position(|at| at == NODE_B);
    assert_eq!(asked.first().map(String::as_str), Some(NODE_A), "{asked:?}");
    assert!(
        first_b.is_some(),
        "the honest node was never asked: {asked:?}"
    );
    Ok(())
}

/// Nodes are asked in ascending byte order of URL, and the fetch stops at
/// the first node that completes it: the slow node that sorts last is never
/// waited on.
#[tokio::test(start_paused = true)]
async fn nodes_are_asked_in_ascending_url_order() -> TestResult {
    let x = log()?;
    let tip = head(&x)?;
    let source = Source::default();
    let routing = routing_id(RoutingKind::KeyEvents, &x.identifier);
    source.serve(NODE_A, routing, whole(&x, false)?);
    source.serve(NODE_B, routing, whole(&x, false)?);
    source.delay(NODE_B, Duration::from_secs(3_600));
    let started = Instant::now();
    let fetched = fetch_held_chains(
        &source,
        &[url(NODE_B)?, url(NODE_A)?],
        ChainFetch::new(&[tip]),
        started + Duration::from_secs(7_200),
    )
    .await;
    assert!(fetched.is_complete());
    assert!(
        started.elapsed() < SOURCE_DEADLINE,
        "the fetch waited on the later node"
    );
    Ok(())
}

/// A chain no node serves keeps the fetch asking, round after round, until
/// the deadline, and only then returns incomplete; the tip stays missing.
#[tokio::test(start_paused = true)]
async fn an_unserved_chain_is_incomplete_only_at_the_deadline() -> TestResult {
    let x = log()?;
    let tip = head(&x)?;
    let source = Source::default();
    let started = Instant::now();
    let ttl = SOURCE_DEADLINE * 3;
    let fetched = fetch_held_chains(
        &source,
        &[url(NODE_A)?],
        ChainFetch::new(&[tip]),
        started + ttl,
    )
    .await;
    assert!(!fetched.is_complete());
    assert_eq!(fetched.get(&tip), TipFetch::Missing);
    assert!(
        started.elapsed() >= ttl,
        "the fetch returned before the deadline"
    );
    let routing = routing_id(RoutingKind::KeyEvents, &x.identifier);
    assert!(source.queries_at(routing) >= 3, "the fetch did not retry");
    Ok(())
}

/// A fetch with every tip complete, or none, asks no node.
#[tokio::test(start_paused = true)]
async fn a_fetch_with_no_tip_asks_no_node() -> TestResult {
    let x = log()?;
    let source = Source::default();
    let fetched = fetch_held_chains(
        &source,
        &[url(NODE_A)?],
        ChainFetch::new(&[]),
        Instant::now() + Duration::from_secs(60),
    )
    .await;
    assert!(fetched.is_complete());
    assert_eq!(
        source.queries_at(routing_id(RoutingKind::KeyEvents, &x.identifier)),
        0
    );
    Ok(())
}

/// Each page a [`Flood`] serves: one blob of this many zero bytes.
const FLOOD_BLOB: usize = 8 * 1024 * 1024;

/// A node that answers every QUERY at every routing id with one blob of
/// [`FLOOD_BLOB`] zero bytes under a cursor past the query's, so each walk
/// runs until it stops at the fetch bound, `MAX_RETAINED_BYTES`. Its blobs
/// are no key-event frame, so no tip completes.
#[derive(Default)]
struct Flood {
    /// The routing id of every QUERY, in order.
    queried: Mutex<Vec<[u8; 32]>>,
}

impl NodeListSource for Flood {
    type Error = &'static str;

    fn query_page(
        &self,
        _url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, &'static str>> + Send {
        self.queried
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(query.routing_id);
        let stored_at = query.after.map_or(0, |(at, _)| at.saturating_add(1));
        let page = vec![PageBlob {
            blob_id: [0; 32],
            stored_at,
            blob: vec![0; FLOOD_BLOB],
        }];
        async move { Ok(page) }
    }
}

/// One node that answers two identities each with a walk at the fetch
/// bound: the fetch walks them one at a time and drops each walk's bytes
/// before the next, so its own accounting peaks at one walk's bytes, never
/// two (`09-security-model.md` §9.7.4.2 R9, "The fetch bound").
#[tokio::test(start_paused = true)]
async fn an_install_holds_one_walks_bound_whatever_the_identities() -> TestResult {
    let x = log()?;
    let y = incept(4, 5, 6)?.rotate(13)?;
    let flood = Flood::default();
    let fetched = fetch_held_chains(
        &flood,
        &[url(NODE_A)?],
        ChainFetch::new(&[head(&x)?, head(&y)?]),
        Instant::now() + Duration::from_secs(1),
    )
    .await;
    assert!(!fetched.is_complete());
    let queried = flood
        .queried
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    for identity in [&x, &y] {
        let routing = routing_id(RoutingKind::KeyEvents, &identity.identifier);
        assert!(
            queried.contains(&routing),
            "{} was never walked",
            identity.identifier
        );
    }
    let bound = u64::from(MAX_RETAINED_BYTES);
    let blob = u64::try_from(FLOOD_BLOB)?;
    let peak = fetched.peak_held_bytes();
    // One walk read to the bound: it keeps every blob but the one that
    // crossed it.
    assert!(peak >= bound - blob, "no walk reached the bound: {peak}");
    assert!(
        peak <= bound,
        "the fetch held more than one walk's bound: {peak}"
    );
    Ok(())
}
