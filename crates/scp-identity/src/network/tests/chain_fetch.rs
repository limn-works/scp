//! The tree installer's fetch of held chains over a scripted node set
//! (`09-security-model.md` §9.7.1, "Where chain bytes come from"; SCP-403).

use std::time::Duration;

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
