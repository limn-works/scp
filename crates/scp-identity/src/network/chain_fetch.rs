//! The tree installer's fetch of held chains (`09-security-model.md`
//! §9.7.1, "Where chain bytes come from"): each open tip's identity read at
//! its key-event routing id from the nodes of the accepted node list, one
//! node at a time in ascending byte order of URL, until every tip is
//! complete or the Welcome's TTL ends.
//!
//! The keep rule and the check order are the wasm-safe core in
//! `scp_protocol::node::chain_fetch`; this module performs the I/O around
//! it. It reads no service record and resolves no identity.

use scp_did::NodeUrl;
use scp_protocol::node::NodeListSource;
use scp_protocol::node::chain_fetch::{ChainFetch, FeedVerdict, FetchedChains};
use tokio::time::Instant;

use super::NodeNetwork;
use super::resolve::{SOURCE_DEADLINE, WALK_DEADLINE, distinct, drive};

/// Fetches the chains `fetch` holds open from `urls`, each once in ascending
/// byte order of its canonical text, and returns at `deadline` or as soon
/// as every tip is complete.
///
/// Each node is asked at the routing id of every identity with an open tip,
/// one identity at a time: one walk's answer goes to the core, which keeps
/// no event past a recorded `seq` and completes a tip only from one node's
/// events, and is dropped before the next walk starts, so the fetch holds
/// at most one walk's bound, `MAX_RETAINED_BYTES`, beyond the verified
/// chains it keeps, whatever the number of identities. Each node has one
/// walk deadline per round across all its walks, so a slow or silent node
/// costs one budget per round (`09-security-model.md` §9.7.4.2 R9, "The
/// fetch bound"). A node
/// that serves a forged event under a recorded digest costs only its own
/// answer: the next node is asked. Once every node was asked and a tip is
/// still open, the round repeats after the source deadline, so a node that
/// comes back before `deadline` is read.
///
/// The result is incomplete only when `deadline` passed with a tip open,
/// so a caller reads the end of the Welcome's TTL from
/// [`FetchedChains::is_complete`].
pub async fn fetch_held_chains<C>(
    client: &C,
    urls: &[NodeUrl],
    mut fetch: ChainFetch,
    deadline: Instant,
) -> FetchedChains
where
    C: NodeListSource + Sync,
    C::Error: Send,
{
    let urls = distinct(urls.iter().cloned());
    if tokio::time::timeout_at(deadline, rounds(client, &urls, &mut fetch))
        .await
        .is_err()
    {
        tracing::warn!(
            open = fetch.routing_ids().len(),
            "the Welcome's TTL ended with held chains no node served"
        );
    }
    fetch.finish()
}

/// Asks every node in `urls`, in order, until `fetch` is complete, pausing
/// [`SOURCE_DEADLINE`] between rounds. Returns only when `fetch` is
/// complete; its caller bounds it by the TTL.
async fn rounds<C>(client: &C, urls: &[NodeUrl], fetch: &mut ChainFetch)
where
    C: NodeListSource + Sync,
    C::Error: Send,
{
    loop {
        for url in urls {
            if fetch.is_complete() {
                return;
            }
            ask(client, url, fetch).await;
        }
        if fetch.is_complete() {
            return;
        }
        tokio::time::sleep(SOURCE_DEADLINE).await;
    }
}

/// One node's answer at every routing id `fetch` still needs, one routing
/// id at a time: each walk's blobs are fed to `fetch` and dropped before the
/// next walk starts. The node has one [`WALK_DEADLINE`] budget for the
/// round, from its first QUERY, spent across every identity's walk; the
/// identities it has not completed when the budget ends stay open for the
/// next node (`09-security-model.md` §9.7.4.2 R9, "The fetch bound").
async fn ask<C>(client: &C, url: &NodeUrl, fetch: &mut ChainFetch)
where
    C: NodeListSource + Sync,
    C::Error: Send,
{
    let budget_end = Instant::now() + WALK_DEADLINE;
    for (identifier, _) in fetch.routing_ids() {
        let mut walk = fetch.walk::<C::Error>(url.clone(), identifier);
        let spent = tokio::time::timeout_at(budget_end, drive(client, vec![walk.pages()]))
            .await
            .is_err();
        if spent {
            walk.pages().stop_at_walk_deadline();
        }
        if fetch.take(walk) == FeedVerdict::DigestMismatch {
            tracing::warn!(
                url = url.as_str(),
                identifier = %identifier,
                "a node served a chain under a recorded digest that fails the check order"
            );
        }
        if spent {
            tracing::warn!(
                url = url.as_str(),
                "a node spent its walk budget for the round; its open identities go to the next node"
            );
            return;
        }
    }
}

impl<S, C> NodeNetwork<S, C>
where
    S: Sync,
    C: NodeListSource + Send + Sync,
    C::Error: Send,
{
    /// [`fetch_held_chains`] over the nodes of the list this network
    /// accepted. A network holding no list asks no node, so every tip stays
    /// open until `deadline`.
    pub async fn fetch_held_chains(&self, fetch: ChainFetch, deadline: Instant) -> FetchedChains {
        let urls = self
            .adopted_list()
            .map(|list| list.urls().to_vec())
            .unwrap_or_default();
        fetch_held_chains(&self.client, &urls, fetch, deadline).await
    }
}
