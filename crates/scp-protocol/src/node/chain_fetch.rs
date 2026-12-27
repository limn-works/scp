//! The keep rule a tree installer applies to the key-event frames nodes
//! serve it.
//!
//! The rule is `09-security-model.md` §9.7.1, "Verification (MUST): a
//! member that installs a tree it did not build", item 2 "Fetching".
//! An installer fetches the chain of each held position back to inception
//! by the digests the recorded position names: each head, each `presented`
//! tip, and, for a Contested position, the fork point its branch frames
//! name. [`ChainFetch`] holds one [`HeldTip`] per such digest. It is fed
//! what one node served at one identity's routing id, and from those
//! frames keeps an event only when its digest is the tip, or is the
//! predecessor digest an already kept event names. Every other event is
//! ignored, events beyond a recorded `seq` included, so a node that pads
//! its answer changes nothing. The kept events, every served copy of each,
//! then run §9.7.4.2's check order through [`scp_kel::validate_entry`].
//!
//! Each node's answer is judged alone, and the first node whose kept events
//! form a valid chain to the tip completes it. A node whose events do not
//! reach the tip, or fail the check order, costs one fetch: the tip stays
//! open and the installer asks another node. Bytes from two nodes are never
//! joined into one chain, so no node can poison another's answer.
//!
//! This module is pure: it reads no clock and calls no node. The native
//! driver that walks nodes until the Welcome's blob TTL ends is
//! `scp_identity::network::fetch_held_chains`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use scp_did::{Identifier, NodeUrl};
use scp_kel::{EntryVerdict, RoutingKind, ValidatedChain, routing_id, validate_entry};

use super::PageWalk;
use super::key_events::decode_key_event_frame;

/// One digest whose chain an installer fetches back to inception: a
/// recorded head or `presented` tip, or a Contested position's fork point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HeldTip {
    /// The identity.
    pub identifier: Identifier,
    /// The tip's sequence.
    pub seq: u64,
    /// The tip's preimage digest (§9.7.4.2 R9).
    pub event_digest: [u8; 32],
}

/// How the fetch of one tip stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TipFetch {
    /// A node served a chain that reaches the tip and passes the check
    /// order.
    Complete(Arc<ValidatedChain>),
    /// Every node that served events reaching the tip served a chain that
    /// fails the check order.
    Invalid,
    /// No node served events that reach the tip.
    Missing,
}

/// What one node's answer for one identity did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedVerdict {
    /// Every tip of the identity is complete.
    Complete,
    /// Some tip of the identity is still open, and this node served no chain
    /// that failed the check order.
    Progress,
    /// This node served events reaching a tip whose chain fails the check
    /// order, so the tip stays open and costs this node's fetch.
    DigestMismatch,
}

/// The chains an installer fetched, one [`TipFetch`] per [`HeldTip`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FetchedChains {
    tips: BTreeMap<HeldTip, TipFetch>,
    peak_open_walks: usize,
    largest_walk_bytes: u64,
}

impl FetchedChains {
    /// How the fetch of `tip` stands; [`TipFetch::Missing`] for a tip the
    /// fetch was never asked for.
    #[must_use]
    pub fn get(&self, tip: &HeldTip) -> TipFetch {
        self.tips.get(tip).cloned().unwrap_or(TipFetch::Missing)
    }

    /// Whether every tip is complete.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.tips
            .values()
            .all(|fetch| matches!(fetch, TipFetch::Complete(_)))
    }

    /// The most walks the fetch had open at once: every walk
    /// [`ChainFetch::walk`] opened that [`ChainFetch::take`] had not yet
    /// closed. A walk holds every blob it read until it is taken, so the
    /// fetched bytes held at once are at most this many walks' bytes; one
    /// install holds one walk (`09-security-model.md` §9.7.4.2 R9, "The
    /// fetch bound").
    #[must_use]
    pub const fn peak_open_walks(&self) -> usize {
        self.peak_open_walks
    }

    /// The most bytes one taken walk held, its blobs' lengths summed, at
    /// most `MAX_RETAINED_BYTES` by the walk's own fetch bound.
    #[must_use]
    pub const fn largest_walk_bytes(&self) -> u64 {
        self.largest_walk_bytes
    }
}

/// One identity's walk of one node's key-event routing id. Only
/// [`ChainFetch::walk`] opens one and only [`ChainFetch::take`] reads its
/// blobs, so the fetch sees every walk a driver holds open.
#[derive(Debug)]
pub struct ChainWalk<E> {
    identifier: Identifier,
    walk: PageWalk<E>,
}

impl<E> ChainWalk<E> {
    /// The identity walked.
    #[must_use]
    pub const fn identifier(&self) -> &Identifier {
        &self.identifier
    }

    /// The page walk, for a driver to send its queries and feed its pages.
    pub const fn pages(&mut self) -> &mut PageWalk<E> {
        &mut self.walk
    }
}

/// The bytes of `blobs`, as a node served them.
fn served_bytes(blobs: &[Vec<u8>]) -> u64 {
    blobs.iter().fold(0_u64, |total, blob| {
        total.saturating_add(u64::try_from(blob.len()).unwrap_or(u64::MAX))
    })
}

/// The fetch in progress: each held tip, its state, and the identities
/// whose routing ids still need asking.
#[derive(Debug, Clone)]
pub struct ChainFetch {
    tips: BTreeMap<HeldTip, TipFetch>,
    /// The walks [`Self::walk`] opened that [`Self::take`] has not closed.
    open_walks: usize,
    peak_open_walks: usize,
    largest_walk_bytes: u64,
}

impl ChainFetch {
    /// A fetch of the chains through `tips`, each open. A tip repeated is
    /// fetched once.
    #[must_use]
    pub fn new(tips: &[HeldTip]) -> Self {
        Self {
            tips: tips.iter().map(|tip| (*tip, TipFetch::Missing)).collect(),
            open_walks: 0,
            peak_open_walks: 0,
            largest_walk_bytes: 0,
        }
    }

    /// Each identity with an open tip, and its key-event routing id
    /// (§9.10.12, `scp:did:`), in ascending identifier order.
    #[must_use]
    pub fn routing_ids(&self) -> Vec<(Identifier, [u8; 32])> {
        let open: BTreeSet<Identifier> = self
            .tips
            .iter()
            .filter(|(_, fetch)| !matches!(fetch, TipFetch::Complete(_)))
            .map(|(tip, _)| tip.identifier)
            .collect();
        open.into_iter()
            .map(|identifier| (identifier, routing_id(RoutingKind::KeyEvents, &identifier)))
            .collect()
    }

    /// Whether every tip is complete.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.tips
            .values()
            .all(|fetch| matches!(fetch, TipFetch::Complete(_)))
    }

    /// Opens the walk of `identifier`'s key-event routing id at `url`,
    /// under the fetch bound `MAX_RETAINED_BYTES`. The walk counts as open,
    /// holding what it reads, until [`Self::take`] closes it.
    pub fn walk<E>(&mut self, url: NodeUrl, identifier: Identifier) -> ChainWalk<E> {
        self.open_walks = self.open_walks.saturating_add(1);
        self.peak_open_walks = self.peak_open_walks.max(self.open_walks);
        ChainWalk {
            identifier,
            walk: PageWalk::new(url, routing_id(RoutingKind::KeyEvents, &identifier)),
        }
    }

    /// Closes `walk`: completes each open tip of its identity whose chain
    /// the blobs it read alone hold, then drops those blobs.
    pub fn take<E>(&mut self, walk: ChainWalk<E>) -> FeedVerdict {
        self.open_walks = self.open_walks.saturating_sub(1);
        let read = walk.walk.finish();
        self.largest_walk_bytes = self.largest_walk_bytes.max(served_bytes(&read.blobs));
        self.feed(&walk.identifier, &read.blobs)
    }

    /// Takes the blobs one node served at `identifier`'s routing id, and
    /// completes each open tip of `identifier` whose chain those blobs alone
    /// hold. A blob that is no key-event frame of `identifier` is ignored.
    pub(crate) fn feed(&mut self, identifier: &Identifier, blobs: &[Vec<u8>]) -> FeedVerdict {
        let open: Vec<HeldTip> = self
            .tips
            .iter()
            .filter(|(tip, fetch)| {
                tip.identifier == *identifier && !matches!(fetch, TipFetch::Complete(_))
            })
            .map(|(tip, _)| *tip)
            .collect();
        let Some(highest) = open.iter().map(|tip| tip.seq).max() else {
            return FeedVerdict::Complete;
        };
        let served = Served::read(identifier, blobs, highest);
        let mut mismatch = false;
        for tip in open {
            let Some(units) = served.walk(&tip) else {
                continue;
            };
            if let Some(chain) = chain_through(identifier, &units, &tip) {
                self.tips.insert(tip, TipFetch::Complete(Arc::new(chain)));
            } else {
                mismatch = true;
                self.tips.insert(tip, TipFetch::Invalid);
            }
        }
        if self.tips.iter().all(|(tip, fetch)| {
            tip.identifier != *identifier || matches!(fetch, TipFetch::Complete(_))
        }) {
            FeedVerdict::Complete
        } else if mismatch {
            FeedVerdict::DigestMismatch
        } else {
            FeedVerdict::Progress
        }
    }

    /// The chains fetched, each tip's state as the last node left it.
    #[must_use]
    pub fn finish(self) -> FetchedChains {
        FetchedChains {
            tips: self.tips,
            peak_open_walks: self.peak_open_walks,
            largest_walk_bytes: self.largest_walk_bytes,
        }
    }
}

/// One event a node served: its sequence, its predecessor digest, and
/// every copy's unit.
struct ServedEvent<'b> {
    sequence: u64,
    predecessor: [u8; 32],
    copies: Vec<&'b [u8]>,
}

/// The events one node served for one identity, by preimage digest, at or
/// below the highest open tip's `seq`.
struct Served<'b> {
    events: BTreeMap<[u8; 32], ServedEvent<'b>>,
}

impl<'b> Served<'b> {
    /// Reads `blobs` as key-event frames of `identifier`, keeping no event
    /// whose sequence passes `highest`.
    fn read(identifier: &Identifier, blobs: &'b [Vec<u8>], highest: u64) -> Self {
        let mut events: BTreeMap<[u8; 32], ServedEvent<'b>> = BTreeMap::new();
        for blob in blobs {
            let Ok(frame) = decode_key_event_frame(blob) else {
                continue;
            };
            if frame.identifier() != *identifier {
                continue;
            }
            for event in frame.events() {
                if event.sequence() > highest {
                    continue;
                }
                let served = events.entry(event.digest()).or_insert_with(|| ServedEvent {
                    sequence: event.sequence(),
                    predecessor: *event.predecessor(),
                    copies: Vec::new(),
                });
                // A digest binds the signed preimage, so every copy names
                // the same sequence and predecessor; copies differ only in
                // their signature fields, which the check order merges.
                if served.sequence == event.sequence() && !served.copies.contains(&event.unit()) {
                    served.copies.push(event.unit());
                }
            }
        }
        Self { events }
    }

    /// The keep rule: from `tip`, each event by digest and then its
    /// predecessor, down to sequence zero. `None` when the node served no
    /// event at some digest the walk needs, or at a sequence other than the
    /// one the walk expects there.
    fn walk(&self, tip: &HeldTip) -> Option<Vec<&'b [u8]>> {
        let mut units = Vec::new();
        let mut digest = tip.event_digest;
        let mut sequence = tip.seq;
        loop {
            let event = self.events.get(&digest)?;
            if event.sequence != sequence {
                return None;
            }
            units.extend(event.copies.iter().copied());
            if sequence == 0 {
                return Some(units);
            }
            digest = event.predecessor;
            sequence -= 1;
        }
    }
}

/// The valid chain through `tip` that `units` form, or `None` when they
/// fail the check order or form no chain through it.
fn chain_through(
    identifier: &Identifier,
    units: &[&[u8]],
    tip: &HeldTip,
) -> Option<ValidatedChain> {
    let EntryVerdict::Valid { chains } = validate_entry(identifier, units).verdict else {
        return None;
    };
    chains
        .iter()
        .find(|chain| chain.digest_at(tip.seq) == Some(tip.event_digest))
        .and_then(|chain| chain.prefix(tip.seq))
        .filter(|chain| chain.head_digest() == tip.event_digest)
}

#[cfg(test)]
mod tests;
