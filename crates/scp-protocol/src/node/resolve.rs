//! The settlement of one identity resolution over nodes (`03-identity.md`
//! §3.10.4, §3.10.10; `09-security-model.md` §9.7.4.2 R2, R3, R8, R9, R11,
//! R12, R14).
//!
//! The module performs no I/O and holds no async function, so it compiles
//! for `wasm32-unknown-unknown`. [`ResolutionQuery::walks`] opens one
//! [`PageWalk`] per node the resolution queries, as one [`Walks`]; the caller
//! drives each walk through its [`super::NodeListSource`], every walk at once
//! (§3.10.4 step 2), and hands the [`Walks`] whole to
//! [`ResolutionQuery::settle`], which finishes every walk, decodes the
//! frames, classifies under [`scp_kel::classify`], and assembles the
//! [`ResolutionOutcome`]. The caller persists [`Settled::retention`]
//! before it acts on the outcome (§9.7.4.2 R14).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::SystemTime;

use scp_did::{Identifier, NodeUrl};
use scp_kel::constants::FIRST_CONTACT_FLOOR;
use scp_kel::{
    ClassifyError, EntryVerdict, InconclusiveCause, ResolutionInput, ResolutionVerdict,
    ResolvedState, RetentionSet, RoutingKind, SourceExhaustion, SourceRead, classify, routing_id,
    validate_entry,
};
use sha2::{Digest, Sha256};

use super::accept::{PageWalk, SourceWalk};
use super::key_events::units_of;

/// How a party came to hold the head it adopted (`09-security-model.md`
/// §9.7.4.2 definitions, "Head provenance").
///
/// An SDK binding that exports the type MUST carry the type name and both
/// variant names verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeadProvenance {
    /// The resolution that adopted the head met R11's first-contact floor.
    FloorRead,
    /// The resolution that adopted the head did not meet that floor.
    SingleNode,
}

/// What a resolution learned about its sources (`03-identity.md` §3.10.10).
///
/// Each list holds distinct canonical URLs, each once, in ascending byte
/// order of its canonical text. `exhausted` holds only the URLs R11's
/// first-contact floor counts; `nodes_reached` and `unexhausted` hold every
/// queried URL that answered, listed or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionSources {
    /// The node URLs the resolver reached: each queried source that
    /// answered a page, listed or not.
    pub nodes_reached: Vec<NodeUrl>,
    /// The listed URLs the resolver read to exhaustion and that served a
    /// valid chain. R11's floor counts the distinct entries here, so a node
    /// the verifier runs is never one of them.
    pub exhausted: Vec<NodeUrl>,
    /// The nodes the resolver reached and did not read to exhaustion, listed
    /// or not: a walk that stopped at R9's fetch bound, and one that failed
    /// after it answered a page. R11's floor counts none of them.
    pub unexhausted: Vec<NodeUrl>,
    /// The record the party assigned for the head it adopted.
    pub head_provenance: HeadProvenance,
}

/// One resolution's result (`03-identity.md` §3.10.10).
///
/// It holds one of R14's six verdicts, the key state a `Confirmed` or
/// `Adopted` verdict accepts, the sources, R9's residue, and every branch
/// head the resolver did not adopt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionOutcome {
    /// R14's verdict.
    pub verdict: ResolutionVerdict,
    /// Present on `Confirmed` and `Adopted`, absent on every other verdict.
    pub key_state: Option<ResolvedState>,
    /// What the resolution learned about its sources.
    pub sources: ResolutionSources,
    /// The candidates this resolution could not retain under R9's bounds;
    /// it equals `Contested`'s `residue` where the verdict is `Contested`.
    pub residue: u32,
    /// The head digest of each valid branch the resolver retains under R9
    /// and did not adopt, in ascending byte order (`09-security-model.md`
    /// §9.7.4.3). Outside the tied chains of a `Contested` verdict, a branch
    /// that only an unexhausted source served has no head here, because R9
    /// retains no such chain (§9.7.4.2 R9), and `sources.unexhausted` names
    /// that source.
    pub unadopted_heads: Vec<[u8; 32]>,
}

/// The nodes one resolution of `identifier` queries, and the sets R11's
/// floor reads (`03-identity.md` §3.10.1, §3.10.2, §3.10.4).
///
/// Every field is required. A set the caller has nothing for is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionQuery {
    /// The identifier resolved.
    pub identifier: Identifier,
    /// The URLs of the node list the verifier accepted
    /// (`09-security-model.md` §9.6.3). The floor counts only these.
    pub listed: HashSet<NodeUrl>,
    /// The fallback set (`09-security-model.md` §9.7.4.2 definitions),
    /// queried together with `own`.
    pub fallback: Vec<NodeUrl>,
    /// The `SCPNode` URLs of the identity's adopted service record; empty
    /// where the service-record read returned anything but `Adopted`
    /// (§3.10.4 step 2).
    pub own: Vec<NodeUrl>,
    /// The bootstrap URLs §3.10.2 adds for an operator of the node-list
    /// context; empty for every other identity. A bootstrap URL that is also
    /// an entry of the accepted list counts as that entry (§3.10.2), and
    /// every other bootstrap URL counts toward no floor.
    pub bootstrap: Vec<NodeUrl>,
    /// The URLs of the nodes this verifier runs. A read at one of them feeds
    /// R6's ranking and counts toward no floor (§9.7.4.2 R11).
    pub verifier_runs: HashSet<NodeUrl>,
}

/// The outcome, and the retention set the caller persists before it acts on
/// the outcome (§9.7.4.2 R14). `retention` is `None` where the verifier
/// holds no set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The outcome the caller returns once `retention` is persisted.
    pub outcome: ResolutionOutcome,
    /// The set to persist.
    pub retention: Option<RetentionSet>,
    /// Whether a source, exhausted or not, served a valid chain that R6
    /// ranks above the held accepted basis or level with it
    /// (`scp_kel::Classification::served_above_basis`), which the
    /// service-record read reads before it settles under that basis
    /// (`03-identity.md` §3.10.13).
    pub served_above_basis: bool,
}

/// Why [`ResolutionQuery::settle`] settled nothing: the classifier's error,
/// which a held set of another identifier or a ranking or retention fault
/// reaches (`scp_kel::ClassifyError`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResolveCoreError {
    /// The classifier refused the reads or the held set.
    #[error(transparent)]
    Classify(#[from] ClassifyError),
}

/// The page walks of one resolution, one per distinct canonical URL, as
/// [`ResolutionQuery::walks`] opens them.
///
/// Only [`ResolutionQuery::walks`] builds one, and
/// [`ResolutionQuery::settle`] takes it whole, so a settlement never reads
/// two walks of one URL. A value built any other way does not compile:
///
/// ```compile_fail,E0451
/// use scp_protocol::node::resolve::Walks;
/// let walks: Walks<()> = Walks { walks: Vec::new() };
/// ```
///
/// and neither does a settlement over walks a caller assembled itself:
///
/// ```compile_fail,E0308
/// # use std::collections::HashSet;
/// # use std::time::SystemTime;
/// # use scp_did::Identifier;
/// use scp_protocol::node::SourceWalk;
/// use scp_protocol::node::resolve::ResolutionQuery;
/// # let query = ResolutionQuery {
/// #     identifier: Identifier::ZERO,
/// #     listed: HashSet::new(),
/// #     fallback: Vec::new(),
/// #     own: Vec::new(),
/// #     bootstrap: Vec::new(),
/// #     verifier_runs: HashSet::new(),
/// # };
/// let assembled: Vec<SourceWalk<()>> = Vec::new();
/// let _ = query.settle(assembled, None, None, SystemTime::UNIX_EPOCH);
/// ```
#[derive(Debug)]
pub struct Walks<E> {
    walks: Vec<PageWalk<E>>,
}

impl<E> Walks<E> {
    /// Every walk, for the caller to drive through its port, in ascending
    /// byte order of the URL text.
    pub fn sources_mut(&mut self) -> impl Iterator<Item = &mut PageWalk<E>> {
        self.walks.iter_mut()
    }
}

impl ResolutionQuery {
    /// One walk per distinct canonical URL of `fallback`, `own` and
    /// `bootstrap`, in ascending byte order of the URL text, each at
    /// `SHA-256("scp:did:" ‖ identifier)` (§3.10.4 step 1) under R9's fetch
    /// bound. The caller drives every walk at once (§3.10.4 step 2).
    #[must_use]
    pub fn walks<E>(&self) -> Walks<E> {
        let routing = routing_id(RoutingKind::KeyEvents, &self.identifier);
        let mut by_text: BTreeMap<&str, &NodeUrl> = BTreeMap::new();
        for url in self.fallback.iter().chain(&self.own).chain(&self.bootstrap) {
            by_text.entry(url.as_str()).or_insert(url);
        }
        Walks {
            walks: by_text
                .into_values()
                .map(|url| PageWalk::new(url.clone(), routing))
                .collect(),
        }
    }

    /// Settles the resolution over what `walks` read (§3.10.4 steps 3 to 7).
    ///
    /// Each walk is finished first, so a walk the caller left before it
    /// ended reads as failed. Each walk's blobs go through the §9.10.12 frame decoder, and a blob
    /// that fails it, or names another identifier, adds no unit and leaves
    /// the walk's exhaustion as it was. [`scp_kel::classify`] then runs R2
    /// and R3 on every unit, ranks, applies R11's floor over `listed` and
    /// `verifier_runs`, and returns R14's verdict. A `BelowFloor` verdict's
    /// `reached` counts every listed URL whose walk answered a page, a walk
    /// that failed after a page included.
    ///
    /// `held` is the set the verifier persisted, restored against its
    /// persisted verdict, or `None` before its first resolution; `recorded`
    /// is the provenance persisted with it. An `Adopted` verdict assigns
    /// `FloorRead` where [`ResolutionSources::exhausted`] holds at least
    /// `FIRST_CONTACT_FLOOR` URLs and `SingleNode` otherwise; every other
    /// verdict adopted no new head and carries `recorded`, or `SingleNode`
    /// where the verifier recorded none.
    ///
    /// # Errors
    ///
    /// [`ResolveCoreError::Classify`] where the classifier refuses: `held`
    /// is of another identifier, or ranking or retention reaches a fault
    /// valid chains of one identifier never reach.
    pub fn settle<E>(
        &self,
        walks: Walks<E>,
        held: Option<&RetentionSet>,
        recorded: Option<HeadProvenance>,
        now: SystemTime,
    ) -> Result<Settled, ResolveCoreError> {
        let mut answered = Vec::with_capacity(walks.walks.len());
        let reads: Vec<SourceRead> = walks
            .walks
            .into_iter()
            .map(PageWalk::finish)
            .map(|walk: SourceWalk<E>| {
                answered.push(walk.answered);
                SourceRead {
                    units: units_of(&self.identifier, &walk.blobs),
                    url: walk.url,
                    exhaustion: walk.exhaustion,
                }
            })
            .collect();
        let mut classification = classify(ResolutionInput {
            identifier: self.identifier,
            held,
            reads: &reads,
            listed: &self.listed,
            own_nodes: &self.verifier_runs,
            now,
        })?;
        // `BelowFloor.reached` counts the listed URLs that answered (§3.10.4
        // step 5). The classifier sees only how far each walk read, so it
        // counts a source that answered a page and then failed as one that
        // never answered; the walks say which sources answered.
        if let ResolutionVerdict::Inconclusive {
            cause: InconclusiveCause::BelowFloor { reached, .. },
        } = &mut classification.verdict
        {
            *reached = self.counted(
                reads
                    .iter()
                    .zip(&answered)
                    .filter(|(_, answered)| **answered)
                    .map(|(read, _)| &read.url),
            );
        }
        let exhausted = self.exhausted(&reads);
        let head_provenance = match classification.verdict {
            ResolutionVerdict::Adopted { .. } => {
                if u32::try_from(exhausted.len()).unwrap_or(u32::MAX) >= FIRST_CONTACT_FLOOR {
                    HeadProvenance::FloorRead
                } else {
                    HeadProvenance::SingleNode
                }
            }
            ResolutionVerdict::Confirmed
            | ResolutionVerdict::Contested { .. }
            | ResolutionVerdict::Inconclusive { .. }
            | ResolutionVerdict::Invalid
            | ResolutionVerdict::Discarded { .. } => recorded.unwrap_or(HeadProvenance::SingleNode),
        };
        let sources = ResolutionSources {
            nodes_reached: distinct(
                reads
                    .iter()
                    .zip(&answered)
                    .filter(|(_, answered)| **answered)
                    .map(|(read, _)| &read.url),
            ),
            exhausted,
            unexhausted: distinct(
                reads
                    .iter()
                    .zip(&answered)
                    .filter(|(read, answered)| {
                        **answered && read.exhaustion != SourceExhaustion::Exhausted
                    })
                    .map(|(read, _)| &read.url),
            ),
            head_provenance,
        };
        let unadopted_heads = classification
            .retention
            .as_ref()
            .map(unadopted_heads)
            .unwrap_or_default();
        Ok(Settled {
            outcome: ResolutionOutcome {
                verdict: classification.verdict,
                key_state: classification.key_state,
                sources,
                residue: classification.residue,
                unadopted_heads,
            },
            retention: classification.retention,
            served_above_basis: classification.served_above_basis,
        })
    }

    /// The distinct URLs among `urls` that the accepted list holds and that
    /// this verifier does not run: the unit R11's floor counts.
    fn counted<'u>(&self, urls: impl Iterator<Item = &'u NodeUrl>) -> u32 {
        let urls = distinct(
            urls.filter(|url| self.listed.contains(*url) && !self.verifier_runs.contains(*url)),
        );
        u32::try_from(urls.len()).unwrap_or(u32::MAX)
    }

    /// The listed URLs, other than one this verifier runs, read to
    /// exhaustion and serving a valid chain: the URLs R11's floor counts
    /// (§9.7.4.2 R11). A source's units are validated once per distinct
    /// served unit list, so honest sources serving one log cost one
    /// validation beside the classifier's.
    fn exhausted(&self, reads: &[SourceRead]) -> Vec<NodeUrl> {
        let mut validity: BTreeMap<[u8; 32], bool> = BTreeMap::new();
        let counted = reads.iter().filter(|read| {
            if read.exhaustion != SourceExhaustion::Exhausted
                || !self.listed.contains(&read.url)
                || self.verifier_runs.contains(&read.url)
            {
                return false;
            }
            *validity
                .entry(units_digest(&read.units))
                .or_insert_with(|| {
                    let units: Vec<&[u8]> = read.units.iter().map(Vec::as_slice).collect();
                    matches!(
                        validate_entry(&self.identifier, &units).verdict,
                        EntryVerdict::Valid { .. }
                    )
                })
        });
        distinct(counted.map(|read| &read.url))
    }
}

/// `SHA-256` over each unit's `BE64(len) ‖ unit`, so two unit lists share a
/// digest only where they hold the same units in the same order.
fn units_digest(units: &[Vec<u8>]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for unit in units {
        hasher.update(u64::try_from(unit.len()).unwrap_or(u64::MAX).to_be_bytes());
        hasher.update(unit);
    }
    hasher.finalize().into()
}

/// Each URL once, in ascending byte order of its canonical text.
fn distinct<'u>(urls: impl Iterator<Item = &'u NodeUrl>) -> Vec<NodeUrl> {
    let mut by_text: BTreeMap<&str, &NodeUrl> = BTreeMap::new();
    for url in urls {
        by_text.entry(url.as_str()).or_insert(url);
    }
    by_text.into_values().cloned().collect()
}

/// The head of every suffix `set` retains beside its basis, each once in
/// ascending byte order: the valid branches the resolver retains under R9
/// and did not adopt (§9.7.4.3). A branch R9's bounds refuse has no head
/// here and counts in the residue only. Outside the tied chains of a
/// `Contested` verdict, a chain that only an unexhausted source served has
/// no head here and counts in no residue, because R9 retains no such chain
/// (§9.7.4.2 R9).
fn unadopted_heads(set: &RetentionSet) -> Vec<[u8; 32]> {
    let basis = set.basis().chain().head_digest();
    let heads: BTreeSet<[u8; 32]> = set
        .suffixes()
        .iter()
        .map(scp_kel::RetainedSuffix::head)
        .filter(|head| *head != basis)
        .collect();
    heads.into_iter().collect()
}

#[cfg(test)]
mod tests;
