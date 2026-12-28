//! One refresh of a party's node list (`09-security-model.md` §9.6.3, "The
//! fetch" and "The acceptance procedure"), driven by its caller: the run
//! names each page to read, the caller reads it through its
//! [`super::NodeListSource`] and feeds it back, and the run decides.
//!
//! The run owns both of a source's time bounds (`09-security-model.md`
//! §9.18.17, §9.7.4.2 R9): each [`PageRequest`] carries the time its
//! caller waits for the answer, counted from the moment the caller sends
//! the query and never extended by a frame it receives, and the walk
//! deadline bounds the wall time from the walk's first query on the
//! caller's clock, so the time the caller and the run spend between pages
//! counts as the time the source spends answering does. The caller hands
//! [`RefreshRun::next_request`] and [`RefreshRun::feed`] its clock's reading
//! each time. A page past its deadline, or a walk past
//! `SOURCE_WALK_DEADLINE_SECS`, drops the source for the rest of the
//! refresh with a [`ReadFailure`]. A caller holds no timer of its own
//! beyond racing each page against [`PageRequest::deadline`].

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use scp_did::{Identifier, NodeUrl};
use scp_kel::{
    ClassifyError, OperatorResolutionInput, ResolutionVerdict, ResolvedState, RoutingKind,
    SourceExhaustion, SourceRead, classify_node_list_operator, node_list_routing_id, routing_id,
};

use scp_kel::constants::{RESOLUTION_SOURCE_DEADLINE_SECS, SOURCE_WALK_DEADLINE_SECS};

use super::walk::{PageBlob, PageQuery, PageWalk};
use super::{
    AcceptedNodeList, AdoptedStates, NodeListPointer, NodeListRejection, NodeListState,
    OperatorFloor, StepTwo, accept_adopted,
};
use sha2::{Digest, Sha256};

use crate::context::genesis::{CommittedGenesis, OperatorSet, ReaderGenesis};
use crate::context::host_assignment::HostAssignment;
use crate::crypto::anchored_key::FreshState;
use crate::node::key_events::units_of;
use crate::node::list::{MAX_NODE_LIST_RECORDS_PER_SOURCE, ReceivedNodeListRecord};

/// `RESOLUTION_SOURCE_DEADLINE_SECS` (`09-security-model.md` §9.18.17): how
/// long a page may go unanswered from the moment its query is sent.
pub const PAGE_DEADLINE: Duration = Duration::from_secs(RESOLUTION_SOURCE_DEADLINE_SECS);

/// `SOURCE_WALK_DEADLINE_SECS` (`09-security-model.md` §9.18.17): how long
/// one source's walk of one routing id may run from its first query.
pub const WALK_DEADLINE: Duration = Duration::from_secs(SOURCE_WALK_DEADLINE_SECS);

/// The most refused records a refresh report keeps per source.
///
/// The report counts the rest in [`Refresh::unreported_refusals`], so a
/// source that serves refused copies up to the fetch bound costs the report
/// no more than this.
pub const MAX_REPORTED_REFUSALS_PER_SOURCE: usize = 16;

/// What a refresh did to the party's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// The party adopted the record at `sequence`. `dropped` names the
    /// sequence of the record it held before where that record stopped
    /// passing step 2.
    Adopted {
        /// The adopted record's sequence.
        sequence: u64,
        /// The sequence of the dropped record.
        dropped: Option<u64>,
    },
    /// No served record replaces the record the party held, which still
    /// passes or which this refresh could not decide because an operator it
    /// needs resolved to no state (`09-security-model.md` §9.6.3 step 3);
    /// the party keeps it and its floor.
    Unchanged,
    /// No record passes. `dropped` names the sequence of the record the
    /// party held where it stopped passing step 2; the party then holds no
    /// list.
    NoneAccepted {
        /// The sequence of the dropped record.
        dropped: Option<u64>,
    },
}

/// One refresh's outcome, with every record it refused and every source
/// that failed or that the fetch bound stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refresh<E> {
    /// What the refresh did.
    pub outcome: RefreshOutcome,
    /// Each refused record copy, by the source that served it, and the
    /// held record where it stopped passing; at most
    /// [`MAX_REPORTED_REFUSALS_PER_SOURCE`] per source.
    pub rejected: Vec<(Option<NodeUrl>, NodeListRejection)>,
    /// The refusals past [`MAX_REPORTED_REFUSALS_PER_SOURCE`] of a source,
    /// counted and not kept.
    pub unreported_refusals: u64,
    /// Each read of one routing id at one source that ended short of
    /// exhaustion: the `scp:nls:` read and each operator's `scp:did:` read.
    pub unexhausted: Vec<ShortRead<E>>,
    /// Each operator the reads resolved to no adopted state, with why.
    pub unresolved: Vec<(Identifier, OperatorUnresolved)>,
}

/// One read of one routing id at one source that ended short of
/// exhaustion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortRead<E> {
    /// The source.
    pub url: NodeUrl,
    /// The routing id read.
    pub routing_id: [u8; 32],
    /// How the walk ended.
    pub exhaustion: SourceExhaustion,
    /// What ended the walk, where something did.
    pub failure: Option<ReadFailure<E>>,
}

/// What ended one read of one routing id at one source short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadFailure<E> {
    /// The port's error.
    Port(E),
    /// A page went unanswered for [`PAGE_DEADLINE`] after its query was
    /// sent; the walk ended as failed, and the run asks the source nothing
    /// more in this refresh.
    PageDeadline,
    /// The walk ran [`WALK_DEADLINE`] from its first query; it ended
    /// unexhausted, as one stopped at R9's fetch bound, keeping what the
    /// source served before the deadline (§9.7.4.2 R9), and the run asks
    /// the source nothing more in this refresh.
    WalkDeadline,
}

/// The caller's answer to one [`PageRequest`].
#[derive(Debug)]
pub enum PageRead<E> {
    /// The source answered, with a page or the port's error.
    Answered {
        /// The page, or the port's error.
        page: Result<Vec<PageBlob>, E>,
    },
    /// No answer arrived within [`PageRequest::deadline`].
    PastDeadline,
}

/// Which deadline ended, or bounds, the open walk's page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Deadline {
    Page,
    Walk,
}

/// Why a refresh holds no adopted state for an operator, so step 2 counts
/// none of its signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorUnresolved {
    /// The classification refused the reads.
    Classify(ClassifyError),
    /// The reads settled on a verdict other than `Adopted` or `Confirmed`.
    Verdict(ResolutionVerdict),
    /// The settled log does not hold the head the party persisted for the
    /// operator at its persisted sequence, or ends below it.
    BelowPersistedHead,
}

/// Where the record the party held stands after step 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// The party holds no record.
    Absent,
    /// It passes at the states this refresh resolved.
    Passes,
    /// Step 2 refuses it at states this refresh resolved.
    Refused,
    /// An operator it needs resolved to no state, so this refresh decides
    /// nothing about it.
    Undecided,
}

/// The refusals a refresh keeps per source, and the count past the bound.
#[derive(Debug, Default)]
struct Refusals {
    per_source: BTreeMap<Option<String>, usize>,
}

impl Refusals {
    /// Keeps `rejection` of `source` in `report` within the per-source bound,
    /// and counts it past the bound.
    fn push<E>(
        &mut self,
        report: &mut Refresh<E>,
        source: Option<NodeUrl>,
        rejection: NodeListRejection,
    ) {
        let kept = self
            .per_source
            .entry(source.as_ref().map(|url| url.as_str().to_owned()))
            .or_insert(0);
        if *kept < MAX_REPORTED_REFUSALS_PER_SOURCE {
            *kept += 1;
            report.rejected.push((source, rejection));
        } else {
            report.unreported_refusals = report.unreported_refusals.saturating_add(1);
        }
    }
}

/// A record that passed step 1, and where it came from.
#[derive(Debug)]
struct Candidate {
    record: ReceivedNodeListRecord,
    genesis: CommittedGenesis,
    source: Option<NodeUrl>,
}

/// The sources a refresh reads: every bootstrap node and every node of the
/// list the party holds, each once.
fn sources(pointer: &NodeListPointer, state: &NodeListState) -> Vec<NodeUrl> {
    let mut by_text: BTreeMap<String, NodeUrl> = BTreeMap::new();
    for url in pointer
        .bootstrap()
        .iter()
        .chain(state.adopted.iter().flat_map(AcceptedNodeList::urls))
    {
        by_text
            .entry(url.as_str().to_owned())
            .or_insert_with(|| url.clone());
    }
    by_text.into_values().collect()
}

/// Step 1 and step 3's release floor for one served frame.
fn step_one(
    frame: &[u8],
    pointer: &NodeListPointer,
) -> Result<(ReceivedNodeListRecord, CommittedGenesis), NodeListRejection> {
    let record = ReceivedNodeListRecord::decode_frame(frame).map_err(NodeListRejection::Decode)?;
    let genesis = CommittedGenesis::verify(
        record.operator_set(),
        record.rest_digest(),
        pointer.genesis_hash(),
    )
    .map_err(NodeListRejection::Commitment)?;
    if record.sequence() < pointer.min_list_sequence() {
        return Err(NodeListRejection::BelowReleaseFloor {
            sequence: record.sequence(),
            min_list_sequence: pointer.min_list_sequence(),
        });
    }
    Ok((record, genesis))
}

/// Resolves `operator` from every source under §9.7.4.2 R2 and R3 with no
/// first-contact floor, and keeps the state where it holds the head the
/// party persisted for the operator at its persisted sequence, or where the
/// resolution ranked a chain holding that head and retained it beside the
/// adopted one: the key-event rules then decided the adopted chain above
/// the persisted head (a `RootRecovery` R6 ranks above a branch a root
/// thief extended). A resolution whose sources served no chain holding the
/// persisted head decides nothing about it, so a source that withholds
/// events fails as before.
fn resolve_operator(
    operator: Identifier,
    reads: &[SourceRead],
    floor: Option<&OperatorFloor>,
    now: SystemTime,
) -> Result<ResolvedState, OperatorUnresolved> {
    let classification = classify_node_list_operator(OperatorResolutionInput {
        identifier: operator,
        reads,
        now,
    })
    .map_err(OperatorUnresolved::Classify)?;
    let ranked_above = |floor: &OperatorFloor| {
        classification.retention.as_ref().is_some_and(|set| {
            set.suffixes()
                .iter()
                .any(|suffix| suffix.chain().digest_at(floor.sequence) == Some(floor.head))
        })
    };
    let ranked_above_floor = floor.is_some_and(ranked_above);
    let state = match classification.verdict {
        ResolutionVerdict::Adopted { .. } | ResolutionVerdict::Confirmed => classification
            .key_state
            .ok_or(OperatorUnresolved::Verdict(classification.verdict))?,
        ResolutionVerdict::Contested { .. }
        | ResolutionVerdict::Inconclusive { .. }
        | ResolutionVerdict::Invalid
        | ResolutionVerdict::Discarded { .. } => {
            return Err(OperatorUnresolved::Verdict(classification.verdict));
        }
    };
    match floor {
        Some(floor)
            if !ranked_above_floor
                && (state.head_sequence() < floor.sequence
                    || state.sequence_of(&floor.head) != Ok(floor.sequence)) =>
        {
            Err(OperatorUnresolved::BelowPersistedHead)
        }
        _ => Ok(state),
    }
}

/// `walk`'s entry in [`Refresh::unexhausted`] where it ended short of
/// exhaustion.
fn short_read<E>(
    url: NodeUrl,
    routing_id: [u8; 32],
    exhaustion: SourceExhaustion,
    failure: Option<ReadFailure<E>>,
) -> Option<ShortRead<E>> {
    (exhaustion != SourceExhaustion::Exhausted).then_some(ShortRead {
        url,
        routing_id,
        exhaustion,
        failure,
    })
}

/// The page a [`RefreshRun`] reads next: `query` on the node `url` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    /// The node.
    pub url: NodeUrl,
    /// The page.
    pub query: PageQuery,
    /// How long the caller waits for the answer, counted from the moment
    /// it sends the query and never extended by a frame it receives:
    /// [`PAGE_DEADLINE`], or what remains of the walk's [`WALK_DEADLINE`]
    /// at the reading [`RefreshRun::next_request`] was given, where that is
    /// less. Past it the caller feeds [`PageRead::PastDeadline`].
    pub deadline: Duration,
}

/// [`RefreshRun::feed`] was handed a page after the run named its last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the refresh run asked for no further page")]
pub struct NoPendingPage;

/// Which routing id the run reads at every source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The `scp:nls:` routing id.
    List,
    /// The `scp:did:` routing id of the operator set's operator at the
    /// index.
    Operator(usize),
    /// Every routing id was read at every source the run still asks.
    Done,
}

/// One refresh of the party's list (§9.6.3, "The fetch" and "The
/// acceptance procedure").
///
/// It reads the `scp:nls:` routing id from every bootstrap node and every
/// node of the held list, and runs step 1 on every served record; then
/// reads every operator's `scp:did:` routing id from every source, and
/// [`Self::finish`] resolves every operator from every source, runs step 2
/// on every served record and on the held one, then step 3: a record below
/// the floor is refused, the held record is dropped with its floor where it
/// stops passing, the highest-sequence passing record is adopted, and at one
/// sequence the lowest `node_list_digest` wins whichever was adopted first.
///
/// The caller loops: [`Self::next_request`] names a page, the caller reads
/// it through its source, and [`Self::feed`] takes the answer; once
/// [`Self::next_request`] names none, [`Self::finish`] updates the state.
/// A caller that stops early still calls [`Self::finish`], and the walk it
/// stopped is reported short.
#[derive(Debug)]
pub struct RefreshRun<E> {
    pointer: NodeListPointer,
    urls: Vec<NodeUrl>,
    held_record: Option<Candidate>,
    candidates: Vec<Candidate>,
    /// `SHA-256` of every served frame taken, so a frame served twice, by
    /// one source or several, is decoded once; a set, so the check costs a
    /// lookup per frame and no comparison per pair.
    seen: BTreeSet<[u8; 32]>,
    /// The sources whose walk ended on a port error before any page: the
    /// run asks them nothing more, and reports each routing id it did not
    /// ask them short.
    dead: BTreeSet<String>,
    refusals: Refusals,
    operator_set: Option<OperatorSet>,
    /// Per operator, by index in the operator set, what each source served.
    reads: Vec<Vec<SourceRead>>,
    phase: Phase,
    /// The index in `urls` of the source `walk` reads.
    at: usize,
    walk: Option<PageWalk<E>>,
    /// The caller's clock reading when the open walk asked its first page.
    walk_started: Option<Duration>,
    /// Which deadline bounds the page the run named last: the walk's,
    /// where less than [`PAGE_DEADLINE`] of it remained.
    page_bound: Deadline,
    /// The deadline that ended the open walk, where one did.
    walk_end: Option<Deadline>,
    report: Refresh<E>,
}

impl<E> RefreshRun<E> {
    /// A run over the sources `pointer` and the held list name, from what
    /// `state` holds.
    #[must_use]
    pub fn new(pointer: &NodeListPointer, state: &NodeListState) -> Self {
        let urls = sources(pointer, state);
        let held_record = state.adopted.as_ref().map(|list| Candidate {
            record: list.record.clone(),
            genesis: list.genesis,
            source: None,
        });
        // The held record is a candidate already; a served copy of it is
        // the same frame and is not decided twice.
        let seen = held_record
            .iter()
            .map(|held| Sha256::digest(held.record.encode_frame()).into())
            .collect();
        let mut run = Self {
            pointer: pointer.clone(),
            urls,
            held_record,
            candidates: Vec::new(),
            seen,
            dead: BTreeSet::new(),
            refusals: Refusals::default(),
            operator_set: None,
            reads: Vec::new(),
            phase: Phase::List,
            at: 0,
            walk: None,
            walk_started: None,
            page_bound: Deadline::Page,
            walk_end: None,
            report: Refresh {
                outcome: RefreshOutcome::Unchanged,
                rejected: Vec::new(),
                unreported_refusals: 0,
                unexhausted: Vec::new(),
                unresolved: Vec::new(),
            },
        };
        run.open_walk();
        run
    }

    /// The page the run reads next, or `None` once it read every routing id
    /// at every source. It names the same page until [`Self::feed`] answers
    /// it. `now` is the caller's clock reading, from any fixed origin; the
    /// first reading a walk is given starts its [`WALK_DEADLINE`], and the
    /// page's deadline is what remains of it at `now` where that is less
    /// than [`PAGE_DEADLINE`].
    pub fn next_request(&mut self, now: Duration) -> Option<PageRequest> {
        let walk = self.walk.as_ref()?;
        let query = walk.next_query()?;
        let started = *self.walk_started.get_or_insert(now);
        let remaining = WALK_DEADLINE.saturating_sub(now.saturating_sub(started));
        self.page_bound = if remaining <= PAGE_DEADLINE {
            Deadline::Walk
        } else {
            Deadline::Page
        };
        Some(PageRequest {
            url: walk.url().clone(),
            query,
            deadline: PAGE_DEADLINE.min(remaining),
        })
    }

    /// Takes the caller's answer to [`Self::next_request`]: a page or the
    /// port's error, or the deadline passing, with the caller's clock
    /// reading `now` as it arrived. A port error ends that source's walk,
    /// and the report keeps it. A deadline ends the walk, the page deadline
    /// as failed and the walk deadline as unexhausted, and drops the source
    /// for the rest of the refresh; an answered page that arrives once the
    /// walk ran [`WALK_DEADLINE`] from its first query ends it at the walk
    /// deadline after the page is read.
    ///
    /// # Errors
    ///
    /// [`NoPendingPage`] when [`Self::next_request`] names no page.
    pub fn feed(&mut self, read: PageRead<E>, now: Duration) -> Result<(), NoPendingPage> {
        let walk = self.walk.as_mut().ok_or(NoPendingPage)?;
        if walk.next_query().is_none() {
            return Err(NoPendingPage);
        }
        let page = match read {
            PageRead::PastDeadline => {
                if self.page_bound == Deadline::Walk {
                    walk.stop_at_walk_deadline();
                    self.walk_end = Some(Deadline::Walk);
                } else {
                    walk.fail_at_page_deadline();
                    self.walk_end = Some(Deadline::Page);
                }
                self.next_walk();
                return Ok(());
            }
            PageRead::Answered { page } => page,
        };
        let walk_ran = self
            .walk_started
            .is_some_and(|started| now.saturating_sub(started) >= WALK_DEADLINE);
        if self.phase == Phase::List {
            // Step 1 runs as the page is read, so a blob that fails it is
            // dropped here and only records count toward the record bound
            // (`09-security-model.md` §9.6.3 "The fetch").
            let url = walk.url().clone();
            let (seen, pointer, refusals, report) = (
                &mut self.seen,
                &self.pointer,
                &mut self.refusals,
                &mut self.report,
            );
            let passed = walk.feed_records(page, |blob| {
                // Only a blob that passes step 1 enters `seen`, so the set
                // holds at most the record bound per source.
                let digest: [u8; 32] = Sha256::digest(blob).into();
                if seen.contains(&digest) {
                    return None;
                }
                match step_one(blob, pointer) {
                    Ok(passed) => {
                        seen.insert(digest);
                        Some(passed)
                    }
                    Err(rejection) => {
                        refusals.push(report, Some(url.clone()), rejection);
                        None
                    }
                }
            });
            self.candidates
                .extend(passed.into_iter().map(|(record, genesis)| Candidate {
                    record,
                    genesis,
                    source: Some(url.clone()),
                }));
        } else {
            walk.feed(page);
        }
        let walk = self.walk.as_mut().ok_or(NoPendingPage)?;
        if walk.next_query().is_some() && walk_ran {
            walk.stop_at_walk_deadline();
            self.walk_end = Some(Deadline::Walk);
        }
        if walk.next_query().is_none() {
            self.next_walk();
        }
        Ok(())
    }

    /// Takes the ended walk into the run and opens the next.
    fn next_walk(&mut self) {
        self.close_walk();
        self.at += 1;
        self.open_walk();
    }

    /// Opens the walk at `(phase, at)`, skipping a source that did not
    /// answer, moving to the next phase where `at` passed the last source,
    /// and moving to [`Phase::Done`] once every operator was read.
    fn open_walk(&mut self) {
        loop {
            let routing_id = match self.phase {
                Phase::Done => return,
                Phase::List => node_list_routing_id(self.pointer.genesis_hash()),
                Phase::Operator(index) => {
                    let Some(operator) = self
                        .operator_set
                        .as_ref()
                        .and_then(|set| set.operators().get(index))
                    else {
                        self.phase = Phase::Done;
                        return;
                    };
                    routing_id(RoutingKind::KeyEvents, operator)
                }
            };
            if let Some(url) = self.urls.get(self.at) {
                if self.dead.contains(url.as_str()) {
                    self.at += 1;
                    continue;
                }
                self.walk_started = None;
                self.page_bound = Deadline::Page;
                self.walk_end = None;
                self.walk = Some(if self.phase == Phase::List {
                    PageWalk::records(url.clone(), routing_id, MAX_NODE_LIST_RECORDS_PER_SOURCE)
                } else {
                    PageWalk::new(url.clone(), routing_id)
                });
                return;
            }
            self.at = 0;
            let next = match self.phase {
                Phase::List => {
                    self.fix_operator_set();
                    0
                }
                Phase::Operator(index) => index + 1,
                Phase::Done => return,
            };
            self.phase = if next < self.reads.len() {
                Phase::Operator(next)
            } else {
                Phase::Done
            };
        }
    }

    /// Reports every routing id the caller stopped the run before reading
    /// at a source as a short read of that source, and gives the operators
    /// such a source as a failed read with no event, so the classification
    /// counts it as a source that did not answer.
    fn mark_unread(&mut self) {
        let list_routing_id = node_list_routing_id(self.pointer.genesis_hash());
        if self.phase == Phase::List {
            for url in self.urls.iter().skip(self.at + 1) {
                self.report.unexhausted.push(ShortRead {
                    url: url.clone(),
                    routing_id: list_routing_id,
                    exhaustion: SourceExhaustion::Failed,
                    failure: None,
                });
            }
            self.fix_operator_set();
        }
        let Some(operator_set) = self.operator_set else {
            return;
        };
        for (operator, reads) in operator_set.operators().iter().zip(&mut self.reads) {
            for url in &self.urls {
                if reads.iter().any(|read| read.url.as_str() == url.as_str()) {
                    continue;
                }
                reads.push(SourceRead {
                    url: url.clone(),
                    units: Vec::new(),
                    exhaustion: SourceExhaustion::Failed,
                });
                self.report.unexhausted.push(ShortRead {
                    url: url.clone(),
                    routing_id: routing_id(RoutingKind::KeyEvents, operator),
                    exhaustion: SourceExhaustion::Failed,
                    failure: None,
                });
            }
        }
    }

    /// Fixes the operator set the run resolves once the list walks ended:
    /// the held record's, else the first candidate's. Step 1 committed every
    /// candidate's operator set to the pointer's `genesis_hash`, so they are
    /// one set.
    fn fix_operator_set(&mut self) {
        self.operator_set = self
            .held_record
            .iter()
            .chain(&self.candidates)
            .map(|candidate| *candidate.record.operator_set())
            .next();
        self.reads = self
            .operator_set
            .as_ref()
            .map_or_default(|set| vec![Vec::new(); set.operators().len()]);
    }

    /// The digests of the frames taken, for the test that names the set's
    /// type.
    #[cfg(test)]
    pub(super) const fn seen(&self) -> &BTreeSet<[u8; 32]> {
        &self.seen
    }

    /// Takes what the open walk read into the run.
    fn close_walk(&mut self) {
        let Some(walk) = self.walk.take() else {
            return;
        };
        let walk = walk.finish();
        let deadline = self.walk_end.take();
        if deadline.is_some() || (walk.failure.is_some() && !walk.answered) {
            self.dead.insert(walk.url.as_str().to_owned());
        }
        let failure = match deadline {
            Some(Deadline::Page) => Some(ReadFailure::PageDeadline),
            Some(Deadline::Walk) => Some(ReadFailure::WalkDeadline),
            None => walk.failure.map(ReadFailure::Port),
        };
        match self.phase {
            Phase::Done => {}
            Phase::List => {
                let list_routing_id = node_list_routing_id(self.pointer.genesis_hash());
                self.report.unexhausted.extend(short_read(
                    walk.url,
                    list_routing_id,
                    walk.exhaustion,
                    failure,
                ));
            }
            Phase::Operator(index) => {
                let (Some(operator), Some(reads)) = (
                    self.operator_set
                        .as_ref()
                        .and_then(|set| set.operators().get(index))
                        .copied(),
                    self.reads.get_mut(index),
                ) else {
                    return;
                };
                reads.push(SourceRead {
                    url: walk.url.clone(),
                    units: units_of(&operator, &walk.blobs),
                    exhaustion: walk.exhaustion,
                });
                self.report.unexhausted.extend(short_read(
                    walk.url,
                    routing_id(RoutingKind::KeyEvents, &operator),
                    walk.exhaustion,
                    failure,
                ));
            }
        }
    }

    /// Resolves the operators, runs steps 2 and 3, and updates `state` in
    /// place; the caller persists it before it acts on the outcome. A walk
    /// still open is reported short, and every routing id the run did not
    /// reach is reported short and read as a source that failed.
    ///
    /// Step 3 (`09-security-model.md` §9.6.3): the held record is dropped
    /// with its floor only when step 2 refuses it at states this refresh
    /// resolved. Where an operator it needs resolved to no state, the party
    /// keeps the record and its floor, and adopts another record only when
    /// that record passes at or above that floor.
    pub fn finish(mut self, state: &mut NodeListState, now: SystemTime) -> Refresh<E> {
        self.close_walk();
        self.mark_unread();
        let mut report = self.report;
        let mut refusals = self.refusals;
        let Some(operator_set) = self.operator_set else {
            report.outcome = RefreshOutcome::NoneAccepted { dropped: None };
            return report;
        };
        let mut resolved = Vec::new();
        for (index, operator) in operator_set.operators().iter().enumerate() {
            let reads = self.reads.get(index).map_or(&[][..], Vec::as_slice);
            match resolve_operator(*operator, reads, state.operators.get(operator), now) {
                Ok(adopted) => resolved.push(adopted),
                Err(cause) => report.unresolved.push((*operator, cause)),
            }
        }
        let adopted_states = AdoptedStates::new(resolved);
        let pool = assignment_pool(
            state,
            self.held_record.iter().chain(&self.candidates),
            &adopted_states,
            now,
        );
        let (standing, passing) = step_two(
            self.held_record.into_iter().chain(self.candidates),
            &pool,
            &adopted_states,
            now,
            &mut report,
            &mut refusals,
        );

        // Step 3: the floor, the drop, and the order of adoption.
        let held_sequence = state.adopted.as_ref().map(AcceptedNodeList::sequence);
        let floor = match (standing, held_sequence) {
            (Standing::Passes | Standing::Undecided, Some(sequence)) => {
                sequence.max(self.pointer.min_list_sequence())
            }
            _ => self.pointer.min_list_sequence(),
        };
        let dropped = held_sequence.filter(|_| standing == Standing::Refused);
        let best = choose(passing, floor, &mut report, &mut refusals);
        record_heads(state, &operator_set, &adopted_states);
        let Some((winner, assignments)) = best else {
            if standing == Standing::Undecided {
                report.outcome = RefreshOutcome::Unchanged;
            } else {
                state.adopted = None;
                report.outcome = RefreshOutcome::NoneAccepted { dropped };
            }
            return report;
        };
        for assignment in assignments {
            if let Some(entry) = state.operators.get_mut(&assignment.operator) {
                entry.assignment = Some(assignment);
            }
        }
        let unchanged = standing == Standing::Passes
            && state.adopted.as_ref().is_some_and(|held| {
                held.record.node_list_digest() == winner.record.node_list_digest()
            });
        report.outcome = if unchanged {
            RefreshOutcome::Unchanged
        } else {
            RefreshOutcome::Adopted {
                sequence: winner.record.sequence(),
                dropped,
            }
        };
        state.adopted = Some(AcceptedNodeList {
            record: winner.record,
            genesis: winner.genesis,
        });
        report
    }
}

/// The assignments that decide each operator's current assignment in this
/// fetch (`09-security-model.md` §9.6.3 step 2): those the party persisted,
/// and every assignment a step-1 record of this fetch carries that verifies
/// under its operator's adopted state, each once by its digest. Step 2 runs
/// every record against this one pool, so of two records one fetch serves,
/// the one carrying a superseded assignment fails whichever came first.
fn assignment_pool<'c>(
    state: &NodeListState,
    candidates: impl Iterator<Item = &'c Candidate>,
    adopted_states: &AdoptedStates,
    now: SystemTime,
) -> Vec<HostAssignment> {
    let mut pool: BTreeMap<[u8; 32], HostAssignment> = BTreeMap::new();
    let mut tried: BTreeSet<[u8; 32]> = BTreeSet::new();
    for candidate in candidates {
        let genesis_hash = candidate.genesis.genesis_hash();
        for assignment in candidate.record.assignments() {
            let digest = assignment.assignment_digest(genesis_hash);
            if !tried.insert(digest) {
                continue;
            }
            let verifies = adopted_states
                .get(&assignment.operator)
                .and_then(|operator_state| FreshState::check(operator_state, now).ok())
                .is_some_and(|fresh| {
                    assignment
                        .accept_current(ReaderGenesis::Committed(&candidate.genesis), &fresh)
                        .is_ok()
                });
            if verifies {
                pool.insert(digest, assignment.clone());
            }
        }
    }
    state
        .operators
        .values()
        .filter_map(|floor| floor.assignment.clone())
        .chain(pool.into_values())
        .collect()
}

/// Step 2 over each candidate: where the held record (the one with no
/// source) stands, and every passing candidate with the assignments it was
/// accepted under. The held record's standing is step 2's own three-valued
/// verdict at the states resolved ([`accept_adopted`]); a served record
/// step 2 leaves undecided is refused as `OperatorUnresolved`.
fn step_two<E>(
    candidates: impl IntoIterator<Item = Candidate>,
    pool: &[HostAssignment],
    adopted_states: &AdoptedStates,
    now: SystemTime,
    report: &mut Refresh<E>,
    refusals: &mut Refusals,
) -> (Standing, Vec<(Candidate, Vec<HostAssignment>)>) {
    let mut standing = Standing::Absent;
    let mut passing = Vec::new();
    for candidate in candidates {
        let held = candidate.source.is_none();
        match accept_adopted(
            &candidate.record,
            &candidate.genesis,
            pool,
            adopted_states,
            now,
        ) {
            StepTwo::Passes(accepted) => {
                if held {
                    standing = Standing::Passes;
                }
                let assignments = accepted
                    .assignments()
                    .iter()
                    .map(|verified| verified.assignment().clone())
                    .collect();
                passing.push((candidate, assignments));
            }
            StepTwo::Undecided { .. } if held => standing = Standing::Undecided,
            StepTwo::Undecided { unresolved } => {
                if let Some(operator) = unresolved.first().copied() {
                    refusals.push(
                        report,
                        candidate.source,
                        NodeListRejection::OperatorUnresolved { operator },
                    );
                }
            }
            StepTwo::Refused(rejection) => {
                if held {
                    standing = Standing::Refused;
                }
                refusals.push(report, candidate.source, rejection);
            }
        }
    }
    (standing, passing)
}

/// Step 3's order of adoption over the passing candidates: each below
/// `floor` is refused, then the highest sequence wins, and at one sequence
/// the lowest `node_list_digest`.
fn choose<E>(
    passing: Vec<(Candidate, Vec<HostAssignment>)>,
    floor: u64,
    report: &mut Refresh<E>,
    refusals: &mut Refusals,
) -> Option<(Candidate, Vec<HostAssignment>)> {
    let mut best: Option<(Candidate, Vec<HostAssignment>)> = None;
    for (candidate, assignments) in passing {
        let sequence = candidate.record.sequence();
        if sequence < floor {
            refusals.push(
                report,
                candidate.source,
                NodeListRejection::BelowFloor { sequence, floor },
            );
            continue;
        }
        let wins = best.as_ref().is_none_or(|(standing, _)| {
            (
                sequence,
                std::cmp::Reverse(candidate.record.node_list_digest()),
            ) > (
                standing.record.sequence(),
                std::cmp::Reverse(standing.record.node_list_digest()),
            )
        });
        if wins {
            best = Some((candidate, assignments));
        }
    }
    best
}

/// Records each resolved operator's adopted head as its floor for later
/// launches, whatever the list outcome.
fn record_heads(state: &mut NodeListState, operator_set: &OperatorSet, adopted: &AdoptedStates) {
    for operator in operator_set.operators() {
        if let Some(resolved) = adopted.get(operator) {
            let entry = state
                .operators
                .entry(*operator)
                .or_insert_with(|| OperatorFloor {
                    head: resolved.head_digest(),
                    sequence: resolved.head_sequence(),
                    assignment: None,
                });
            entry.head = resolved.head_digest();
            entry.sequence = resolved.head_sequence();
        }
    }
}
