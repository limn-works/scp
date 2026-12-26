//! One refresh of a party's node list (`09-security-model.md` §9.6.3, "The
//! fetch" and "The acceptance procedure"), driven by its caller: the run
//! names each page to read, the caller reads it through its
//! [`super::NodeListSource`] and feeds it back, and the run decides.

use std::collections::BTreeMap;
use std::time::SystemTime;

use scp_did::{Identifier, NodeUrl};
use scp_kel::{
    ClassifyError, OperatorResolutionInput, ResolutionVerdict, ResolvedState, RoutingKind,
    SourceExhaustion, SourceRead, classify_node_list_operator, node_list_routing_id, routing_id,
};

use super::walk::{PageBlob, PageQuery, PageWalk};
use super::{
    AcceptedNodeList, AdoptedStates, NodeListPointer, NodeListRejection, NodeListState,
    OperatorFloor, accept_adopted,
};
use crate::context::genesis::{CommittedGenesis, OperatorSet};
use crate::context::host_assignment::HostAssignment;
use crate::node::key_events::decode_key_event_frame;
use crate::node::list::ReceivedNodeListRecord;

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
    /// The record the party held still passes and no served record
    /// replaces it.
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
    /// held record where it stopped passing.
    pub rejected: Vec<(Option<NodeUrl>, NodeListRejection)>,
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
    /// The port's error where one ended the walk.
    pub failure: Option<E>,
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
        .bootstrap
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
        &pointer.genesis_hash,
    )
    .map_err(NodeListRejection::Commitment)?;
    if record.sequence() < pointer.min_list_sequence {
        return Err(NodeListRejection::BelowReleaseFloor {
            sequence: record.sequence(),
            min_list_sequence: pointer.min_list_sequence,
        });
    }
    Ok((record, genesis))
}

/// Resolves `operator` from every source under §9.7.4.2 R2 and R3 with no
/// first-contact floor, and keeps the state only where it holds the head
/// the party persisted for the operator at or below its own head.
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
            if state.head_sequence() < floor.sequence
                || state.sequence_of(&floor.head) != Ok(floor.sequence) =>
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
    failure: Option<E>,
) -> Option<ShortRead<E>> {
    (exhaustion != SourceExhaustion::Exhausted).then_some(ShortRead {
        url,
        routing_id,
        exhaustion,
        failure,
    })
}

/// The event units every key-event frame `blobs` carries for `operator`, in
/// served order. A blob that is no key-event frame of `operator` adds none.
fn units_of(operator: &Identifier, blobs: &[Vec<u8>]) -> Vec<Vec<u8>> {
    blobs
        .iter()
        .filter_map(|blob| decode_key_event_frame(blob).ok())
        .filter(|frame| frame.identifier() == *operator)
        .flat_map(|frame| {
            frame
                .events()
                .map(|event| event.unit().to_vec())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The page a [`RefreshRun`] reads next: `query` on the node `url` names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageRequest {
    /// The node.
    pub url: NodeUrl,
    /// The page.
    pub query: PageQuery,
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
    operator_set: Option<OperatorSet>,
    /// Per operator, by index in the operator set, what each source served.
    reads: Vec<Vec<SourceRead>>,
    phase: Phase,
    /// The index in `urls` of the source `walk` reads.
    at: usize,
    walk: Option<PageWalk<E>>,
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
        let mut run = Self {
            pointer: pointer.clone(),
            urls,
            held_record,
            candidates: Vec::new(),
            operator_set: None,
            reads: Vec::new(),
            phase: Phase::List,
            at: 0,
            walk: None,
            report: Refresh {
                outcome: RefreshOutcome::Unchanged,
                rejected: Vec::new(),
                unexhausted: Vec::new(),
                unresolved: Vec::new(),
            },
        };
        run.open_walk();
        run
    }

    /// The page the run reads next, or `None` once it read every routing id
    /// at every source. It names the same page until [`Self::feed`] answers
    /// it.
    #[must_use]
    pub fn next_request(&self) -> Option<PageRequest> {
        let walk = self.walk.as_ref()?;
        walk.next_query().map(|query| PageRequest {
            url: walk.url().clone(),
            query,
        })
    }

    /// Takes the source's answer to [`Self::next_request`], a page or the
    /// port's error; the error ends that source's walk, and the report keeps
    /// it.
    ///
    /// # Errors
    ///
    /// [`NoPendingPage`] when [`Self::next_request`] names no page.
    pub fn feed(&mut self, page: Result<Vec<PageBlob>, E>) -> Result<(), NoPendingPage> {
        let walk = self.walk.as_mut().ok_or(NoPendingPage)?;
        if walk.next_query().is_none() {
            return Err(NoPendingPage);
        }
        walk.feed(page);
        if walk.next_query().is_none() {
            self.close_walk();
            self.at += 1;
            self.open_walk();
        }
        Ok(())
    }

    /// Opens the walk at `(phase, at)`, moving to the next phase where
    /// `at` passed the last source, or leaves no walk once every operator
    /// was read.
    fn open_walk(&mut self) {
        loop {
            if let Some(url) = self.urls.get(self.at) {
                let routing_id = match self.phase {
                    Phase::List => node_list_routing_id(&self.pointer.genesis_hash),
                    Phase::Operator(index) => {
                        let Some(operator) = self
                            .operator_set
                            .as_ref()
                            .and_then(|set| set.operators().get(index))
                        else {
                            return;
                        };
                        routing_id(RoutingKind::KeyEvents, operator)
                    }
                };
                self.walk = Some(PageWalk::new(url.clone(), routing_id));
                return;
            }
            self.at = 0;
            let next = match self.phase {
                Phase::List => {
                    self.fix_operator_set();
                    0
                }
                Phase::Operator(index) => index + 1,
            };
            if next >= self.reads.len() {
                return;
            }
            self.phase = Phase::Operator(next);
        }
    }

    /// Reports every routing id the caller stopped the run before reading
    /// at a source as a short read of that source, and gives the operators
    /// such a source as a failed read with no event, so the classification
    /// counts it as a source that did not answer.
    fn mark_unread(&mut self) {
        let list_routing_id = node_list_routing_id(&self.pointer.genesis_hash);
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
            .map(|set| vec![Vec::new(); set.operators().len()])
            .unwrap_or_default();
    }

    /// Takes what the open walk read into the run.
    fn close_walk(&mut self) {
        let Some(walk) = self.walk.take() else {
            return;
        };
        let walk = walk.finish();
        match self.phase {
            Phase::List => {
                let list_routing_id = node_list_routing_id(&self.pointer.genesis_hash);
                for blob in &walk.blobs {
                    match step_one(blob, &self.pointer) {
                        Ok((record, genesis)) => {
                            if !self.candidates.iter().any(|held| held.record == record) {
                                self.candidates.push(Candidate {
                                    record,
                                    genesis,
                                    source: Some(walk.url.clone()),
                                });
                            }
                        }
                        Err(rejection) => {
                            self.report
                                .rejected
                                .push((Some(walk.url.clone()), rejection));
                        }
                    }
                }
                self.report.unexhausted.extend(short_read(
                    walk.url,
                    list_routing_id,
                    walk.exhaustion,
                    walk.failure,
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
                    walk.failure,
                ));
            }
        }
    }

    /// Resolves the operators, runs steps 2 and 3, and updates `state` in
    /// place; the caller persists it before it acts on the outcome. A walk
    /// still open is reported short, and every routing id the run did not
    /// reach is reported short and read as a source that failed.
    pub fn finish(mut self, state: &mut NodeListState, now: SystemTime) -> Refresh<E> {
        self.close_walk();
        self.mark_unread();
        let mut report = self.report;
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
        let held: Vec<HostAssignment> = state
            .operators
            .values()
            .filter_map(|floor| floor.assignment)
            .collect();
        let (held_passes, passing) = step_two(
            self.held_record.into_iter().chain(self.candidates),
            &held,
            &adopted_states,
            &mut report,
        );

        // Step 3: the floor, the drop, and the order of adoption.
        let held_sequence = state.adopted.as_ref().map(AcceptedNodeList::sequence);
        let floor = match (held_passes, held_sequence) {
            (true, Some(sequence)) => sequence.max(self.pointer.min_list_sequence),
            _ => self.pointer.min_list_sequence,
        };
        let dropped = held_sequence.filter(|_| !held_passes);
        let best = choose(passing, floor, &mut report);
        record_heads(state, &operator_set, &adopted_states);
        let Some((winner, assignments)) = best else {
            state.adopted = None;
            report.outcome = RefreshOutcome::NoneAccepted { dropped };
            return report;
        };
        for assignment in assignments {
            if let Some(entry) = state.operators.get_mut(&assignment.operator) {
                entry.assignment = Some(assignment);
            }
        }
        let unchanged = held_passes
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

/// Step 2 over each candidate: whether the held record (the one with no
/// source) passes, and every passing candidate with the assignments it was
/// accepted under.
fn step_two<E>(
    candidates: impl IntoIterator<Item = Candidate>,
    held: &[HostAssignment],
    adopted_states: &AdoptedStates,
    report: &mut Refresh<E>,
) -> (bool, Vec<(Candidate, Vec<HostAssignment>)>) {
    let mut held_passes = false;
    let mut passing = Vec::new();
    for candidate in candidates {
        match accept_adopted(&candidate.record, &candidate.genesis, held, adopted_states) {
            Ok(accepted) => {
                held_passes |= candidate.source.is_none();
                let assignments = accepted
                    .assignments()
                    .iter()
                    .map(|verified| *verified.assignment())
                    .collect();
                passing.push((candidate, assignments));
            }
            Err(rejection) => report.rejected.push((candidate.source, rejection)),
        }
    }
    (held_passes, passing)
}

/// Step 3's order of adoption over the passing candidates: each below
/// `floor` is refused, then the highest sequence wins, and at one sequence
/// the lowest `node_list_digest`.
fn choose<E>(
    passing: Vec<(Candidate, Vec<HostAssignment>)>,
    floor: u64,
    report: &mut Refresh<E>,
) -> Option<(Candidate, Vec<HostAssignment>)> {
    let mut best: Option<(Candidate, Vec<HostAssignment>)> = None;
    for (candidate, assignments) in passing {
        let sequence = candidate.record.sequence();
        if sequence < floor {
            report.rejected.push((
                candidate.source,
                NodeListRejection::BelowFloor { sequence, floor },
            ));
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
