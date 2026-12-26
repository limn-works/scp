//! Tests of node-list acceptance (`09-security-model.md` §9.6.3): step 2 in
//! [`accept_signers`], the page walk, the persisted state, and a refresh
//! over a source the test serves.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use scp_crypto::p256::sign_prehash_rfc6979;
use scp_did::{Identifier, KeyCondition, NodeUrl};
use scp_kel::{ResolvedState, RoutingKind, SourceExhaustion, node_list_routing_id, routing_id};

use super::*;
use crate::context::chain::{
    RecordSigRequest, RecordSigRequestConfig, SigningAssignment, signer_digest,
};
use crate::context::genesis::{OperatorSet, ReaderGenesis, genesis_hash_from_commitment};
use crate::context::host_assignment::current_assignment;
use crate::context::submission::HeldGenesis;
use crate::node::key_events::encode_key_event_frame;
use crate::node::list::{NodeListConfig, NodeListRecord};
use crate::test_kel::{Identity, TestResult, incept, key, point};
use scp_kel::MaybeSend;

/// One operator: its log, the seeds of its `#active` key and its host
/// pair.
#[derive(Clone)]
struct Op {
    log: Identity,
    active: u8,
    host: (u8, u8),
}

fn op(seed: u8) -> TestResult<Op> {
    let host = (seed.wrapping_add(3), seed.wrapping_add(4));
    Ok(Op {
        log: incept(seed, seed.wrapping_add(1), seed.wrapping_add(2))?.install_hosts(&[host])?,
        active: seed.wrapping_add(1),
        host,
    })
}

impl Op {
    fn id(&self) -> Identifier {
        self.log.identifier
    }
}

/// A node-list context over operators.
struct Ctx {
    set: OperatorSet,
    rest: [u8; 32],
}

impl Ctx {
    fn new(threshold: u32, ops: &[&Op]) -> TestResult<Self> {
        Self::with_rest(threshold, ops, [0x5d; 32])
    }

    fn with_rest(threshold: u32, ops: &[&Op], rest: [u8; 32]) -> TestResult<Self> {
        let mut ids: Vec<Identifier> = ops.iter().map(|op| op.id()).collect();
        ids.sort();
        Ok(Self {
            set: OperatorSet::new(threshold, &ids, ids[0])?,
            rest,
        })
    }

    fn genesis_hash(&self) -> [u8; 32] {
        genesis_hash_from_commitment(&self.set, &self.rest)
    }

    fn committed(&self) -> TestResult<CommittedGenesis> {
        Ok(CommittedGenesis::verify(
            &self.set,
            &self.rest,
            &self.genesis_hash(),
        )?)
    }

    /// `op`'s assignment of `host` at its head, at `assign_seq`, signed by
    /// the key `signing` seeds.
    fn assignment_by(
        &self,
        op: &Op,
        host: (u8, u8),
        assign_seq: u64,
        signing: u8,
    ) -> TestResult<HostAssignment> {
        let mut assignment = HostAssignment {
            operator: op.id(),
            assign_seq,
            host_key: point(host.0),
            host_wrap_key: point(host.1),
            key_state_head: op.log.head,
            signature: [0; 64],
        };
        assignment.signature = sign_prehash_rfc6979(
            &key(signing),
            &assignment.assignment_digest(&self.genesis_hash()),
        )?;
        Ok(assignment)
    }

    fn assignment(&self, op: &Op) -> TestResult<HostAssignment> {
        self.assignment_by(op, op.host, 0, op.active)
    }

    /// The record at `sequence` naming `url`, carrying `assignments`, signed
    /// by each of `signers` under its carried assignment and its host key.
    fn record(
        &self,
        sequence: u64,
        url: &str,
        assignments: &[HostAssignment],
        signers: &[&Op],
    ) -> TestResult<ReceivedNodeListRecord> {
        let mut record = NodeListRecord::new(NodeListConfig {
            operator_set: self.set,
            rest_digest: self.rest,
            sequence,
            assignments: assignments.to_vec(),
            urls: vec![NodeUrl::new(url)?],
        })?;
        let held = HeldGenesis::for_testing(self.genesis_hash());
        let mut signers: Vec<&Op> = signers.to_vec();
        signers.sort_by_key(|op| op.id());
        let mut sigs = Vec::new();
        for signer in signers {
            let state = signer.log.resolved()?;
            let carried = assignments
                .iter()
                .find(|assignment| assignment.operator == signer.id())
                .ok_or("the signer's assignment is not carried")?;
            let current = current_assignment(
                ReaderGenesis::Held(&held),
                &[carried.accept_current(ReaderGenesis::Held(&held), &state)?],
                &state,
            )?;
            let request = RecordSigRequest::new(RecordSigRequestConfig {
                record: &record,
                assignment: SigningAssignment::Current(&current),
                operator_state: &state,
            })?;
            let signature = sign_prehash_rfc6979(&key(signer.host.0), &request.digest())?;
            sigs.push(request.signed(signature)?);
        }
        for sig in sigs {
            record.push_signature(sig)?;
        }
        Ok(ReceivedNodeListRecord::decode_frame(
            &record.encode_frame(),
        )?)
    }

    /// The record every one of `ops` assigns and signs.
    fn signed_by_all(
        &self,
        sequence: u64,
        url: &str,
        ops: &[&Op],
    ) -> TestResult<ReceivedNodeListRecord> {
        let assignments = ops
            .iter()
            .map(|op| self.assignment(op))
            .collect::<TestResult<Vec<_>>>()?;
        self.record(sequence, url, &assignments, ops)
    }
}

/// A step-2 port that serves fixed states and counts its reads.
struct Counting {
    states: BTreeMap<Identifier, Vec<ResolvedState>>,
    reads: usize,
}

impl Counting {
    fn of(ops: &[&Op]) -> TestResult<Self> {
        let mut states = BTreeMap::new();
        for op in ops {
            states.insert(op.id(), vec![op.log.resolved()?]);
        }
        Ok(Self { states, reads: 0 })
    }
}

impl Counting {
    /// Every chain held for `operator`, counting the read.
    fn chains(&mut self, operator: &Identifier) -> Vec<ResolvedState> {
        self.reads += 1;
        self.states.get(operator).cloned().unwrap_or_default()
    }
}

/// Step 2 driven as a node or a reader drives it: each operator the check
/// names, read from `port`.
fn accept_signers(
    record: &ReceivedNodeListRecord,
    genesis: &CommittedGenesis,
    held: &[HostAssignment],
    port: &mut Counting,
) -> Result<AcceptedSigners<ResolvedState>, NodeListRejection> {
    let mut check = SignerCheck::begin(record, genesis, held)?;
    while let Some(pending) = check.next_operator() {
        let chains = port.chains(pending.operator());
        check.offer(&pending, chains)?;
    }
    check.finish()
}

/// Polls `future` to completion: every port here answers at once.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

fn rejection<C>(
    result: &Result<AcceptedSigners<C>, NodeListRejection>,
) -> Option<NodeListRejection> {
    result.as_ref().err().copied()
}

// --- the reader's genesis -------------------------------------------------

/// F42: an assignment accepted under a held genesis is the same accepted
/// assignment under the committed genesis of the same context, and a
/// committed genesis of another context refuses it.
#[test]
fn accept_current_reads_either_genesis() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let assignment = ctx.assignment(&a)?;
    let state = a.log.resolved()?;
    let held = HeldGenesis::for_testing(ctx.genesis_hash());
    let committed = ctx.committed()?;
    let by_held = assignment.accept_current(ReaderGenesis::Held(&held), &state)?;
    let by_committed = assignment.accept_current(ReaderGenesis::Committed(&committed), &state)?;
    assert_eq!(by_held, by_committed);
    let other = Ctx::with_rest(1, &[&a], [0x5e; 32])?.committed()?;
    assert!(
        assignment
            .accept_current(ReaderGenesis::Committed(&other), &state)
            .is_err()
    );
    Ok(())
}

// --- step 2 ---------------------------------------------------------------

/// A record that every operator assigns and signs passes step 2 at the
/// threshold, and step 2 reports each counted signer.
#[test]
fn accept_signers_accepts_a_record_at_the_threshold() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a, &b])?;
    let mut port = Counting::of(&[&a, &b])?;
    let accepted =
        accept_signers(&record, &ctx.committed()?, &[], &mut port).map_err(|_| "step 2 refused")?;
    assert_eq!(accepted.counted().len(), 2);
    assert_eq!(accepted.assignments().len(), 2);
    assert_eq!(port.reads, 2);
    Ok(())
}

/// F43: an operator that retires the host key it signed with leaves a
/// record below the threshold: the assignment is still its current one,
/// and the signature no longer counts.
///
/// Mutant (run, then restored): `counts`' check that the host key is
/// `Current` at the chain's head removed, so the retired key counts and
/// the record passes.
#[test]
fn accept_signers_refuses_a_retired_host_key() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a, &b])?;
    let retired = Op {
        log: b.log.clone().drop_host(b.host.0, KeyCondition::Retired)?,
        ..b
    };
    let mut port = Counting::of(&[&a, &retired])?;
    assert_eq!(
        rejection(&accept_signers(&record, &ctx.committed()?, &[], &mut port)),
        Some(NodeListRejection::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    Ok(())
}

/// Step 2 counts an operator once, however many of its chains list its
/// host key: with B's host key retired, A's signature under two chains of
/// A is one signature, below a threshold of two.
///
/// Mutant (run, then restored): a signature counted once per chain that
/// passes it, so A counts twice and the record passes.
#[test]
fn accept_signers_counts_an_operator_once_across_its_chains() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a, &b])?;
    let mut port = Counting::of(&[])?;
    let state = a.log.resolved()?;
    port.states.insert(a.id(), vec![state.clone(), state]);
    port.states.insert(
        b.id(),
        vec![
            b.log
                .clone()
                .drop_host(b.host.0, KeyCondition::Retired)?
                .resolved()?,
        ],
    );
    assert_eq!(
        rejection(&accept_signers(&record, &ctx.committed()?, &[], &mut port)),
        Some(NodeListRejection::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    Ok(())
}

/// F43: a chain of another operator verifies no operator's assignment.
#[test]
fn accept_signers_refuses_another_operators_chain() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a])?;
    let mut port = Counting::of(&[])?;
    port.states.insert(a.id(), vec![b.log.resolved()?]);
    assert!(matches!(
        rejection(&accept_signers(&record, &ctx.committed()?, &[], &mut port)),
        Some(NodeListRejection::Assignment { operator, .. }) if operator == a.id()
    ));
    Ok(())
}

/// Step 2 refuses a record whose named signatures fall short of the
/// threshold before it reads any chain.
///
/// Mutant (run, then restored): the count before the reads removed, so the
/// port counts reads.
#[test]
fn accept_signers_refuses_below_the_threshold_before_any_read() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.record(
        1,
        "wss://n.example.com/scp/v1",
        &[ctx.assignment(&a)?, ctx.assignment(&b)?],
        &[&a],
    )?;
    let mut port = Counting::of(&[&a, &b])?;
    assert_eq!(
        rejection(&accept_signers(&record, &ctx.committed()?, &[], &mut port)),
        Some(NodeListRejection::BelowThreshold {
            counted: 1,
            threshold: 2
        })
    );
    assert_eq!(port.reads, 0);
    Ok(())
}

/// Step 2 reads first the assignments the record signatures name: a record
/// carrying A's honest assignment first and B's forged one, which B's
/// forged signature names, is refused after one read, of B's chain.
///
/// Mutant (run, then restored): the assignments read in record order, so
/// the port counts two reads.
#[test]
fn accept_signers_reads_the_signed_assignments_first() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let (low, high) = if a.id() < b.id() { (a, b) } else { (b, a) };
    let ctx = Ctx::new(1, &[&low, &high])?;
    // The impostor signs `high`'s assignment and the record with keys of its
    // own; it holds no key of either operator.
    let forged_host = (0xF1, 0xF2);
    let forged = ctx.assignment_by(&high, forged_host, 0, 0xF0)?;
    let impostor = Op {
        host: forged_host,
        ..high.clone()
    };
    let unsigned = NodeListRecord::new(NodeListConfig {
        operator_set: ctx.set,
        rest_digest: ctx.rest,
        sequence: 1,
        assignments: vec![ctx.assignment(&low)?, forged],
        urls: Vec::new(),
    })?;
    // The frame with its `BE32(0)` signature count replaced by the one raw
    // `record_sig` the impostor writes.
    let head = impostor.log.head;
    let digest = signer_digest(
        &unsigned.node_list_digest(),
        &impostor.id(),
        &point(forged_host.0),
        &head,
    );
    let mut frame = unsigned.encode_frame();
    frame.truncate(frame.len() - 4);
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(impostor.id().as_bytes());
    frame.extend_from_slice(&point(forged_host.0));
    frame.extend_from_slice(&head);
    frame.extend_from_slice(&sign_prehash_rfc6979(&key(forged_host.0), &digest)?);
    let record = ReceivedNodeListRecord::decode_frame(&frame)?;
    check_own_signatures(&record)?;
    let mut port = Counting::of(&[&low, &high])?;
    assert!(matches!(
        rejection(&accept_signers(&record, &ctx.committed()?, &[], &mut port)),
        Some(NodeListRejection::Assignment { operator, .. }) if operator == high.id()
    ));
    assert_eq!(port.reads, 1);
    Ok(())
}

/// Step 2 refuses a carried assignment that a held assignment of a higher
/// order supersedes: it is not its operator's current assignment.
///
/// Mutant (run, then restored): the current-assignment check skipped, so
/// the record passes.
#[test]
fn accept_signers_refuses_an_assignment_that_is_not_current() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a])?;
    let later = ctx.assignment_by(&a, a.host, 1, a.active)?;
    let mut port = Counting::of(&[&a])?;
    assert_eq!(
        rejection(&accept_signers(
            &record,
            &ctx.committed()?,
            &[later],
            &mut port
        )),
        Some(NodeListRejection::NotCurrentAssignment { operator: a.id() })
    );
    let mut port = Counting::of(&[&a])?;
    assert!(
        accept_signers(
            &record,
            &ctx.committed()?,
            &[ctx.assignment(&a)?],
            &mut port
        )
        .is_ok()
    );
    Ok(())
}

/// Step 2 refuses a record of another context and an operator no chain is
/// held for.
#[test]
fn accept_signers_refuses_another_context_and_an_unresolved_operator() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a])?;
    let other = Ctx::with_rest(1, &[&a], [0x5e; 32])?.committed()?;
    let mut port = Counting::of(&[&a])?;
    assert_eq!(
        rejection(&accept_signers(&record, &other, &[], &mut port)),
        Some(NodeListRejection::Commitment(CommitmentMismatch))
    );
    let mut empty = Counting::of(&[])?;
    assert_eq!(
        rejection(&accept_signers(&record, &ctx.committed()?, &[], &mut empty)),
        Some(NodeListRejection::OperatorUnresolved { operator: a.id() })
    );
    Ok(())
}

/// "What a node keeps": a record with no signature is refused before any
/// read.
#[test]
fn check_own_signatures_refuses_an_unsigned_record() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.record(1, "wss://n.example.com/scp/v1", &[ctx.assignment(&a)?], &[])?;
    assert_eq!(
        check_own_signatures(&record),
        Err(NodeListRejection::Unsigned)
    );
    let signed = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a])?;
    assert_eq!(check_own_signatures(&signed), Ok(()));
    Ok(())
}

// --- the page walk --------------------------------------------------------

/// The blobs a [`Served`] holds, by node URL and routing id.
type Pages = BTreeMap<(String, [u8; 32]), Vec<PageBlob>>;

/// A source serving fixed blobs per (URL, routing id), `page` at a time,
/// that fails at the URLs `failing` names and counts its queries.
#[derive(Default)]
struct Served {
    blobs: Mutex<Pages>,
    failing: Vec<String>,
    stuck: bool,
    page: usize,
    queries: AtomicUsize,
}

impl Served {
    fn serve(&self, url: &NodeUrl, routing: [u8; 32], blob: Vec<u8>) -> TestResult {
        let blob_id: [u8; 32] =
            sha2::Digest::finalize(sha2::Digest::chain_update(sha2::Sha256::default(), &blob))
                .into();
        let mut blobs = self.blobs.lock().map_err(|_| "poisoned")?;
        let at = blobs.entry((url.as_str().to_owned(), routing)).or_default();
        let stored_at = u64::try_from(at.len())?;
        at.push(PageBlob {
            blob_id,
            stored_at,
            blob,
        });
        drop(blobs);
        Ok(())
    }

    fn clear(&self) -> TestResult {
        self.blobs.lock().map_err(|_| "poisoned")?.clear();
        Ok(())
    }
}

impl NodeListSource for Served {
    type Error = &'static str;

    fn query_page(
        &self,
        url: &NodeUrl,
        query: PageQuery,
    ) -> impl Future<Output = Result<Vec<PageBlob>, Self::Error>> + MaybeSend {
        self.queries.fetch_add(1, Ordering::SeqCst);
        let page = if self.failing.iter().any(|failing| failing == url.as_str()) {
            Err("the node is unreachable")
        } else {
            let blobs = self.blobs.lock().map_err(|_| "poisoned");
            blobs.map(|blobs| {
                blobs
                    .get(&(url.as_str().to_owned(), query.routing_id))
                    .map(|held| {
                        held.iter()
                            .filter(|blob| {
                                self.stuck
                                    || query
                                        .after
                                        .is_none_or(|after| (blob.stored_at, blob.blob_id) > after)
                            })
                            .take(self.page.max(1))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default()
            })
        };
        std::future::ready(page)
    }
}

/// Drives `walk` over `source` to its end.
fn drive<S: NodeListSource>(source: &S, mut walk: PageWalk<S::Error>) -> SourceWalk<S::Error> {
    while let Some(query) = walk.next_query() {
        let url = walk.url().clone();
        walk.feed(block_on(source.query_page(&url, query)));
    }
    walk.finish()
}

fn read_source<S: NodeListSource>(
    source: &S,
    url: &NodeUrl,
    routing_id: [u8; 32],
) -> SourceWalk<S::Error> {
    drive(source, PageWalk::new(url.clone(), routing_id))
}

fn read_source_within<S: NodeListSource>(
    source: &S,
    url: &NodeUrl,
    routing_id: [u8; 32],
    bound: u64,
) -> SourceWalk<S::Error> {
    drive(source, PageWalk::within(url.clone(), routing_id, bound))
}

/// One refresh driven over `source` to its end.
fn refresh<S: NodeListSource>(
    source: &S,
    pointer: &NodeListPointer,
    state: &mut NodeListState,
    now: SystemTime,
) -> Refresh<S::Error> {
    let mut run = RefreshRun::new(pointer, state);
    while let Some(request) = run.next_request() {
        let page = block_on(source.query_page(&request.url, request.query));
        if run.feed(page).is_err() {
            break;
        }
    }
    run.finish(state, now)
}

const NODE: &str = "wss://n.example.com/scp/v1";
const OTHER_NODE: &str = "wss://m.example.com/scp/v1";

/// R9: a walk reads page after page until a page returns no blob.
#[test]
fn read_source_pages_to_exhaustion() -> TestResult {
    let source = Served {
        page: 2,
        ..Served::default()
    };
    let url = NodeUrl::new(NODE)?;
    for at in 0u8..5 {
        source.serve(&url, [7; 32], vec![at])?;
    }
    let walk = read_source(&source, &url, [7; 32]);
    assert_eq!(walk.exhaustion, SourceExhaustion::Exhausted);
    assert_eq!(walk.blobs, (0u8..5).map(|at| vec![at]).collect::<Vec<_>>());
    assert_eq!(source.queries.load(Ordering::SeqCst), 4);
    Ok(())
}

/// R9: a port error ends the walk as `Failed` and is kept.
#[test]
fn read_source_keeps_a_port_failure() -> TestResult {
    let source = Served {
        failing: vec![NODE.to_owned()],
        ..Served::default()
    };
    let walk = read_source(&source, &NodeUrl::new(NODE)?, [7; 32]);
    assert_eq!(walk.exhaustion, SourceExhaustion::Failed);
    assert_eq!(walk.failure, Some("the node is unreachable"));
    Ok(())
}

/// A node that serves a cursor twice ends the walk as `Failed`, so it
/// cannot hold the walk forever.
#[test]
fn read_source_ends_on_a_cursor_that_does_not_advance() -> TestResult {
    let source = Served {
        stuck: true,
        ..Served::default()
    };
    let url = NodeUrl::new(NODE)?;
    source.serve(&url, [7; 32], vec![1])?;
    let walk = read_source(&source, &url, [7; 32]);
    assert_eq!(walk.exhaustion, SourceExhaustion::Failed);
    assert_eq!(walk.blobs, vec![vec![1]]);
    Ok(())
}

/// R9: the walk stops at the fetch bound.
#[test]
fn read_source_stops_at_the_fetch_bound() -> TestResult {
    let source = Served::default();
    let url = NodeUrl::new(NODE)?;
    for at in 0u8..3 {
        source.serve(&url, [7; 32], vec![at; 100])?;
    }
    let walk = read_source_within(&source, &url, [7; 32], 300);
    assert_eq!(walk.exhaustion, SourceExhaustion::StoppedAtFetchBound);
    assert_eq!(walk.blobs.len(), 2);
    Ok(())
}

// --- refresh --------------------------------------------------------------

/// A pointer at `ctx` with `bootstrap` and `min_list_sequence`.
fn pointer(ctx: &Ctx, bootstrap: &[&str], min_list_sequence: u64) -> TestResult<NodeListPointer> {
    Ok(NodeListPointer {
        genesis_hash: ctx.genesis_hash(),
        bootstrap: bootstrap
            .iter()
            .map(|url| NodeUrl::new(url))
            .collect::<Result<_, _>>()?,
        min_list_sequence,
    })
}

/// Serves each operator's whole log at its `scp:did:` routing id on `url`.
fn serve_logs(source: &Served, url: &str, ops: &[&Op]) -> TestResult {
    let url = NodeUrl::new(url)?;
    for op in ops {
        let units: Vec<&[u8]> = op.log.units().iter().map(Vec::as_slice).collect();
        source.serve(
            &url,
            routing_id(RoutingKind::KeyEvents, &op.id()),
            encode_key_event_frame(&op.id(), 0, &units)?,
        )?;
    }
    Ok(())
}

fn serve_record(source: &Served, url: &str, record: &ReceivedNodeListRecord) -> TestResult {
    source.serve(
        &NodeUrl::new(url)?,
        node_list_routing_id(record.genesis_hash()),
        record.encode_frame(),
    )
}

/// Step 3: a record that passes steps 1 and 2 is adopted, and the state
/// records the operator's head and current assignment.
#[test]
fn refresh_adopts_a_passing_record() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    let record = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    serve_record(&source, NODE, &record)?;
    let mut state = NodeListState::default();
    let report = refresh(
        &source,
        &pointer(&ctx, &[NODE], 1)?,
        &mut state,
        SystemTime::now(),
    );
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    let adopted = state.adopted().ok_or("no list adopted")?;
    assert_eq!(adopted.urls(), &[NodeUrl::new(OTHER_NODE)?]);
    let floor = state.operators().get(&a.id()).ok_or("no floor")?;
    assert_eq!(floor.head, a.log.head);
    assert_eq!(floor.assignment, Some(ctx.assignment(&a)?));
    Ok(())
}

/// Step 1: a record of another context, self-consistent under its own
/// `genesis_hash` field and served at the pointer's routing id, is refused
/// with `Commitment`.
///
/// Mutants (run, then restored): step 1 skipped, and `verify` passed the
/// record's own `genesis_hash`: each adopts the record.
#[test]
fn refresh_refuses_a_record_of_another_context() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let other = Ctx::with_rest(1, &[&a], [0x5e; 32])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    let foreign = other.signed_by_all(1, OTHER_NODE, &[&a])?;
    source.serve(
        &NodeUrl::new(NODE)?,
        node_list_routing_id(&ctx.genesis_hash()),
        foreign.encode_frame(),
    )?;
    let mut state = NodeListState::default();
    let report = refresh(
        &source,
        &pointer(&ctx, &[NODE], 1)?,
        &mut state,
        SystemTime::now(),
    );
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    assert_eq!(
        report.rejected,
        vec![(
            Some(NodeUrl::new(NODE)?),
            NodeListRejection::Commitment(CommitmentMismatch)
        )]
    );
    assert!(state.adopted().is_none());
    Ok(())
}

/// Step 3: a record below the pointer's `min_list_sequence` is refused.
#[test]
fn refresh_refuses_a_record_below_the_release_floor() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(1, OTHER_NODE, &[&a])?)?;
    let mut state = NodeListState::default();
    let report = refresh(
        &source,
        &pointer(&ctx, &[NODE], 2)?,
        &mut state,
        SystemTime::now(),
    );
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    assert_eq!(
        report.rejected,
        vec![(
            Some(NodeUrl::new(NODE)?),
            NodeListRejection::BelowReleaseFloor {
                sequence: 1,
                min_list_sequence: 2
            }
        )]
    );
    Ok(())
}

/// Step 3: while the adopted record passes, a record below its sequence is
/// refused, and the adopted record stays.
#[test]
fn refresh_keeps_the_floor_of_a_passing_record() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(2, OTHER_NODE, &[&a])?)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    source.clear()?;
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(1, NODE, &[&a])?)?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert!(report.rejected.contains(&(
        Some(NodeUrl::new(NODE)?),
        NodeListRejection::BelowFloor {
            sequence: 1,
            floor: 2
        }
    )));
    assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(2));
    Ok(())
}

/// Step 3: an adopted record that stops passing step 2 is dropped with its
/// floor, and a passing record at a lower sequence is adopted.
///
/// Mutant (run, then restored): the floor of the dropped record kept, so
/// the lower record is refused and no list is held.
#[test]
fn refresh_drops_a_record_that_stops_passing_with_its_floor() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(2, OTHER_NODE, &[&a])?)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    // A rotates the host key the adopted record is signed under, and signs
    // a record at sequence 1 under its new assignment.
    let new_host = (0x1D, 0x1E);
    let rotated = Op {
        log: a
            .log
            .clone()
            .rotate_host(a.host.0, new_host.0, new_host.1)?,
        host: new_host,
        ..a
    };
    source.clear()?;
    serve_logs(&source, NODE, &[&rotated])?;
    serve_record(&source, NODE, &ctx.signed_by_all(1, NODE, &[&rotated])?)?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: Some(2)
        }
    );
    assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(1));
    Ok(())
}

/// Step 3: of two passing records at one sequence the lowest
/// `node_list_digest` wins, whichever was served or adopted first.
///
/// Mutant (run, then restored): the first-received record preferred at one
/// sequence, so the higher digest is adopted.
#[test]
fn refresh_prefers_the_lowest_digest_at_one_sequence() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let one = ctx.signed_by_all(1, NODE, &[&a])?;
    let two = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    let (low, high) = if one.node_list_digest() < two.node_list_digest() {
        (one, two)
    } else {
        (two, one)
    };
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &high)?;
    serve_record(&source, NODE, &low)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(
        state.adopted().map(AcceptedNodeList::node_list_digest),
        Some(low.node_list_digest())
    );
    // Adopted first, the higher digest still loses to the lower one.
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &high)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    serve_record(&source, NODE, &low)?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert_eq!(
        state.adopted().map(AcceptedNodeList::node_list_digest),
        Some(low.node_list_digest())
    );
    Ok(())
}

/// Step 3: an operator whose served log ends below the head the party
/// persisted for it is unresolved, so the record its signature carries
/// stops passing.
#[test]
fn refresh_refuses_an_operator_log_below_its_persisted_head() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    let record = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    serve_record(&source, NODE, &record)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    let shorter = Op {
        log: incept(0x10, 0x11, 0x12)?,
        ..a
    };
    source.clear()?;
    serve_logs(&source, NODE, &[&shorter])?;
    serve_record(&source, NODE, &record)?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(
        report.unresolved,
        vec![(a.id(), OperatorUnresolved::BelowPersistedHead)]
    );
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: Some(1) }
    );
    Ok(())
}

/// A refresh reads every bootstrap node and every node of the held list,
/// and reports a source that failed.
#[test]
fn refresh_reads_bootstrap_and_listed_nodes() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served {
        failing: vec![NODE.to_owned()],
        ..Served::default()
    };
    serve_logs(&source, OTHER_NODE, &[&a])?;
    serve_record(
        &source,
        OTHER_NODE,
        &ctx.signed_by_all(1, OTHER_NODE, &[&a])?,
    )?;
    let mut state = NodeListState::default();
    let report = refresh(
        &source,
        &pointer(&ctx, &[NODE, OTHER_NODE], 1)?,
        &mut state,
        SystemTime::now(),
    );
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    assert!(
        report
            .unexhausted
            .iter()
            .any(|read| read.url.as_str() == NODE && read.failure.is_some())
    );
    Ok(())
}

// --- the persisted state --------------------------------------------------

/// The state's bytes decode to the same state, and decoding re-runs step 1
/// against the pointer.
#[test]
fn node_list_state_round_trips_and_rechecks_step_one() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(1, OTHER_NODE, &[&a])?)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    let bytes = state.encode();
    assert_eq!(NodeListState::decode(&bytes, &pointer)?, state);
    assert_eq!(
        NodeListState::decode(&NodeListState::default().encode(), &pointer)?,
        NodeListState::default()
    );
    let other = NodeListPointer {
        genesis_hash: [0x11; 32],
        ..pointer.clone()
    };
    assert_eq!(
        NodeListState::decode(&bytes, &other),
        Err(PersistedListError::Record(NodeListRejection::Commitment(
            CommitmentMismatch
        )))
    );
    let raised = NodeListPointer {
        min_list_sequence: 2,
        ..pointer.clone()
    };
    assert!(matches!(
        NodeListState::decode(&bytes, &raised),
        Err(PersistedListError::Record(
            NodeListRejection::BelowReleaseFloor { .. }
        ))
    ));
    Ok(())
}

/// Each malformed persisted state is refused with its own error.
#[test]
fn node_list_state_refuses_each_malformed_field() {
    let pointer = NodeListPointer {
        genesis_hash: [0; 32],
        bootstrap: Vec::new(),
        min_list_sequence: 1,
    };
    let decode = |bytes: &[u8]| NodeListState::decode(bytes, &pointer);
    assert_eq!(decode(&[]), Err(PersistedListError::Truncated));
    assert_eq!(decode(&[2]), Err(PersistedListError::Version(2)));
    assert_eq!(decode(&[1, 2]), Err(PersistedListError::Presence(2)));
    assert_eq!(decode(&[1, 0, 0, 0]), Err(PersistedListError::Truncated));
    assert_eq!(
        decode(&[1, 0, 0, 0, 0, 17]),
        Err(PersistedListError::TooManyOperators(17))
    );
    let floor = |id: u8| {
        let mut out = vec![id; 32];
        out.extend_from_slice(&[0; 32]);
        out.extend_from_slice(&1u64.to_be_bytes());
        out.push(0);
        out
    };
    let mut unordered = vec![1, 0, 0, 0, 0, 2];
    unordered.extend(floor(2));
    unordered.extend(floor(1));
    assert_eq!(decode(&unordered), Err(PersistedListError::OperatorOrder));
    let mut trailing = vec![1, 0, 0, 0, 0, 1];
    trailing.extend(floor(1));
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(PersistedListError::TrailingBytes(1)));
    let mut presence = vec![1, 0, 0, 0, 0, 1];
    let mut bad = floor(1);
    if let Some(last) = bad.last_mut() {
        *last = 3;
    }
    presence.extend(bad);
    assert_eq!(decode(&presence), Err(PersistedListError::Presence(3)));
}

/// A persisted assignment of another operator than the entry's is refused.
#[test]
fn node_list_state_refuses_an_assignment_of_another_operator() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a])?;
    let mut operators = BTreeMap::new();
    operators.insert(
        a.id(),
        OperatorFloor {
            head: a.log.head,
            sequence: 1,
            assignment: Some(ctx.assignment(&b)?),
        },
    );
    let state = NodeListState {
        adopted: None,
        operators,
    };
    assert_eq!(
        NodeListState::decode(&state.encode(), &pointer(&ctx, &[], 1)?),
        Err(PersistedListError::Assignment(None))
    );
    Ok(())
}

/// A refusal names an operator by its identifier.
#[test]
fn node_list_rejection_names_an_operator_by_identifier() -> TestResult {
    let a = op(0x10)?;
    let text = NodeListRejection::NotCurrentAssignment { operator: a.id() }.to_string();
    assert!(text.contains(&a.id().to_string()));
    Ok(())
}

// --- the caller-driven runs -------------------------------------------------

/// Step 2 takes chains only for the operator it names now: a second token
/// for an operator already fed is refused, and so is a finish before every
/// operator was fed.
///
/// Mutant (run, then restored): `offer` takes any token, so the stale one
/// is accepted.
#[test]
fn signer_check_takes_chains_only_for_the_operator_it_names() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(2, &[&a, &b])?;
    let record = ctx.signed_by_all(1, NODE, &[&a, &b])?;
    let genesis = ctx.committed()?;
    let mut port = Counting::of(&[&a, &b])?;
    let mut check = SignerCheck::begin(&record, &genesis, &[])?;
    let (Some(first), Some(stale)) = (check.next_operator(), check.next_operator()) else {
        return Err("step 2 named no operator".into());
    };
    let operator = *first.operator();
    check.offer(&first, port.chains(&operator))?;
    assert_eq!(
        check.offer(&stale, port.chains(&operator)),
        Err(NodeListRejection::OperatorUnresolved { operator })
    );
    let Some(pending) = check.next_operator() else {
        return Err("step 2 named one operator of two".into());
    };
    assert_eq!(
        check.finish().err(),
        Some(NodeListRejection::OperatorUnresolved {
            operator: *pending.operator()
        })
    );
    Ok(())
}

/// A refresh run refuses a page once it asked for no further page.
#[test]
fn refresh_run_refuses_a_page_after_its_last() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    let state = NodeListState::default();
    let mut run = RefreshRun::new(&pointer(&ctx, &[NODE], 1)?, &state);
    while let Some(request) = run.next_request() {
        run.feed(block_on(source.query_page(&request.url, request.query)))?;
    }
    assert_eq!(run.feed(Ok(Vec::new())), Err(NoPendingPage));
    Ok(())
}

/// A caller that stops a refresh early gets every routing id it did not
/// finish reading reported short, and nothing it did not read is adopted.
///
/// Mutant (run, then restored): `finish` skips marking the unread routing
/// ids, so the operator's read is reported nowhere.
#[test]
fn refresh_run_stopped_early_reports_every_unread_source() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    let record = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    serve_record(&source, NODE, &record)?;
    let mut state = NodeListState::default();
    let mut run = RefreshRun::new(&pointer(&ctx, &[NODE], 1)?, &state);
    let Some(request) = run.next_request() else {
        return Err("the run named no page".into());
    };
    run.feed(block_on(source.query_page(&request.url, request.query)))?;
    let report = run.finish(&mut state, SystemTime::now());
    let short: Vec<[u8; 32]> = report
        .unexhausted
        .iter()
        .map(|read| read.routing_id)
        .collect();
    assert_eq!(
        short,
        vec![
            node_list_routing_id(&ctx.genesis_hash()),
            routing_id(RoutingKind::KeyEvents, &a.id())
        ]
    );
    assert!(!matches!(report.outcome, RefreshOutcome::Adopted { .. }));
    assert!(state.adopted().is_none());
    Ok(())
}
