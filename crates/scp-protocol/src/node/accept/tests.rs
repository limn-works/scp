//! Tests of node-list acceptance (`09-security-model.md` §9.6.3): step 2 in
//! [`accept_signers`], the page walk, the persisted state, and a refresh
//! over a source the test serves.

use crate::crypto::anchored_key::{AnchoredKeyError, FreshState, ReadChain};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use scp_crypto::SignatureContext;
use scp_did::{Identifier, KeyCondition, NodeUrl};
use scp_kel::{ResolvedState, RoutingKind, SourceExhaustion, node_list_routing_id, routing_id};

use super::*;
use crate::context::chain::{
    RecordSigRequest, RecordSigRequestConfig, SigningAssignment, signer_preimage,
};
use crate::context::genesis::{
    MAX_OPERATORS, OperatorSet, ReaderGenesis, genesis_hash_from_commitment,
};
use crate::context::host_assignment::current_assignment;
use crate::context::submission::HeldGenesis;
use crate::crypto::forgeries::{self, Forgery, sign_active};
use crate::node::key_events::encode_key_event_frame;
use crate::node::list::{MAX_NODE_LIST_RECORDS_PER_SOURCE, NodeListConfig, NodeListRecord};
use crate::node::pointer::NodeListPointerConfig;
use crate::test_kel::{Identity, TestResult, incept, key, key_id, wrap_key_id};
use scp_crypto::signature_field::ScpSignature;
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
        let signer = key(signing)?;
        let mut assignment = HostAssignment {
            operator: op.id(),
            assign_seq,
            host_key_id: key_id(host.0)?,
            host_wrap_key_id: wrap_key_id(host.1)?,
            key_state_head: op.log.head,
            signature: sign_active(&signer, b"unsigned")?,
        };
        assignment.signature =
            sign_active(&signer, &assignment.signed_preimage(&self.genesis_hash()))?;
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
                &[carried.accept_current(
                    ReaderGenesis::Held(&held),
                    &FreshState::check(&state, SystemTime::now())?,
                )?],
                &state,
            )?;
            let request = RecordSigRequest::new(RecordSigRequestConfig {
                record: &record,
                assignment: SigningAssignment::Current(&current),
                operator_state: &state,
                now: SystemTime::now(),
            })?;
            let signature = forgeries::sign(
                &key(signer.host.0)?,
                &request.signed_preimage(),
                SignatureContext::Host,
            )?;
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
        check.offer(&pending, chains, SystemTime::now())?;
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
    let by_held = assignment.accept_current(
        ReaderGenesis::Held(&held),
        &FreshState::check(&state, SystemTime::now())?,
    )?;
    let by_committed = assignment.accept_current(
        ReaderGenesis::Committed(&committed),
        &FreshState::check(&state, SystemTime::now())?,
    )?;
    assert_eq!(by_held, by_committed);
    let other = Ctx::with_rest(1, &[&a], [0x5e; 32])?.committed()?;
    assert!(
        assignment
            .accept_current(
                ReaderGenesis::Committed(&other),
                &FreshState::check(&state, SystemTime::now())?
            )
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
    let preimage = signer_preimage(
        &unsigned.node_list_digest(),
        &impostor.id(),
        &key_id(forged_host.0)?,
        &impostor.log.head,
    );
    let signature = forgeries::sign(&key(forged_host.0)?, &preimage, SignatureContext::Host)?;
    let record = with_one_sig(&unsigned, &impostor, &signature)?;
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

/// `unsigned`'s frame with its `BE32(0)` signature count replaced by one raw
/// `record_sig` by `signer`'s host key, as an attacker can write it.
fn with_one_sig(
    unsigned: &NodeListRecord,
    signer: &Op,
    signature: &ScpSignature,
) -> TestResult<ReceivedNodeListRecord> {
    let mut frame = unsigned.encode_frame();
    frame.truncate(frame.len() - 4);
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(signer.id().as_bytes());
    frame.extend_from_slice(&key_id(signer.host.0)?);
    frame.extend_from_slice(&signer.log.head);
    frame.extend_from_slice(signature.as_bytes());
    Ok(ReceivedNodeListRecord::decode_frame(&frame)?)
}

/// The chains a node retains for `ops`, read at `read_at`, by operator. A
/// check at a `now` before `read_at` reads every chain as not fresh
/// (§9.7.1), so a test reads at the `now` it checks at.
fn retained_by(
    ops: &[&Op],
    read_at: SystemTime,
) -> TestResult<BTreeMap<Identifier, Vec<ReadChain>>> {
    let mut chains = BTreeMap::new();
    for op in ops {
        chains.insert(op.id(), vec![ReadChain::new(op.log.retained()?, read_at)]);
    }
    Ok(chains)
}

/// "What a node keeps": each record signature verifies under the host key
/// its `host_key_id` names, read from the chain the node retains for its
/// operator; with no chain of that operator, or one that lists no such key,
/// the frame is refused.
#[test]
fn verify_own_signatures_reads_the_key_from_the_retained_chain() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.signed_by_all(1, "wss://n.example.com/scp/v1", &[&a])?;
    let now = SystemTime::now();
    assert_eq!(
        verify_own_signatures(&record, &retained_by(&[&a], now)?, now),
        Ok(())
    );
    assert_eq!(
        verify_own_signatures(&record, &retained_by(&[], now)?, now),
        Err(NodeListRejection::HostKeyUnlisted { operator: a.id() })
    );
    // A chain on which the host key was never installed lists no key.
    let bare = Op {
        log: incept(0x10, 0x11, 0x12)?,
        ..a
    };
    assert_eq!(
        verify_own_signatures(&record, &retained_by(&[&bare], now)?, now),
        Err(NodeListRejection::HostKeyUnlisted { operator: a.id() })
    );
    Ok(())
}

/// The node's check refuses `forgery` of the host key's record signature.
fn refuses_record_sig_forgery(forgery: Forgery) -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let unsigned = NodeListRecord::new(NodeListConfig {
        operator_set: ctx.set,
        rest_digest: ctx.rest,
        sequence: 1,
        assignments: vec![ctx.assignment(&a)?],
        urls: Vec::new(),
    })?;
    let preimage = signer_preimage(
        &unsigned.node_list_digest(),
        &a.id(),
        &key_id(a.host.0)?,
        &a.log.head,
    );
    let genuine = forgeries::sign(&key(a.host.0)?, &preimage, SignatureContext::Host)?;
    let now = SystemTime::now();
    let chains = retained_by(&[&a], now)?;
    assert_eq!(
        verify_own_signatures(&with_one_sig(&unsigned, &a, &genuine)?, &chains, now),
        Ok(())
    );
    let forged = forgery.sign(&key(a.host.0)?, &preimage, SignatureContext::Host)?;
    assert!(matches!(
        verify_own_signatures(&with_one_sig(&unsigned, &a, &forged)?, &chains, now),
        Err(NodeListRejection::Signature(RecordSigError::Signature(_)))
    ));
    Ok(())
}

/// PQ-014 criterion 1: a node-list record signature over the SHA-256 of
/// its preimage is refused.
#[test]
fn a_node_list_signature_over_the_digest_is_refused() -> TestResult {
    refuses_record_sig_forgery(Forgery::OverDigest)
}

/// PQ-014 criterion 1: a node-list record signature under another context
/// string is refused.
#[test]
fn a_node_list_signature_under_another_context_is_refused() -> TestResult {
    refuses_record_sig_forgery(Forgery::OtherContext)
}

/// PQ-014 criterion 1: a node-list record signature whose P-384 part alone
/// verifies is refused.
#[test]
fn a_node_list_signature_whose_p384_part_alone_verifies_is_refused() -> TestResult {
    refuses_record_sig_forgery(Forgery::P384Only)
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
                    .map_or_default(|held| {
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
    drive(
        source,
        PageWalk::within(url.clone(), routing_id, bound, usize::MAX),
    )
}

/// `page` answered.
const fn answered<E>(page: Result<Vec<PageBlob>, E>) -> PageRead<E> {
    PageRead::Answered { page }
}

/// One refresh driven over `source` to its end.
fn refresh<S: NodeListSource>(
    source: &S,
    pointer: &NodeListPointer,
    state: &mut NodeListState,
    now: SystemTime,
) -> Refresh<S::Error> {
    let mut run = RefreshRun::new(pointer, state);
    while let Some(request) = run.next_request(Duration::ZERO) {
        let page = block_on(source.query_page(&request.url, request.query));
        if run.feed(answered(page), Duration::ZERO).is_err() {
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

/// A pointer at `ctx` with `bootstrap`, sorted into ascending byte order,
/// and `min_list_sequence`. The scripted nodes are named by host, so the
/// pointer skips the two address rules.
fn pointer(ctx: &Ctx, bootstrap: &[&str], min_list_sequence: u64) -> TestResult<NodeListPointer> {
    pointer_at(ctx.genesis_hash(), bootstrap, min_list_sequence)
}

/// A pointer at `genesis_hash`, as [`pointer`] builds one.
fn pointer_at(
    genesis_hash: [u8; 32],
    bootstrap: &[&str],
    min_list_sequence: u64,
) -> TestResult<NodeListPointer> {
    let mut bootstrap: Vec<NodeUrl> = bootstrap
        .iter()
        .map(|url| NodeUrl::new(url))
        .collect::<Result<_, _>>()?;
    bootstrap.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    Ok(NodeListPointer::with_any_address(NodeListPointerConfig {
        genesis_hash,
        bootstrap,
        min_list_sequence,
    })?)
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
    // The record's own carried assignment: signing is hedged, so a second
    // `ctx.assignment` would carry other signature bytes.
    assert_eq!(
        floor.assignment.as_ref(),
        record
            .assignments()
            .iter()
            .find(|carried| carried.operator == a.id())
    );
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
/// persisted for it is unresolved, so the refresh decides nothing about
/// the record that operator's signature carries: with one source
/// withholding the head and the other failing, the party keeps the record
/// and its floor.
///
/// Mutant (run, then restored): an undecided held record dropped as a
/// refused one, so the outcome is `NoneAccepted { dropped: Some(1) }`.
#[test]
fn refresh_keeps_the_held_list_when_a_source_withholds_the_persisted_head() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    let record = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    serve_record(&source, NODE, &record)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    let before = state.clone();
    let shorter = Op {
        log: incept(0x10, 0x11, 0x12)?,
        ..a
    };
    let source = Served {
        failing: vec![OTHER_NODE.to_owned()],
        ..Served::default()
    };
    serve_logs(&source, NODE, &[&shorter])?;
    serve_record(&source, NODE, &record)?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(
        report.unresolved,
        vec![(a.id(), OperatorUnresolved::BelowPersistedHead)]
    );
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert_eq!(report.rejected, Vec::new());
    assert_eq!(state, before);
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
/// against the pointer. A record that fails step 1 or a raised
/// `min_list_sequence` is dropped alone: every operator floor is kept
/// (`09-security-model.md` §9.6.3 step 3).
///
/// Mutant (run, then restored): a refused record fails the whole decode, so
/// the floors are lost with it.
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
    assert_eq!(
        NodeListState::decode(&bytes, &pointer)?,
        DecodedListState {
            state: state.clone(),
            dropped: None
        }
    );
    assert_eq!(
        NodeListState::decode(&NodeListState::default().encode(), &pointer)?.state,
        NodeListState::default()
    );
    let floors_only = NodeListState {
        adopted: None,
        operators: state.operators().clone(),
    };
    assert!(!floors_only.operators().is_empty());
    let other = pointer_at([0x11; 32], &[NODE], 1)?;
    assert_eq!(
        NodeListState::decode(&bytes, &other)?,
        DecodedListState {
            state: floors_only.clone(),
            dropped: Some(NodeListRejection::Commitment(CommitmentMismatch)),
        }
    );
    let raised = pointer_at(*pointer.genesis_hash(), &[NODE], 2)?;
    assert_eq!(
        NodeListState::decode(&bytes, &raised)?,
        DecodedListState {
            state: floors_only,
            dropped: Some(NodeListRejection::BelowReleaseFloor {
                sequence: 1,
                min_list_sequence: 2
            }),
        }
    );
    Ok(())
}

/// Each malformed persisted state is refused with its own error.
#[test]
fn node_list_state_refuses_each_malformed_field() -> TestResult {
    let pointer = pointer_at([0; 32], &[NODE], 1)?;
    let decode = |bytes: &[u8]| NodeListState::decode(bytes, &pointer);
    assert_eq!(decode(&[]), Err(PersistedListError::Truncated));
    assert_eq!(decode(&[2]), Err(PersistedListError::Version(2)));
    assert_eq!(decode(&[1, 2]), Err(PersistedListError::Presence(2)));
    assert_eq!(decode(&[1, 0, 0, 0]), Err(PersistedListError::Truncated));
    let over = u8::try_from(MAX_OPERATORS + 1)?;
    assert_eq!(
        decode(&[1, 0, 0, 0, 0, over]),
        Err(PersistedListError::TooManyOperators(u32::from(over)))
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
    Ok(())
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
        NodeListState::decode(&state.encode(), &pointer(&ctx, &[NODE], 1)?),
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
    check.offer(&first, port.chains(&operator), SystemTime::now())?;
    assert_eq!(
        check.offer(&stale, port.chains(&operator), SystemTime::now()),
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
    while let Some(request) = run.next_request(Duration::ZERO) {
        run.feed(
            answered(block_on(source.query_page(&request.url, request.query))),
            Duration::ZERO,
        )?;
    }
    assert_eq!(
        run.feed(answered(Ok(Vec::new())), Duration::ZERO),
        Err(NoPendingPage)
    );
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
    let Some(request) = run.next_request(Duration::ZERO) else {
        return Err("the run named no page".into());
    };
    run.feed(
        answered(block_on(source.query_page(&request.url, request.query))),
        Duration::ZERO,
    )?;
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

/// Serves `log`'s whole log at `op`'s `scp:did:` routing id on `url`, as
/// one more frame beside what the source holds.
fn serve_log(source: &Served, url: &str, op: &Op, log: &Identity) -> TestResult {
    let units: Vec<&[u8]> = log.units().iter().map(Vec::as_slice).collect();
    source.serve(
        &NodeUrl::new(url)?,
        routing_id(RoutingKind::KeyEvents, &op.id()),
        encode_key_event_frame(&op.id(), 0, &units)?,
    )
}

/// A party adopted an operator head on a branch a root thief extended; the
/// operator's `RootRecovery` from the fork, which R6 ranks above that
/// branch, is then served beside it. The operator resolves to the recovery
/// chain and its floor moves to that chain's head; the record its earlier
/// assignment signed is void under the recovery and is dropped, and the
/// record the operator re-signs after it is adopted. A source that serves the recovery chain alone, withholding the
/// branch that holds the persisted head, still fails `BelowPersistedHead`.
///
/// Mutant (run, then restored): the floor test reads the adopted chain
/// alone, so the recovered operator stays unresolved.
#[test]
fn refresh_follows_a_recovery_ranked_above_the_persisted_head() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    let thief = a.log.clone().install_hosts(&[(0x61, 0x62)])?;
    let recovered = a.log.clone().recover(0x71, None, 0x72)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let source = Served::default();
    serve_log(&source, NODE, &a, &thief)?;
    serve_record(&source, NODE, &record)?;
    let mut state = NodeListState::default();
    let first = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert!(matches!(first.outcome, RefreshOutcome::Adopted { .. }));
    assert_eq!(
        state.operators().get(&a.id()).map(|floor| floor.head),
        Some(thief.head)
    );

    let mut withheld = state.clone();
    source.clear()?;
    serve_log(&source, NODE, &a, &recovered)?;
    serve_record(&source, NODE, &record)?;
    let alone = refresh(&source, &pointer, &mut withheld, SystemTime::now());
    assert_eq!(
        alone.unresolved,
        vec![(a.id(), OperatorUnresolved::BelowPersistedHead)]
    );

    serve_log(&source, NODE, &a, &thief)?;
    let after = Op {
        log: recovered.clone(),
        ..a
    };
    serve_record(&source, NODE, &ctx.signed_by_all(2, OTHER_NODE, &[&after])?)?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(report.unresolved, Vec::new());
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 2,
            dropped: Some(1)
        }
    );
    assert_eq!(
        state.operators().get(&a.id()).map(|floor| floor.head),
        Some(recovered.head)
    );
    Ok(())
}

// --- fix round: undecided records, bounds, one pool, dead sources ---------

/// `MAX_OPERATORS` operators, each with its own seeds.
fn max_operators() -> TestResult<Vec<Op>> {
    (0..MAX_OPERATORS)
        .map(|at| op(0x10 + u8::try_from(at)? * 8))
        .collect()
}

/// Step 3: a refresh in which every source fails resolves no operator, so
/// it decides nothing: the party keeps the record, every floor, and the
/// bytes it persists.
///
/// Mutant (run, then restored): an undecided held record dropped as a
/// refused one, so `state.adopted` is `None`.
#[test]
fn refresh_with_every_source_failing_keeps_the_held_list() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(1, OTHER_NODE, &[&a])?)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    let persisted = state.encode();
    let dead = Served {
        failing: vec![NODE.to_owned(), OTHER_NODE.to_owned()],
        ..Served::default()
    };
    let report = refresh(&dead, &pointer, &mut state, SystemTime::now());
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert_eq!(report.rejected, Vec::new());
    assert_eq!(report.unresolved.len(), 1);
    assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(1));
    assert_eq!(state.encode(), persisted);
    Ok(())
}

/// Step 3: after a refresh leaves the held record undecided, its floor
/// holds, so an older record that passes step 2 at the states resolved is
/// refused `BelowFloor` and the held record stays.
///
/// Mutant (run, then restored): the floor of an undecided record set to
/// `min_list_sequence`, so the older record is adopted.
#[test]
fn an_undecided_refresh_keeps_the_held_floor() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let held = ctx.record(
        5,
        OTHER_NODE,
        &[ctx.assignment(&a)?, ctx.assignment(&b)?],
        &[&a],
    )?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a, &b])?;
    serve_record(&source, NODE, &held)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(5));

    source.clear()?;
    serve_logs(&source, NODE, &[&a])?;
    serve_record(
        &source,
        NODE,
        &ctx.record(4, NODE, &[ctx.assignment(&a)?], &[&a])?,
    )?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert!(report.unresolved.iter().any(|(id, _)| *id == b.id()));
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert_eq!(
        report.rejected,
        vec![(
            Some(NodeUrl::new(NODE)?),
            NodeListRejection::BelowFloor {
                sequence: 4,
                floor: 5
            }
        )]
    );
    assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(5));
    Ok(())
}

/// Step 3: a held record whose assignment a resolved operator's state
/// refuses is dropped even where another operator it carries is withheld,
/// whichever of the two step 2 reads first. Here the refusing operator's
/// newer assignment, carried by a record of the same fetch, supersedes the
/// one the held record carries.
///
/// Mutant (run, then restored): every held record step 2 stops at an
/// unresolved operator kept as undecided, so the superseded record stays.
#[test]
fn a_withheld_operator_does_not_keep_a_record_a_resolved_one_refuses() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let held = ctx.record(
        5,
        OTHER_NODE,
        &[ctx.assignment(&a)?, ctx.assignment(&b)?],
        &[&a, &b],
    )?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    for (withheld, refusing) in [(&a, &b), (&b, &a)] {
        let source = Served::default();
        serve_logs(&source, NODE, &[&a, &b])?;
        serve_record(&source, NODE, &held)?;
        let mut state = NodeListState::default();
        refresh(&source, &pointer, &mut state, SystemTime::now());
        assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(5));

        let new_host = (0x7D, 0x7E);
        let moved = Op {
            log: refusing.log.clone().install_hosts(&[new_host])?,
            host: new_host,
            ..refusing.clone()
        };
        let newer = ctx.assignment_by(&moved, new_host, 1, refusing.active)?;
        let source = Served::default();
        serve_logs(&source, NODE, &[&moved])?;
        serve_record(&source, NODE, &ctx.record(1, NODE, &[newer], &[&moved])?)?;
        let report = refresh(&source, &pointer, &mut state, SystemTime::now());
        assert!(report.unresolved.iter().any(|(id, _)| *id == withheld.id()));
        assert_eq!(
            report.outcome,
            RefreshOutcome::Adopted {
                sequence: 1,
                dropped: Some(5)
            }
        );
    }
    Ok(())
}

/// `MAX_NODE_LIST_RECORDS_PER_SOURCE` is the §9.18.17 figure: 8 operators,
/// 9 chains each, 4 branches each.
#[test]
fn max_node_list_records_per_source_is_288() {
    assert_eq!(MAX_NODE_LIST_RECORDS_PER_SOURCE, 288);
}

/// Unsigned records at sequences `1..=count` that copy `ctx`'s commitment:
/// each passes step 1 and fails step 2.
fn copied_records(ctx: &Ctx, a: &Op, url: &NodeUrl, count: u64) -> TestResult<Vec<Vec<u8>>> {
    let assignment = ctx.assignment(a)?;
    (1..=count)
        .map(|sequence| {
            Ok(NodeListRecord::new(NodeListConfig {
                operator_set: ctx.set,
                rest_digest: ctx.rest,
                sequence,
                assignments: vec![assignment.clone()],
                urls: vec![url.clone()],
            })?
            .encode_frame())
        })
        .collect()
}

/// "The fetch": a source that serves one record that passes step 1 past
/// the per-source bound ends that read as a short read, its refusals past
/// the report bound are counted, not kept, and the refresh still adopts
/// from another source.
///
/// Mutant (run, then restored): the record bound never ends the walk, so
/// the source's read ends `Exhausted`.
#[test]
fn refresh_stops_a_source_at_the_record_bound() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served {
        page: 64,
        ..Served::default()
    };
    let flood = NodeUrl::new(NODE)?;
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    let bound = u64::try_from(MAX_NODE_LIST_RECORDS_PER_SOURCE)?;
    for frame in copied_records(&ctx, &a, &flood, bound + 1)? {
        source.serve(&flood, list_id, frame)?;
    }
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
    assert!(report.unexhausted.iter().any(|read| read.url == flood
        && read.routing_id == list_id
        && read.exhaustion == SourceExhaustion::StoppedAtFetchBound));
    assert_eq!(report.rejected.len(), MAX_REPORTED_REFUSALS_PER_SOURCE);
    assert_eq!(
        report.unreported_refusals,
        u64::try_from(MAX_NODE_LIST_RECORDS_PER_SOURCE - MAX_REPORTED_REFUSALS_PER_SOURCE)?
    );
    Ok(())
}

/// "The fetch": an honest node serves blobs of no retained kind at the
/// `scp:nls:` routing id under the shared TTL. Six hundred of them ahead of
/// a passing record count only against the byte bound, so the party reads
/// on and adopts the record.
///
/// Mutant (run, then restored): a blob that fails step 1 counts toward the
/// record bound, so the walk stops before the record.
#[test]
fn refresh_reads_past_blobs_that_fail_step_one() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served {
        page: 64,
        ..Served::default()
    };
    let url = NodeUrl::new(NODE)?;
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    for at in 0u32..600 {
        source.serve(&url, list_id, at.to_be_bytes().to_vec())?;
    }
    serve_logs(&source, NODE, &[&a])?;
    serve_record(&source, NODE, &ctx.signed_by_all(1, OTHER_NODE, &[&a])?)?;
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
    assert!(
        !report
            .unexhausted
            .iter()
            .any(|read| read.url == url && read.routing_id == list_id)
    );
    Ok(())
}

/// "The fetch": the run's `seen` set holds a digest only for a blob that
/// passed step 1, so ten thousand distinct blobs that fail it leave the set
/// empty.
///
/// Mutant (run, then restored): every served blob's digest inserted before
/// step 1, so the set holds ten thousand digests.
#[test]
fn seen_holds_no_blob_that_fails_step_one() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served {
        page: 256,
        ..Served::default()
    };
    let url = NodeUrl::new(NODE)?;
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    for at in 0u32..10_000 {
        source.serve(&url, list_id, at.to_be_bytes().to_vec())?;
    }
    let state = NodeListState::default();
    let mut run = RefreshRun::new(&pointer(&ctx, &[NODE], 1)?, &state);
    while let Some(request) = run.next_request(Duration::ZERO) {
        run.feed(
            answered(block_on(source.query_page(&request.url, request.query))),
            Duration::ZERO,
        )?;
    }
    assert_eq!(run.seen().len(), 0);
    assert!(source.queries.load(Ordering::SeqCst) > 39);
    Ok(())
}

/// "The fetch": blobs that fail step 1 still count every byte against R9's
/// byte bound, so a source whose non-record bytes reach it ends as a short
/// read; the walk keeps none of them.
///
/// Mutant (run, then restored): the byte bound skipped, so the walk ends
/// `Exhausted`.
#[test]
fn record_walk_stops_at_the_byte_bound_on_blobs_that_fail_step_one() -> TestResult {
    let source = Served::default();
    let url = NodeUrl::new(NODE)?;
    for at in 0u8..3 {
        source.serve(&url, [7; 32], vec![at; 100])?;
    }
    let mut walk = PageWalk::within(url.clone(), [7; 32], 300, MAX_NODE_LIST_RECORDS_PER_SOURCE);
    let mut passed: Vec<()> = Vec::new();
    while let Some(query) = walk.next_query() {
        let page = block_on(source.query_page(&url, query));
        passed.extend(walk.feed_records(page, |_| None::<()>));
    }
    let walk = walk.finish();
    assert_eq!(walk.exhaustion, SourceExhaustion::StoppedAtFetchBound);
    assert_eq!(walk.blobs, [] as [Vec<u8>; 0]);
    assert_eq!(passed, [] as [(); 0]);
    Ok(())
}

/// Ten thousand records that copy the context's commitment, from one
/// source, finish: the read stops at the per-source bound, each read frame
/// is decided once through a set keyed by its digest, and the report keeps
/// a bounded number of refusals.
///
/// What decides "no comparison per pair" is the set's type, which this
/// test names; the counts are what it produces.
///
/// Mutant (run, then restored): the per-source refusal bound lifted, so
/// the report keeps every refusal.
#[test]
fn refresh_bounds_ten_thousand_copied_commitment_records() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served {
        page: 256,
        ..Served::default()
    };
    let flood = NodeUrl::new(NODE)?;
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    for frame in copied_records(&ctx, &a, &flood, 10_000)? {
        source.serve(&flood, list_id, frame)?;
    }
    serve_logs(&source, OTHER_NODE, &[&a])?;
    serve_record(
        &source,
        OTHER_NODE,
        &ctx.signed_by_all(1, OTHER_NODE, &[&a])?,
    )?;
    let pointer = pointer(&ctx, &[NODE, OTHER_NODE], 1)?;
    let mut state = NodeListState::default();
    let run = RefreshRun::<&'static str>::new(&pointer, &state);
    let _: &BTreeSet<[u8; 32]> = run.seen();
    drop(run);
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert!(report.unexhausted.iter().any(|read| read.url == flood
        && read.routing_id == list_id
        && read.exhaustion == SourceExhaustion::StoppedAtFetchBound));
    let from_flood = report
        .rejected
        .iter()
        .filter(|(url, _)| url.as_ref() == Some(&flood))
        .count();
    assert_eq!(from_flood, MAX_REPORTED_REFUSALS_PER_SOURCE);
    assert_eq!(
        u64::try_from(from_flood)? + report.unreported_refusals,
        u64::try_from(MAX_NODE_LIST_RECORDS_PER_SOURCE)?
    );
    assert_eq!(
        report.outcome,
        RefreshOutcome::Adopted {
            sequence: 1,
            dropped: None
        }
    );
    Ok(())
}

/// Step 2 decides each operator's current assignment over one pool per
/// fetch (`09-security-model.md` §9.6.3 step 2): of the honest record
/// carrying an operator's newer assignment and a higher-sequence record
/// carrying its superseded one under a host key still `Current`, the
/// honest record is adopted and the other refused, in either serve order.
///
/// Mutant (run, then restored): each record decided over the persisted
/// assignments and its own, so the superseded one passes and, higher,
/// wins.
#[test]
fn refresh_decides_assignments_over_one_pool() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let superseded = ctx.assignment(&a)?;
    let new_host = (0x61, 0x62);
    let moved = Op {
        log: a.log.clone().install_hosts(&[new_host])?,
        host: new_host,
        ..a
    };
    let newer = ctx.assignment_by(&moved, new_host, 1, a.active)?;
    let honest = ctx.record(1, OTHER_NODE, &[newer], &[&moved])?;
    let old_key = Op {
        host: a.host,
        ..moved.clone()
    };
    let replayed = ctx.record(2, NODE, &[superseded], &[&old_key])?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    for order in [[&honest, &replayed], [&replayed, &honest]] {
        let source = Served::default();
        serve_logs(&source, NODE, &[&moved])?;
        for record in order {
            serve_record(&source, NODE, record)?;
        }
        let mut state = NodeListState::default();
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
            Some(honest.node_list_digest())
        );
        assert_eq!(report.rejected.len(), 1);
    }
    Ok(())
}

/// A refresh that finds no record reports no source it read to exhaustion
/// as a short read.
///
/// Mutant (run, then restored): the run left in the list phase after its
/// last source, so `finish` reports the second source short.
#[test]
fn refresh_reports_no_exhausted_source_short() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    let mut state = NodeListState::default();
    let report = refresh(
        &source,
        &pointer(&ctx, &[NODE, OTHER_NODE], 1)?,
        &mut state,
        SystemTime::now(),
    );
    assert_eq!(source.queries.load(Ordering::SeqCst), 2);
    assert_eq!(report.unexhausted.len(), 0);
    assert_eq!(
        report.outcome,
        RefreshOutcome::NoneAccepted { dropped: None }
    );
    Ok(())
}

/// A source whose list walk failed before answering any page is not asked
/// again in that refresh: with `MAX_OPERATORS` operators it costs one
/// query, and each routing id it was not asked (the list's and each
/// operator's) is reported short. A source that answered is still asked for
/// every operator.
///
/// Mutant (run, then restored): no source marked dead, so the dead source
/// costs `MAX_OPERATORS` + 1 queries.
#[test]
fn refresh_asks_a_dead_source_once() -> TestResult {
    let ops = max_operators()?;
    let refs: Vec<&Op> = ops.iter().collect();
    let ctx = Ctx::new(1, &refs)?;
    let first = &ops[0];
    let record = ctx.record(1, NODE, &[ctx.assignment(first)?], &[first])?;
    let source = Served::default();
    serve_logs(&source, NODE, &refs)?;
    serve_record(&source, NODE, &record)?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    assert!(state.adopted().is_some());

    let dead = Served {
        failing: vec![NODE.to_owned()],
        ..Served::default()
    };
    let report = refresh(&dead, &pointer, &mut state, SystemTime::now());
    assert_eq!(dead.queries.load(Ordering::SeqCst), 1);
    let short = report
        .unexhausted
        .iter()
        .filter(|read| read.url.as_str() == NODE)
        .count();
    assert_eq!(short, MAX_OPERATORS + 1);
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);

    let answered = Served::default();
    let report = refresh(&answered, &pointer, &mut state, SystemTime::now());
    assert_eq!(answered.queries.load(Ordering::SeqCst), MAX_OPERATORS + 1);
    assert_eq!(report.unexhausted.len(), 0);
    Ok(())
}

/// Step 3 with step 2's own count: a held record signed only under a host
/// key its operator has since dropped, carrying a second operator's honest
/// assignment, is refused at the states resolved while that second
/// operator is unresolved, because no signature can count whatever it
/// resolves to; the record is dropped. With the signing host key still
/// `Current` the same refresh leaves it undecided and kept.
///
/// Mutant (run, then restored): the reachable count never refuses, so the
/// first record stays held.
#[test]
fn a_held_record_no_signature_can_count_for_is_dropped() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let held = ctx.record(
        5,
        OTHER_NODE,
        &[ctx.assignment(&a)?, ctx.assignment(&b)?],
        &[&a],
    )?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let dropped_key = Op {
        log: a.log.clone().rotate_host(a.host.0, 0x7D, 0x7E)?,
        ..a
    };
    for (served, expected) in [
        (
            &dropped_key,
            RefreshOutcome::NoneAccepted { dropped: Some(5) },
        ),
        (&a, RefreshOutcome::Unchanged),
    ] {
        let source = Served::default();
        serve_logs(&source, NODE, &[&a, &b])?;
        serve_record(&source, NODE, &held)?;
        let mut state = NodeListState::default();
        refresh(&source, &pointer, &mut state, SystemTime::now());
        assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(5));
        let source = Served::default();
        serve_logs(&source, NODE, &[served])?;
        let report = refresh(&source, &pointer, &mut state, SystemTime::now());
        assert!(report.unresolved.iter().any(|(id, _)| *id == b.id()));
        assert_eq!(report.outcome, expected);
        assert_eq!(
            state.adopted().map(AcceptedNodeList::sequence),
            (expected == RefreshOutcome::Unchanged).then_some(5)
        );
    }
    Ok(())
}

/// Step 3: where the only signature that could still count is an
/// unresolved operator's, the held record is undecided, not refused.
///
/// Mutant (run, then restored): the unresolved operators' signatures left
/// out of the reachable count, so the record is dropped.
#[test]
fn an_unresolved_signer_keeps_a_held_record_undecided() -> TestResult {
    let (a, b) = (op(0x10)?, op(0x30)?);
    let ctx = Ctx::new(1, &[&a, &b])?;
    let held = ctx.record(
        5,
        OTHER_NODE,
        &[ctx.assignment(&a)?, ctx.assignment(&b)?],
        &[&a, &b],
    )?;
    let pointer = pointer(&ctx, &[NODE], 1)?;
    let source = Served::default();
    serve_logs(&source, NODE, &[&a, &b])?;
    serve_record(&source, NODE, &held)?;
    let mut state = NodeListState::default();
    refresh(&source, &pointer, &mut state, SystemTime::now());
    let dropped_key = Op {
        log: a.log.clone().rotate_host(a.host.0, 0x7D, 0x7E)?,
        ..a
    };
    let source = Served::default();
    serve_logs(&source, NODE, &[&dropped_key])?;
    let report = refresh(&source, &pointer, &mut state, SystemTime::now());
    assert!(report.unresolved.iter().any(|(id, _)| *id == b.id()));
    assert_eq!(report.outcome, RefreshOutcome::Unchanged);
    assert_eq!(state.adopted().map(AcceptedNodeList::sequence), Some(5));
    Ok(())
}

/// R9's walk deadline: a walk stopped mid-walk ends unexhausted, as at the
/// fetch bound, keeping the blobs it read; a walk that already ended keeps
/// how it ended.
#[test]
fn walk_deadline_ends_the_walk_unexhausted() -> TestResult {
    let url = NodeUrl::new("wss://deadline.example.com/scp/v1")?;
    let mut walk: PageWalk<String> = PageWalk::new(url.clone(), [7; 32]);
    walk.feed(Ok(vec![PageBlob {
        blob_id: [1; 32],
        stored_at: 1,
        blob: vec![0xab; 4],
    }]));
    assert!(walk.next_query().is_some());
    walk.stop_at_walk_deadline();
    assert!(walk.next_query().is_none());
    let stopped = walk.finish();
    assert_eq!(stopped.exhaustion, SourceExhaustion::StoppedAtFetchBound);
    assert_eq!(stopped.blobs, vec![vec![0xab; 4]]);
    assert!(stopped.answered);

    let mut ended: PageWalk<String> = PageWalk::new(url, [7; 32]);
    ended.feed(Ok(Vec::new()));
    ended.stop_at_walk_deadline();
    assert_eq!(ended.finish().exhaustion, SourceExhaustion::Exhausted);
    Ok(())
}

/// `09-security-model.md` §9.7.1 and §9.6.3 "What a node keeps": step 2
/// reads every chain only through the freshness check, a reader's resolved
/// state from its resolution instant and a node's retained chain from the
/// instant the node read it from its store. At exactly
/// `MAX_ATTESTATION_KEY_RESOLUTION_STALENESS` past that instant the chain
/// passes no assignment, so the record is refused with the stale-state
/// refusal; at the last instant inside the bound it passes.
#[test]
fn signer_check_refuses_a_stale_chain() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let record = ctx.signed_by_all(1, NODE, &[&a])?;
    let genesis = ctx.committed()?;
    let at = SystemTime::now();
    let (inside, past) = crate::test_kel::freshness_edges(at);
    let stale = NodeListRejection::Assignment {
        operator: a.id(),
        cause: HostAssignmentError::Key(AnchoredKeyError::StaleKeyState),
    };

    let states = AdoptedStates::new(vec![a.log.resolved_at(at)?]);
    assert!(matches!(
        accept_adopted(&record, &genesis, &[], &states, inside),
        StepTwo::Passes(_)
    ));
    assert!(matches!(
        accept_adopted(&record, &genesis, &[], &states, past),
        StepTwo::Refused(refusal) if refusal == stale
    ));

    let node_reads = |now| -> TestResult<Result<AcceptedSigners<ReadChain>, NodeListRejection>> {
        let mut check = SignerCheck::begin(&record, &genesis, &[])?;
        let Some(pending) = check.next_operator() else {
            return Err("step 2 named no operator".into());
        };
        let read = vec![ReadChain::new(a.log.retained()?, at)];
        Ok(check
            .offer(&pending, read, now)
            .and_then(|()| check.finish()))
    };
    assert_eq!(
        node_reads(inside)?.map(|accepted| accepted.counted().len()),
        Ok(1)
    );
    assert_eq!(node_reads(past)?.err(), Some(stale));
    Ok(())
}

/// §9.18.17: a page unanswered past its deadline ends that source's walk
/// as failed with `PageDeadline`, and the run asks that source nothing
/// more in the refresh while it reads the other source to its end.
///
/// Mutant: `close_walk` leaves a source a deadline ended out of `dead`, so
/// the run queries it again at the operator's routing id.
#[test]
fn a_page_past_its_deadline_drops_the_source() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served::default();
    serve_logs(&source, OTHER_NODE, &[&a])?;
    let record = ctx.signed_by_all(1, OTHER_NODE, &[&a])?;
    serve_record(&source, OTHER_NODE, &record)?;
    let mut state = NodeListState::default();
    let mut run = RefreshRun::new(&pointer(&ctx, &[OTHER_NODE, NODE], 1)?, &state);
    let mut silent_asked = 0;
    while let Some(request) = run.next_request(Duration::ZERO) {
        assert_eq!(request.deadline, PAGE_DEADLINE);
        let read = if request.url.as_str() == NODE {
            silent_asked += 1;
            PageRead::PastDeadline
        } else {
            answered(block_on(source.query_page(&request.url, request.query)))
        };
        run.feed(read, Duration::ZERO)?;
    }
    assert_eq!(silent_asked, 1);
    let report = run.finish(&mut state, SystemTime::now());
    assert!(matches!(
        report.outcome,
        RefreshOutcome::Adopted { sequence: 1, .. }
    ));
    assert!(
        report
            .unexhausted
            .iter()
            .any(|read| read.url.as_str() == NODE
                && read.exhaustion == SourceExhaustion::Failed
                && read.failure == Some(ReadFailure::PageDeadline))
    );
    Ok(())
}

/// §9.7.4.2 R9, §9.18.17: the walk deadline bounds the wall time from the
/// walk's first query on the caller's clock, the caller's time between
/// pages included. A source that answers every page inside the page
/// deadline is stopped at the walk deadline: the run gives the page after
/// four answers only what remains of `WALK_DEADLINE`, and past that the
/// walk ends unexhausted with `WalkDeadline`.
///
/// Mutants: `next_request` gives every page `PAGE_DEADLINE`, so the source
/// answers all forty pages and the walk ends exhausted; the bound counts
/// only the time each answer took, so the source answers six pages.
#[test]
fn a_walk_past_its_deadline_ends_unexhausted() -> TestResult {
    let a = op(0x10)?;
    let ctx = Ctx::new(1, &[&a])?;
    let source = Served {
        page: 256,
        ..Served::default()
    };
    let url = NodeUrl::new(NODE)?;
    let list_id = node_list_routing_id(&ctx.genesis_hash());
    for at in 0u32..10_000 {
        source.serve(&url, list_id, at.to_be_bytes().to_vec())?;
    }
    // Each page is answered 19 s after its query, and the caller spends
    // 10 s between an answer and its next query: 29 s of wall time per page.
    let answer = Duration::from_secs(19);
    let work = Duration::from_secs(10);
    let mut state = NodeListState::default();
    let mut run = RefreshRun::new(&pointer(&ctx, &[NODE], 1)?, &state);
    let mut answered_pages = 0;
    let mut now = Duration::ZERO;
    while let Some(request) = run.next_request(now) {
        let read = if request.deadline > answer {
            answered_pages += 1;
            now += answer;
            answered(block_on(source.query_page(&request.url, request.query)))
        } else {
            now += request.deadline;
            PageRead::PastDeadline
        };
        run.feed(read, now)?;
        now += work;
    }
    // Four pages bring the walk to 116 s of wall time, so the fifth has 4 s
    // left. A bound that counted only the 19 s answers would answer six.
    assert_eq!(answered_pages, 4);
    let report = run.finish(&mut state, SystemTime::now());
    assert!(
        report
            .unexhausted
            .iter()
            .any(|read| read.url.as_str() == NODE
                && read.routing_id == list_id
                && read.exhaustion == SourceExhaustion::StoppedAtFetchBound
                && read.failure == Some(ReadFailure::WalkDeadline))
    );
    Ok(())
}
